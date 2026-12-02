//! Native Telegram Bot API transport: typed client, long-poll updates, and
//! bounded retry policy.
//!
//! The client speaks the Bot API over the existing dependency graph (hyper +
//! hyper-util, already pulled by axum). Transport security: the default
//! `https://api.telegram.org` base is served by a rustls TLS connector (the
//! pinned pd-vm already locks rustls/tokio-rustls/webpki-roots, so this adds
//! no new transitive crates); a plain `http` base is rejected by
//! configuration unless it is a localhost test escape hatch (see
//! [`crate::config::TelegramConfig::allow_insecure_localhost`]). The bot
//! token is embedded in the request URL by Telegram's protocol, so the URL is
//! never logged and the token never appears in `Debug` output; only the
//! method name and the typed outcome are observable.
//!
//! Retry policy (bounded): HTTP 429 sleeps `retry_after` (capped at
//! `max_429_backoff`) for at most `max_429_retries`; HTTP 5xx retries at most
//! `max_5xx_retries` times with capped exponential backoff; any other 4xx is
//! a typed `Api` failure with no retry; transport failures are typed and
//! surfaced immediately (the poller treats them as recoverable). No retry
//! path is unbounded. Response bodies are collected under a configured byte
//! cap and a body that exceeds it is a typed `ResponseTooLarge` failure.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::Full;
use hyper::Request as HyperRequest;
use hyper::Uri;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::{Connected, Connection, HttpConnector};
use hyper_util::rt::TokioExecutor;
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::timeout;
use tower::Service;

use crate::config::TelegramConfig;

/// One `getUpdates` result item.
#[derive(Clone, Debug, Deserialize)]
pub struct TgUpdate {
    pub update_id: i64,
    #[serde(default)]
    pub message: Option<TgMessage>,
    #[serde(default)]
    pub callback_query: Option<TgCallbackQuery>,
}

/// One inline-keyboard callback. The nested message identifies the picker.
#[derive(Clone, Debug, Deserialize)]
pub struct TgCallbackQuery {
    pub id: String,
    pub from: TgUser,
    #[serde(default)]
    pub message: Option<TgMessage>,
    #[serde(default)]
    pub data: Option<String>,
}

/// One Bot API message.
#[derive(Clone, Debug, Deserialize)]
pub struct TgMessage {
    pub message_id: i64,
    pub date: i64,
    pub chat: TgChat,
    pub from: Option<TgUser>,
    pub text: Option<String>,
    pub message_thread_id: Option<i64>,
    pub is_topic_message: Option<bool>,
}

/// One Bot API chat.
#[derive(Clone, Debug, Deserialize)]
pub struct TgChat {
    pub id: i64,
    #[serde(rename = "type")]
    pub chat_type: String,
    pub title: Option<String>,
}

/// One Bot API user.
#[derive(Clone, Debug, Deserialize)]
pub struct TgUser {
    pub id: i64,
    pub is_bot: bool,
    pub first_name: Option<String>,
    pub username: Option<String>,
}

/// One `sendMessage`/`editMessageText` result (the message that was sent).
#[derive(Clone, Debug, Deserialize)]
pub struct TgSentMessage {
    pub message_id: i64,
}

/// Typed Bot API failure. `RateLimited` carries the server's `retry_after`
/// hint; `Server` is an HTTP 5xx after the bounded retry budget; `Api` is any
/// other 4xx/API-level error (never retried); `Transport` is a network or
/// timeout failure; `ResponseTooLarge` is a response body beyond the
/// configured `max_response_body_bytes` cap (never buffered).
#[derive(Debug, Clone, PartialEq)]
pub enum TelegramError {
    Api {
        error_code: i64,
        description: String,
    },
    RateLimited {
        retry_after: u64,
    },
    Server {
        status: u16,
    },
    Transport(String),
    ResponseTooLarge {
        limit: u64,
    },
}

impl std::fmt::Display for TelegramError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Api {
                error_code,
                description,
            } => write!(formatter, "Telegram API error {error_code}: {description}"),
            Self::RateLimited { retry_after } => {
                write!(
                    formatter,
                    "Telegram rate limited; retry after {retry_after}s"
                )
            }
            Self::Server { status } => write!(formatter, "Telegram server error (HTTP {status})"),
            Self::Transport(message) => write!(formatter, "Telegram transport error: {message}"),
            Self::ResponseTooLarge { limit } => write!(
                formatter,
                "Telegram response body exceeds the {limit}-byte cap"
            ),
        }
    }
}

impl std::error::Error for TelegramError {}

/// The Bot API envelope; `ok:false` carries the typed error fields.
#[derive(Deserialize)]
struct ApiEnvelope<T> {
    ok: bool,
    result: Option<T>,
    error_code: Option<i64>,
    description: Option<String>,
    parameters: Option<ApiParameters>,
}

#[derive(Deserialize)]
struct ApiParameters {
    retry_after: Option<u64>,
}

/// One Bot API connection: a plain TCP stream for `http` or a rustls TLS
/// stream for `https`. The connector routes by URI scheme, so an `https://`
/// api_base is always wrapped in TLS and never handed to the plain-text
/// path (and vice versa: `http` never goes through TLS). The enum
/// implements both the tokio I/O traits (for rustls) and hyper's runtime
/// I/O traits (for the hyper-util legacy client).
enum TelegramConnStream {
    Http(tokio::net::TcpStream),
    Https(Box<tokio_rustls::client::TlsStream<tokio::net::TcpStream>>),
}

impl TelegramConnStream {
    fn poll_read_tokio(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Http(stream) => Pin::new(stream).poll_read(cx, buf),
            Self::Https(stream) => Pin::new(stream).poll_read(cx, buf),
        }
    }
}

impl AsyncRead for TelegramConnStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.poll_read_tokio(cx, buf)
    }
}

impl AsyncWrite for TelegramConnStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Http(stream) => Pin::new(stream).poll_write(cx, buf),
            Self::Https(stream) => Pin::new(stream).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Http(stream) => Pin::new(stream).poll_flush(cx),
            Self::Https(stream) => Pin::new(stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Http(stream) => Pin::new(stream).poll_shutdown(cx),
            Self::Https(stream) => Pin::new(stream).poll_shutdown(cx),
        }
    }

    fn is_write_vectored(&self) -> bool {
        match self {
            Self::Http(stream) => stream.is_write_vectored(),
            Self::Https(stream) => stream.is_write_vectored(),
        }
    }
}

impl hyper::rt::Read for TelegramConnStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        // Adapt the hyper read buffer to a tokio ReadBuf, exactly like
        // hyper-util's TokioIo does, then delegate to the tokio I/O impl.
        let filled = unsafe {
            let mut tbuf = tokio::io::ReadBuf::uninit(buf.as_mut());
            match self.poll_read_tokio(cx, &mut tbuf) {
                Poll::Ready(Ok(())) => tbuf.filled().len(),
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        };
        // SAFETY: the filled bytes were initialized by the read above.
        unsafe { buf.advance(filled) };
        Poll::Ready(Ok(()))
    }
}

impl hyper::rt::Write for TelegramConnStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(self, cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_flush(self, cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_shutdown(self, cx)
    }
}

impl Connection for TelegramConnStream {
    fn connected(&self) -> Connected {
        match self {
            Self::Http(stream) => stream.connected(),
            Self::Https(stream) => stream.get_ref().0.connected(),
        }
    }
}
/// Scheme-routing connector for the Bot API client. `https` URIs are
/// resolved through the plain connector to a TCP stream and then wrapped in
/// a rustls TLS session (webpki-roots anchors); `http` URIs stay plaintext.
#[derive(Clone)]
struct TelegramConnector {
    http: HttpConnector,
    tls: tokio_rustls::TlsConnector,
}

impl TelegramConnector {
    fn new() -> Self {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let config = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let mut http = HttpConnector::new();
        // hyper-util's plain connector is http-only by default; https URIs
        // must be accepted here and routed into the TLS layer below.
        http.enforce_http(false);
        Self {
            http,
            tls: tokio_rustls::TlsConnector::from(Arc::new(config)),
        }
    }
}

/// Maps a hyper-util connect error to an `io::Error`, preserving the
/// underlying error kind (connection refused, timeout, ...) when the source
/// chain exposes one. Generic so the private hyper-util error type is never
/// named.
fn map_connect_error<E>(error: E) -> io::Error
where
    E: std::error::Error + Send + Sync + 'static,
{
    let kind = std::error::Error::source(&error)
        .and_then(|cause| cause.downcast_ref::<io::Error>())
        .map(io::Error::kind)
        .unwrap_or(io::ErrorKind::Other);
    io::Error::new(kind, error)
}

impl Service<Uri> for TelegramConnector {
    type Response = TelegramConnStream;
    type Error = io::Error;
    type Future =
        Pin<Box<dyn std::future::Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, uri: Uri) -> Self::Future {
        if uri.scheme_str() == Some("https") {
            let mut http = self.http.clone();
            let tls = self.tls.clone();
            Box::pin(async move {
                let tcp = http
                    .call(uri.clone())
                    .await
                    .map_err(map_connect_error)?
                    .into_inner();
                let host = uri.host().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "https URI has no host")
                })?;
                let server_name = rustls::pki_types::ServerName::try_from(host.to_string())
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidInput, "invalid TLS server name")
                    })?;
                let tls_stream = tls.connect(server_name, tcp).await?;
                Ok(TelegramConnStream::Https(Box::new(tls_stream)))
            })
        } else {
            let mut http = self.http.clone();
            Box::pin(async move {
                http.call(uri)
                    .await
                    .map(|stream| TelegramConnStream::Http(stream.into_inner()))
                    .map_err(map_connect_error)
            })
        }
    }
}

/// The minimal HTTP client surface the Bot API needs; the token lives only
/// inside the per-request URL and in this struct (redacted `Debug`).
pub struct TelegramApi {
    api_base: String,
    token: String,
    client: Client<TelegramConnector, Full<Bytes>>,
    request_timeout: Duration,
    max_429_retries: usize,
    max_429_backoff: Duration,
    max_5xx_retries: usize,
    max_response_body_bytes: u64,
}

impl std::fmt::Debug for TelegramApi {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TelegramApi")
            .field("api_base", &self.api_base)
            .field("token", &"REDACTED")
            .field("request_timeout", &self.request_timeout)
            .field("max_429_retries", &self.max_429_retries)
            .field("max_429_backoff", &self.max_429_backoff)
            .field("max_5xx_retries", &self.max_5xx_retries)
            .field("max_response_body_bytes", &self.max_response_body_bytes)
            .finish()
    }
}

impl TelegramApi {
    /// Builds the client from validated configuration. The request timeout
    /// always exceeds the long-poll timeout so a poll round is never cut
    /// short by the client itself.
    pub fn new(config: &TelegramConfig) -> Self {
        let connector = TelegramConnector::new();
        let client = Client::builder(TokioExecutor::new()).build(connector);
        Self {
            api_base: config.api_base.trim_end_matches('/').to_string(),
            token: config.bot_token.clone(),
            client,
            request_timeout: config.poll_timeout + Duration::from_secs(15),
            max_429_retries: config.max_429_retries,
            max_429_backoff: config.max_429_backoff,
            max_5xx_retries: config.max_5xx_retries,
            max_response_body_bytes: config.max_response_body_bytes as u64,
        }
    }

    /// Verifies the token and returns the bot account.
    pub async fn get_me(&self) -> Result<TgUser, TelegramError> {
        self.request("getMe", Value::Null).await
    }

    /// Long-polls for updates at `offset` (the next update_id to fetch) with
    /// the given timeout. Message and callback_query updates are requested.
    pub async fn get_updates(
        &self,
        offset: Option<i64>,
        timeout_secs: u64,
        limit: u64,
    ) -> Result<Vec<TgUpdate>, TelegramError> {
        let mut params = serde_json::Map::new();
        if let Some(offset) = offset {
            params.insert("offset".to_string(), json!(offset));
        }
        params.insert("timeout".to_string(), json!(timeout_secs));
        params.insert("limit".to_string(), json!(limit));
        params.insert(
            "allowed_updates".to_string(),
            json!(["message", "callback_query"]),
        );
        self.request("getUpdates", Value::Object(params)).await
    }

    /// Sends one plain-text message; `thread_id` targets a forum topic.
    pub async fn send_message(
        &self,
        chat_id: i64,
        thread_id: Option<i64>,
        text: &str,
    ) -> Result<TgSentMessage, TelegramError> {
        self.send_text(chat_id, thread_id, text, None, None).await
    }

    /// Sends one picker message as MarkdownV2. A parse error retries once as plain text.
    pub async fn send_message_with_keyboard(
        &self,
        chat_id: i64,
        thread_id: Option<i64>,
        text: &str,
        reply_markup: Value,
    ) -> Result<TgSentMessage, TelegramError> {
        match self
            .send_text(
                chat_id,
                thread_id,
                text,
                Some("MarkdownV2"),
                Some(&reply_markup),
            )
            .await
        {
            Err(error) if markdown_parse_error(&error) => {
                self.send_text(chat_id, thread_id, text, None, Some(&reply_markup))
                    .await
            }
            result => result,
        }
    }

    async fn send_text(
        &self,
        chat_id: i64,
        thread_id: Option<i64>,
        text: &str,
        parse_mode: Option<&str>,
        reply_markup: Option<&Value>,
    ) -> Result<TgSentMessage, TelegramError> {
        let mut params = serde_json::Map::new();
        params.insert("chat_id".to_string(), json!(chat_id));
        if let Some(thread_id) = thread_id {
            params.insert("message_thread_id".to_string(), json!(thread_id));
        }
        params.insert("text".to_string(), json!(text));
        if let Some(parse_mode) = parse_mode {
            params.insert("parse_mode".to_string(), json!(parse_mode));
        }
        if let Some(reply_markup) = reply_markup {
            params.insert("reply_markup".to_string(), reply_markup.clone());
        }
        self.request("sendMessage", Value::Object(params)).await
    }

    pub async fn answer_callback_query(
        &self,
        callback_id: &str,
        text: &str,
    ) -> Result<bool, TelegramError> {
        self.request(
            "answerCallbackQuery",
            json!({"callback_query_id": callback_id, "text": text}),
        )
        .await
    }

    pub async fn clear_reply_markup(
        &self,
        chat_id: i64,
        message_id: i64,
    ) -> Result<TgSentMessage, TelegramError> {
        self.request(
            "editMessageReplyMarkup",
            json!({
                "chat_id": chat_id,
                "message_id": message_id,
                "reply_markup": {"inline_keyboard": []}
            }),
        )
        .await
    }

    /// Edits one previously sent message (delta delivery).
    pub async fn send_chat_action(
        &self,
        chat_id: i64,
        thread_id: Option<i64>,
    ) -> Result<bool, TelegramError> {
        let mut params = json!({"chat_id":chat_id,"action":"typing"});
        if let Some(thread_id) = thread_id {
            params["message_thread_id"] = json!(thread_id);
        }
        self.request("sendChatAction", params).await
    }

    pub async fn send_message_draft(
        &self,
        chat_id: i64,
        thread_id: Option<i64>,
        text: &str,
    ) -> Result<bool, TelegramError> {
        let mut params = json!({"chat_id":chat_id,"draft_id":1,"text":text});
        if let Some(thread_id) = thread_id {
            params["message_thread_id"] = json!(thread_id);
        }
        self.request("sendMessageDraft", params).await
    }

    pub async fn delete_message(
        &self,
        chat_id: i64,
        message_id: i64,
    ) -> Result<bool, TelegramError> {
        self.request(
            "deleteMessage",
            json!({"chat_id":chat_id,"message_id":message_id}),
        )
        .await
    }

    pub async fn edit_message_text(
        &self,
        chat_id: i64,
        message_id: i64,
        text: &str,
    ) -> Result<TgSentMessage, TelegramError> {
        self.edit_text(chat_id, message_id, text, None).await
    }

    async fn edit_text(
        &self,
        chat_id: i64,
        message_id: i64,
        text: &str,
        parse_mode: Option<&str>,
    ) -> Result<TgSentMessage, TelegramError> {
        let mut params = serde_json::Map::new();
        params.insert("chat_id".to_string(), json!(chat_id));
        params.insert("message_id".to_string(), json!(message_id));
        params.insert("text".to_string(), json!(text));
        if let Some(parse_mode) = parse_mode {
            params.insert("parse_mode".to_string(), json!(parse_mode));
        }
        match self.request("editMessageText", Value::Object(params)).await {
            Err(TelegramError::Api {
                error_code: 400,
                description,
            }) if description.contains("message is not modified") => {
                Ok(TgSentMessage { message_id })
            }
            result => result,
        }
    }

    /// One typed call with the bounded retry policy (429/5xx budgets are
    /// independent and each bounded; everything else fails immediately).
    async fn request<T: DeserializeOwned>(
        &self,
        method: &str,
        params: Value,
    ) -> Result<T, TelegramError> {
        let mut remaining_429 = self.max_429_retries;
        let mut remaining_5xx = self.max_5xx_retries;
        loop {
            match self.request_once(method, &params).await {
                Ok(value) => return Ok(value),
                Err(TelegramError::RateLimited { retry_after }) if remaining_429 > 0 => {
                    remaining_429 -= 1;
                    let delay = self
                        .max_429_backoff
                        .min(Duration::from_secs(retry_after.max(1)));
                    tokio::time::sleep(delay).await;
                }
                Err(TelegramError::Server { .. }) if remaining_5xx > 0 => {
                    remaining_5xx -= 1;
                    // Capped exponential backoff: 250ms, 500ms, 1s, ...
                    let attempt = self.max_5xx_retries - remaining_5xx;
                    let delay = Duration::from_millis(250 * (1_u64 << attempt.min(4)));
                    tokio::time::sleep(delay).await;
                }
                Err(error) => return Err(error),
            }
        }
    }

    /// One unretried HTTP round trip.
    async fn request_once<T: DeserializeOwned>(
        &self,
        method: &str,
        params: &Value,
    ) -> Result<T, TelegramError> {
        // The token is part of the URL by Bot API protocol; the URL is never
        // logged or formatted into any error message.
        let url = format!("{}/bot{}/{}", self.api_base, self.token, method);
        let body = if params.is_null() {
            Bytes::new()
        } else {
            Bytes::from(serde_json::to_string(params).unwrap_or_else(|_| "{}".to_string()))
        };
        let request = HyperRequest::builder()
            .method("POST")
            .uri(&url)
            .header("content-type", "application/json")
            .body(Full::new(body))
            .map_err(|error| TelegramError::Transport(format!("build Bot API request: {error}")))?;
        let response = timeout(self.request_timeout, self.client.request(request))
            .await
            .map_err(|_| TelegramError::Transport("Bot API request timed out".to_string()))?
            .map_err(|error| {
                // Include the cause chain (for example the TLS handshake
                // reason) without ever formatting the request URL, which
                // carries the token.
                let mut message = format!("Bot API request failed: {error}");
                let mut source = std::error::Error::source(&error);
                while let Some(cause) = source {
                    message.push_str(&format!(": {cause}"));
                    source = cause.source();
                }
                TelegramError::Transport(message)
            })?;
        let status = response.status();
        // Collect the body under the configured cap: a body that exceeds it
        // (declared Content-Length or streamed chunks) aborts immediately
        // with a typed over-limit failure and is never buffered whole.
        let limited = http_body_util::Limited::new(
            response.into_body(),
            self.max_response_body_bytes as usize,
        );
        let bytes = timeout(
            self.request_timeout,
            http_body_util::BodyExt::collect(limited),
        )
        .await
        .map_err(|_| TelegramError::Transport("Bot API response timed out".to_string()))?
        .map_err(|error| {
            if error
                .downcast_ref::<http_body_util::LengthLimitError>()
                .is_some()
            {
                TelegramError::ResponseTooLarge {
                    limit: self.max_response_body_bytes,
                }
            } else {
                TelegramError::Transport(format!("read Bot API response: {error}"))
            }
        })?
        .to_bytes();
        if status == hyper::StatusCode::TOO_MANY_REQUESTS {
            // Prefer the body's retry_after hint; fall back to the header or 1.
            let retry_after = serde_json::from_slice::<ApiEnvelope<Value>>(&bytes)
                .ok()
                .and_then(|envelope| envelope.parameters)
                .and_then(|parameters| parameters.retry_after)
                .unwrap_or(1);
            return Err(TelegramError::RateLimited { retry_after });
        }
        if status.is_server_error() {
            return Err(TelegramError::Server {
                status: status.as_u16(),
            });
        }
        let envelope: ApiEnvelope<T> = serde_json::from_slice(&bytes).map_err(|error| {
            TelegramError::Transport(format!(
                "invalid Bot API response (HTTP {}): {error}",
                status.as_u16()
            ))
        })?;
        if envelope.ok {
            envelope.result.ok_or_else(|| {
                TelegramError::Transport("Bot API response omitted the result".to_string())
            })
        } else {
            match envelope.error_code {
                Some(429) => Err(TelegramError::RateLimited {
                    retry_after: envelope
                        .parameters
                        .and_then(|parameters| parameters.retry_after)
                        .unwrap_or(1),
                }),
                Some(error_code) => Err(TelegramError::Api {
                    error_code,
                    description: envelope.description.unwrap_or_default(),
                }),
                None => Err(TelegramError::Transport(
                    "Bot API error response omitted error_code".to_string(),
                )),
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Adapter: allowlists, envelope mapping, polling, commands, and delivery.
// ---------------------------------------------------------------------------

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use tokio::sync::{broadcast, watch};

use crate::AgentGatewayState;
use crate::domain::{InboundEnvelope, fnv1a64, timestamp};
use crate::gateway::store::{GatewayEvent, SessionRecord, SessionView};
use crate::gateway::telegram_render::{EventRenderer, RenderAction};
use crate::service::{AdmitError, AdmitRunRequest, TelegramApprovalPicker, failed_payload};

/// Delivery cursor consumer for the global getUpdates offset (hangs on the
/// control session).
pub(crate) const OFFSET_CONSUMER: &str = "telegram:offset";

/// Canonical session id for one (account, chat, thread) identity. Stable
/// across restarts; `/new` wipes and recreates the same id.
pub(crate) fn session_id_for(account: &str, chat_id: i64, thread_id: Option<i64>) -> String {
    let thread = thread_id.map(|id| id.to_string()).unwrap_or_default();
    format!("telegram:{account}:{chat_id}:{thread}")
}

/// The bot-owned control session that anchors transport-level cursors (the
/// getUpdates offset).
pub(crate) fn control_session_id(account: &str) -> String {
    format!("telegram-control:{account}")
}

/// Per-run delivery cursor consumer.
pub(crate) fn run_consumer(run_id: &str) -> String {
    format!("telegram:run:{run_id}")
}

/// Deny-by-default allowlists: every list starts empty and an empty list
/// denies everything.
struct Allowlist {
    accounts: Vec<String>,
    chats: Vec<i64>,
    users: Vec<i64>,
}

impl Allowlist {
    fn from_config(config: &TelegramConfig) -> Self {
        Self {
            accounts: config
                .allowed_accounts
                .iter()
                .map(|account| account.to_ascii_lowercase())
                .collect(),
            chats: config.allowed_chats.clone(),
            users: config.allowed_users.clone(),
        }
    }

    fn account_allowed(&self, username: &str) -> bool {
        self.accounts
            .iter()
            .any(|allowed| allowed == &username.to_ascii_lowercase())
    }

    fn chat_allowed(&self, chat_id: i64) -> bool {
        self.chats.contains(&chat_id)
    }

    fn user_allowed(&self, user_id: i64) -> bool {
        self.users.contains(&user_id)
    }
}

/// Bounded dedup windows for update_ids and (chat, message) keys; old
/// entries fall off so the memory footprint stays fixed.
struct DedupWindows {
    update_ids: VecDeque<i64>,
    message_keys: VecDeque<String>,
    capacity: usize,
}

impl DedupWindows {
    fn new(capacity: usize) -> Self {
        Self {
            update_ids: VecDeque::new(),
            message_keys: VecDeque::new(),
            capacity,
        }
    }

    /// Returns true when the update_id was already seen.
    fn seen_update(&mut self, update_id: i64) -> bool {
        if self.update_ids.contains(&update_id) {
            return true;
        }
        push_bounded(&mut self.update_ids, update_id, self.capacity);
        false
    }

    /// Returns true when the (chat, message) key was already seen.
    fn seen_message(&mut self, key: &str) -> bool {
        if self.message_keys.iter().any(|existing| existing == key) {
            return true;
        }
        push_bounded(&mut self.message_keys, key.to_string(), self.capacity);
        false
    }
}

fn push_bounded<T>(window: &mut VecDeque<T>, value: T, capacity: usize) {
    if window.len() >= capacity {
        window.pop_front();
    }
    window.push_back(value);
}

/// Parses one message text into a known command and its remaining content.
/// Only the four canonical commands are recognized; anything else (including
/// unknown `/x` tokens) is plain conversation text.
pub(crate) fn parse_command(text: &str) -> (Option<String>, String) {
    let workspace_text = text.trim_start();
    if let Some(rest) = workspace_text.strip_prefix('/') {
        let mut parts = rest.splitn(2, char::is_whitespace);
        let token = parts.next().unwrap_or_default();
        let name = token
            .split('@')
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase();
        if name == "workspace" {
            let args = parts.next().unwrap_or_default();
            return (Some(name), args.to_string());
        }
    }
    let trimmed = text.trim();
    if let Some(rest) = trimmed.strip_prefix('/') {
        let mut parts = rest.splitn(2, char::is_whitespace);
        let token = parts.next().unwrap_or_default();
        let args = parts.next().unwrap_or("").trim();
        let name = token
            .split('@')
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase();
        if matches!(
            name.as_str(),
            "new" | "stop" | "status" | "compact" | "approve" | "deny" | "approvals"
        ) {
            return (Some(name), args.to_string());
        }
    }
    (None, trimmed.to_string())
}

/// Normalizes one Telegram message into the canonical inbound envelope.
/// Non-text messages and messages without a sender are not user input.
pub(crate) fn envelope_from_message(
    update: &TgUpdate,
    message: &TgMessage,
    account: &str,
) -> Option<InboundEnvelope> {
    let from = message.from.as_ref()?;
    let content = message.text.clone().unwrap_or_default();
    if content.trim().is_empty() {
        return None;
    }
    // Private chats have no thread; group/supergroup topics are identified
    // by message_thread_id (the General topic has none). The identity is
    // stable because both dimensions come straight from the platform.
    let thread_id = match message.chat.chat_type.as_str() {
        "private" => None,
        _ => message.message_thread_id,
    };
    let (command, content) = parse_command(&content);
    Some(InboundEnvelope {
        platform: "telegram".to_string(),
        profile: "telegram".to_string(),
        account_id: account.to_string(),
        chat_id: message.chat.id.to_string(),
        thread_id: thread_id.map(|id| id.to_string()),
        user_id: from.id.to_string(),
        message_id: format!("{}:{}", message.chat.id, message.message_id),
        session_hint: None,
        content,
        attachments: Vec::new(),
        command,
        reply_to: None,
        received_at: timestamp(),
        metadata: json!({
            "update_id": update.update_id,
            "message_id": message.message_id,
            "chat_type": message.chat.chat_type,
            "is_topic_message": message.is_topic_message,
        }),
    })
}

/// Shared adapter runtime: the gateway state, the allowlist, the bounded
/// dedup windows, and the per-session active-run gate.
struct AdapterRuntime {
    state: AgentGatewayState,
    config: TelegramConfig,
    account: String,
    allowlist: Allowlist,
    dedup: DedupWindows,
    active_runs: Arc<Mutex<HashMap<String, String>>>,
    /// Per-session reset epochs: a renderer captures the epoch at spawn and
    /// aborts once `/new` bumps it, so an old renderer can never output
    /// into a recreated session.
    epochs: Arc<Mutex<EpochState>>,
    /// Metric: delivery cursor advance failures (at-least-once delivery
    /// hook — see [`advance_cursor`]). The bounded metrics registry's
    /// `agent_storage_ops_total{op="delivery.advance",outcome="error"}`
    /// counter is the source of truth for every storage command failure;
    /// this adapter-scoped counter mirrors the same events at the same call
    /// sites and exists so tests can observe one adapter's delivery health
    /// without scraping the registry.
    advance_failures: Arc<AtomicU64>,
}

/// Handle for one running Telegram adapter (poller task). Shutdown is
/// bounded: the stop signal is sent, the in-flight poll round finishes
/// within the client timeout, the final offset is persisted, and the join
/// waits at most the configured bound.
pub struct TelegramAdapter {
    stop: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
    processed: Arc<AtomicU64>,
    advance_failures: Arc<AtomicU64>,
}

impl TelegramAdapter {
    /// Number of updates fully handled so far (tests poll this).
    pub fn processed_updates(&self) -> u64 {
        self.processed.load(Ordering::SeqCst)
    }

    /// Metric: delivery cursor advance failures (at-least-once delivery).
    pub fn advance_failure_count(&self) -> u64 {
        self.advance_failures.load(Ordering::SeqCst)
    }

    /// Bounded graceful stop: signals the poller, waits at most 60s for the
    /// in-flight poll round and the final offset persist.
    pub async fn shutdown(self) {
        let _ = self.stop.send(true);
        let _ = tokio::time::timeout(std::time::Duration::from_secs(60), self.task).await;
    }
}

/// Starts the Telegram adapter: verifies the token via `getMe`, ensures the
/// control session, loads the persisted poll offset, and spawns the long
/// poll loop. The adapter shares the gateway's AgentService/store, so API
/// and Telegram traffic use the same sessions and runs.
pub async fn spawn_telegram_adapter(
    state: AgentGatewayState,
    config: TelegramConfig,
) -> Result<TelegramAdapter, String> {
    config
        .validate()
        .map_err(|error| format!("invalid Telegram configuration: {error}"))?;
    let api = TelegramApi::new(&config);
    let me = api
        .get_me()
        .await
        .map_err(|error| format!("telegram getMe failed: {error}"))?;
    let account = me
        .username
        .clone()
        .unwrap_or_else(|| format!("bot{}", me.id));
    ensure_control_session(&state, &account, me.id).await?;
    let offset = load_offset(&state, &account).await?;
    let (stop_tx, stop_rx) = watch::channel(false);
    let processed = Arc::new(AtomicU64::new(0));
    let advance_failures = Arc::new(AtomicU64::new(0));
    let task = tokio::spawn(run_poller(
        state,
        config,
        account,
        offset,
        stop_rx,
        Arc::clone(&processed),
        Arc::clone(&advance_failures),
    ));
    Ok(TelegramAdapter {
        stop: stop_tx,
        task,
        processed,
        advance_failures,
    })
}

/// Ensures the bot's control session exists (INSERT OR IGNORE semantics:
/// idempotent across restarts). It anchors the persisted getUpdates offset
/// cursor row.
async fn ensure_control_session(
    state: &AgentGatewayState,
    account: &str,
    bot_id: i64,
) -> Result<(), String> {
    let Some(persistence) = state.persistence() else {
        return Ok(());
    };
    let session_id = control_session_id(account);
    let model = state.config.model.clone();
    let account_for_block = account.to_string();
    let now = timestamp();
    let result = tokio::task::spawn_blocking(move || {
        let payload = json!({
            "id": session_id,
            "profile": "telegram",
            "platform": "telegram",
            "account_id": account_for_block,
            "chat_id": "",
            "thread_id": "",
            "user_id": bot_id.to_string(),
            "generation": 1,
            "system_prompt": "",
            "model": model,
            "provider": "",
            "toolset_hash": "",
            "metadata_json": "{}",
            "title": "telegram control",
            "end_reason": "",
            "now_ms": now as i64,
        });
        persistence.session_create(&payload).map(|_| ())
    })
    .await
    .map_err(|error| format!("control session worker failed: {error}"))?;
    result.map_err(|error| format!("create telegram control session: {error}"))
}

/// Loads the persisted getUpdates offset (0 when none was ever persisted).
async fn load_offset(state: &AgentGatewayState, account: &str) -> Result<Option<i64>, String> {
    let Some(persistence) = state.persistence() else {
        return Ok(None);
    };
    let data = persistence
        .delivery_get(&control_session_id(account), OFFSET_CONSUMER)
        .map_err(|error| format!("read telegram poll offset: {error}"))?;
    Ok(cursor_from_rows(&data))
}

/// Persists the getUpdates offset through the typed delivery cursor surface
/// (monotonic, so a stale process can never rewind the offset).
async fn persist_offset(
    state: &AgentGatewayState,
    account: &str,
    offset: i64,
) -> Result<(), String> {
    let Some(persistence) = state.persistence() else {
        return Ok(());
    };
    persistence
        .delivery_set(&control_session_id(account), OFFSET_CONSUMER, offset)
        .map(|_| ())
        .map_err(|error| error.to_string())
}

/// The long-poll loop: getUpdates with offset management, bounded dedup,
/// allowlist gating, command/plain-text dispatch, and offset persistence
/// after every batch and on graceful stop.
async fn run_poller(
    state: AgentGatewayState,
    config: TelegramConfig,
    account: String,
    mut offset: Option<i64>,
    stop: watch::Receiver<bool>,
    processed: Arc<AtomicU64>,
    advance_failures: Arc<AtomicU64>,
) {
    let api = TelegramApi::new(&config);
    let mut runtime = AdapterRuntime {
        state: state.clone(),
        config: config.clone(),
        account: account.clone(),
        allowlist: Allowlist::from_config(&config),
        dedup: DedupWindows::new(config.dedup_capacity),
        active_runs: Arc::new(Mutex::new(HashMap::new())),
        epochs: Arc::new(Mutex::new(EpochState::default())),
        advance_failures,
    };
    let poll_timeout_secs = config.poll_timeout.as_secs().max(1);
    // Restart resume: after a crash the poll offset skips the interrupted
    // update, so its run exists only in durable state. Any event left
    // undelivered (delivery cursor < retained high-water) is rendered now.
    resume_undelivered(&mut runtime).await;
    // First boot without a persisted offset: by default drain pending
    // updates (queued while the bot was offline) without processing them,
    // so old updates are never replayed into sessions. Disable
    // drop_pending_updates to process them.
    if offset.is_none() && config.drop_pending_updates {
        match drop_pending_updates(&api, &stop).await {
            DrainOutcome::Drained(watermark) => {
                // Fail-closed: the drained watermark is persisted BEFORE
                // anything is processed, so a crash can never re-fetch and
                // replay the drained queue.
                if let Err(error) = persist_offset(&state, &account, watermark).await {
                    tracing::error!(
                        "telegram pending-update drain watermark could not be persisted: {error}; \
                         the adapter is disabled for this process (fail-closed)"
                    );
                    return;
                }
                offset = Some(watermark);
            }
            DrainOutcome::Empty => {
                // Nothing was queued; no watermark to confirm. Staying at
                // None keeps the first-boot semantics for the next restart.
            }
            DrainOutcome::Failed => {
                // Fail-closed: a drain that could not confirm the pending
                // queue must never fall through to the normal poll (which
                // would process exactly those unconfirmed updates). The
                // adapter degrades for this process and the next boot
                // re-attempts the drain.
                tracing::error!(
                    "telegram pending-update drain failed after bounded retries; \
                     the adapter is disabled for this process (fail-closed: pending updates are \
                     never processed unconfirmed)"
                );
                return;
            }
        }
    }
    let mut unauthorized_streak = 0usize;
    loop {
        if *stop.borrow() {
            break;
        }
        match api.get_updates(offset, poll_timeout_secs, 50).await {
            Ok(updates) => {
                unauthorized_streak = 0;
                for update in updates {
                    if *stop.borrow() {
                        break;
                    }
                    if offset.is_some_and(|base| update.update_id < base) {
                        continue;
                    }
                    if runtime.dedup.seen_update(update.update_id) {
                        continue;
                    }
                    handle_update(&mut runtime, &api, &update).await;
                    processed.fetch_add(1, Ordering::SeqCst);
                    offset = Some(update.update_id + 1);
                }
                // Persist after every batch so a crash re-fetches at most the
                // last batch (message-level idempotency covers the rest). A
                // first boot that never established an offset persists
                // nothing (fail-closed first-boot semantics).
                if let Some(offset) = offset
                    && let Err(error) = persist_offset(&state, &account, offset).await
                {
                    tracing::warn!("telegram poll offset could not be persisted: {error}");
                }
                // Pace poll rounds even when the fixture responds instantly;
                // the long poll itself already bounded the wait on real
                // Telegram, so this only prevents a hot loop.
                tokio::time::sleep(config.poll_interval).await;
            }
            Err(TelegramError::Api {
                error_code: 401, ..
            }) => {
                // Bounded circuit breaker: an unauthorized token will never
                // succeed, so stop polling instead of looping forever. The
                // API gateway keeps serving; the adapter is disabled for
                // this process.
                unauthorized_streak += 1;
                tracing::warn!(
                    "telegram adapter unauthorized (HTTP 401) {} consecutive failure(s); \
                     check the bot token",
                    unauthorized_streak
                );
                if unauthorized_streak >= config.unauthorized_failure_bound {
                    tracing::warn!(
                        "telegram adapter disabled after {} unauthorized failures",
                        unauthorized_streak
                    );
                    break;
                }
                tokio::time::sleep(config.poll_interval).await;
            }
            Err(TelegramError::Transport(error)) => {
                tracing::warn!("telegram poll transport failure: {error}");
                tokio::time::sleep(config.poll_interval).await;
            }
            Err(TelegramError::Server { status }) => {
                tracing::warn!("telegram poll server failure (HTTP {status})");
                tokio::time::sleep(config.poll_interval).await;
            }
            Err(error) => {
                tracing::warn!("telegram poll failed: {error}");
                tokio::time::sleep(config.poll_interval).await;
            }
        }
    }
    // Final persist on graceful stop: no update older than this offset can
    // be re-fetched after restart. Only a real offset is written: a first
    // boot that never established one (for example a failed drain) writes
    // nothing, so the next boot re-runs the drain instead of bypassing it.
    if let Some(offset) = offset
        && let Err(error) = persist_offset(&state, &account, offset).await
    {
        tracing::warn!("telegram poll offset could not be persisted on stop: {error}");
    }
}

/// Outcome of one first-boot pending-update drain.
enum DrainOutcome {
    /// The queue was drained; `watermark` is the next offset to poll from
    /// and must be persisted before anything is processed.
    Drained(i64),
    /// The queue was empty; there is no watermark to confirm.
    Empty,
    /// Every bounded attempt failed; the adapter must not process updates
    /// it could not confirm (fail-closed).
    Failed,
}

/// Bounds for the first-boot drain: at most [`DRAIN_ROUND_BOUND`] rounds,
/// each with at most [`DRAIN_ATTEMPTS_PER_ROUND`] attempts (the client adds
/// its own bounded 5xx budget per attempt).
const DRAIN_ROUND_BOUND: usize = 100;
const DRAIN_ATTEMPTS_PER_ROUND: usize = 3;

/// Drains the pending-update queue on first boot without processing it
/// (bounded rounds; the offset advances past every drained update so they
/// are never re-fetched). Fail-closed: a round that fails after its bounded
/// attempts returns [`DrainOutcome::Failed`] so the poller never falls
/// through to processing the unconfirmed queue.
async fn drop_pending_updates(api: &TelegramApi, stop: &watch::Receiver<bool>) -> DrainOutcome {
    let mut drain_offset = None;
    for _round in 0..DRAIN_ROUND_BOUND {
        if *stop.borrow() {
            return DrainOutcome::Empty;
        }
        let mut round_ok = false;
        for attempt in 0..DRAIN_ATTEMPTS_PER_ROUND {
            if *stop.borrow() {
                return DrainOutcome::Empty;
            }
            match api.get_updates(drain_offset, 0, 50).await {
                Ok(updates) => {
                    if let Some(last) = updates.last() {
                        drain_offset = Some(last.update_id + 1);
                    } else {
                        // The queue is empty: nothing further to confirm.
                        return match drain_offset {
                            Some(watermark) => DrainOutcome::Drained(watermark),
                            None => DrainOutcome::Empty,
                        };
                    }
                    round_ok = true;
                    break;
                }
                Err(error) => {
                    tracing::warn!(
                        "telegram pending-update drain attempt {} failed: {error}",
                        attempt + 1
                    );
                    if attempt + 1 < DRAIN_ATTEMPTS_PER_ROUND {
                        tokio::time::sleep(Duration::from_millis(200)).await;
                    }
                }
            }
        }
        if !round_ok {
            return DrainOutcome::Failed;
        }
    }
    tracing::warn!("telegram pending-update drain hit its round bound");
    drain_offset
        .map(DrainOutcome::Drained)
        .unwrap_or(DrainOutcome::Empty)
}

/// Per-session reset-epoch state with a live-renderer reference count.
///
/// `/new` bumps the epoch; every renderer captures the epoch at spawn and
/// releases its reference when it ends. The entry is removed when the last
/// renderer of a session ends (or when a `/new` finds no live renderer), so
/// the map stays bounded while generations stay monotonic for every
/// renderer that could still be alive: the entry exists whenever any
/// renderer holds a reference, and a bump under the same lock always moves
/// the value past every captured epoch.
#[derive(Default)]
struct EpochState {
    epochs: HashMap<String, EpochEntry>,
}

#[derive(Default)]
struct EpochEntry {
    epoch: u64,
    renderers: usize,
}

/// Captures the session's current reset epoch and holds a renderer
/// reference (released by [`epoch_release`] when the renderer ends).
fn epoch_capture(epochs: &Arc<Mutex<EpochState>>, session_id: &str) -> u64 {
    let mut state = epochs.lock().expect("epochs lock");
    let entry = state.epochs.entry(session_id.to_string()).or_default();
    entry.renderers += 1;
    entry.epoch
}

/// Releases one renderer reference; the session entry is removed when the
/// last renderer ends (bounded epoch state).
fn epoch_release(epochs: &Arc<Mutex<EpochState>>, session_id: &str) {
    let mut state = epochs.lock().expect("epochs lock");
    let remove = match state.epochs.get_mut(session_id) {
        Some(entry) => {
            entry.renderers = entry.renderers.saturating_sub(1);
            entry.renderers == 0
        }
        None => false,
    };
    if remove {
        state.epochs.remove(session_id);
    }
}

/// Bumps the session's reset epoch. When no renderer is alive the bumped
/// entry has nothing left to protect and is dropped immediately (bounded
/// state); while any renderer holds a reference the entry stays, so the
/// bump is monotonic against every captured epoch.
fn epoch_bump(epochs: &Arc<Mutex<EpochState>>, session_id: &str) {
    let mut state = epochs.lock().expect("epochs lock");
    let entry = state.epochs.entry(session_id.to_string()).or_default();
    entry.epoch += 1;
    if entry.renderers == 0 {
        state.epochs.remove(session_id);
    }
}

/// The poller's per-session active-run gate with RAII release: the entry is
/// removed on every exit path, including a panicking renderer task. The
/// removal is a compare-and-remove of THIS renderer's own run id, so a
/// late drop (for example an old renderer draining after `/new`) can never
/// delete the gate of a later run in the same session.
struct GateGuard {
    active_runs: Arc<Mutex<HashMap<String, String>>>,
    epochs: Arc<Mutex<EpochState>>,
    session_id: String,
    run_id: String,
}

impl Drop for GateGuard {
    fn drop(&mut self) {
        let mut runs = self.active_runs.lock().expect("active runs lock");
        if runs.get(&self.session_id).map(String::as_str) == Some(self.run_id.as_str()) {
            runs.remove(&self.session_id);
        }
        drop(runs);
        // The renderer ended: release its epoch reference (the session
        // entry is removed when the last renderer ends).
        epoch_release(&self.epochs, &self.session_id);
    }
}

/// Parses the canonical telegram session id back into chat/thread identity
/// (`telegram:<account>:<chat>:<thread>`); `None` for non-telegram ids (for
/// example the bot's control session).
fn parse_session_identity(session_id: &str) -> Option<(i64, Option<i64>)> {
    let rest = session_id.strip_prefix("telegram:")?;
    let mut parts = rest.splitn(3, ':');
    let _account = parts.next()?;
    let chat_id = parts.next()?.parse::<i64>().ok()?;
    let thread = parts.next().unwrap_or("");
    let thread_id = if thread.is_empty() {
        None
    } else {
        Some(thread.parse::<i64>().ok()?)
    };
    Some((chat_id, thread_id))
}

/// Renders any events left undelivered before the previous process stopped:
/// for every telegram session, every run whose delivery cursor trails its
/// retained high-water gets a fresh renderer (the live path would never
/// touch it again, and restart must not lose output).
async fn resume_undelivered(runtime: &mut AdapterRuntime) {
    let sessions = {
        let store = runtime.state.store.read();
        store
            .sessions
            .values()
            .filter(|session| session.view.source == "telegram")
            .filter_map(|session| {
                let identity = parse_session_identity(&session.view.id)?;
                Some((session.view.id.clone(), identity.0, identity.1))
            })
            .collect::<Vec<_>>()
    };
    for (session_id, chat_id, thread_id) in sessions {
        let runs = {
            let store = runtime.state.store.read();
            store
                .runs
                .values()
                .filter(|run| run.session_id == session_id)
                .map(|run| run.run_id.clone())
                .collect::<Vec<_>>()
        };
        for run_id in runs {
            let consumer = run_consumer(&run_id);
            let cursor = load_cursor(&runtime.state, &session_id, &consumer).await;
            let high_water = {
                let store = runtime.state.store.read();
                store
                    .runs
                    .get(&run_id)
                    .map(|run| run.events.iter().map(|event| event.seq).max().unwrap_or(0) as i64)
                    .unwrap_or(0)
            };
            if high_water > cursor {
                runtime
                    .active_runs
                    .lock()
                    .expect("active runs lock")
                    .insert(session_id.clone(), run_id.clone());
                spawn_run_renderer(
                    &runtime.state,
                    &runtime.config,
                    &session_id,
                    run_id,
                    chat_id,
                    thread_id,
                    Arc::clone(&runtime.active_runs),
                    Arc::clone(&runtime.epochs),
                    Arc::clone(&runtime.advance_failures),
                );
            }
        }
    }
}

/// One update: envelope, allowlist gates, dedup, then command or admission.
async fn handle_update(runtime: &mut AdapterRuntime, api: &TelegramApi, update: &TgUpdate) {
    if let Some(query) = &update.callback_query {
        handle_approval_callback(runtime, api, query).await;
        return;
    }
    let Some(message) = &update.message else {
        return;
    };
    let Some(envelope) = envelope_from_message(update, message, &runtime.account) else {
        return;
    };
    // Deny-by-default allowlists; denied updates are dropped silently (the
    // offset still advances, so they are not re-fetched forever).
    if !runtime.allowlist.account_allowed(&runtime.account) {
        tracing::debug!("telegram account not allowed; update dropped");
        return;
    }
    let chat_id = message.chat.id;
    if !runtime.allowlist.chat_allowed(chat_id) {
        tracing::debug!(chat_id, "telegram chat not allowed; update dropped");
        return;
    }
    let Some(from) = &message.from else {
        return;
    };
    if !runtime.allowlist.user_allowed(from.id) {
        tracing::debug!(
            user_id = from.id,
            "telegram user not allowed; update dropped"
        );
        return;
    }
    let message_key = format!("{}:{}", chat_id, message.message_id);
    if runtime.dedup.seen_message(&message_key) {
        return;
    }
    let session_id = session_id_for(&runtime.account, chat_id, message.message_thread_id);
    match envelope.command.as_deref() {
        Some("new") => {
            cmd_new(
                runtime,
                api,
                &envelope,
                chat_id,
                message.message_thread_id,
                &session_id,
            )
            .await
        }
        Some("workspace") => {
            cmd_workspace(
                runtime,
                api,
                &envelope,
                chat_id,
                message.message_thread_id,
                &session_id,
            )
            .await
        }
        Some("stop") => {
            cmd_stop(
                runtime,
                api,
                chat_id,
                message.message_thread_id,
                &session_id,
            )
            .await
        }
        Some("status") => {
            cmd_status(
                runtime,
                api,
                chat_id,
                message.message_thread_id,
                &session_id,
            )
            .await
        }
        Some("compact") => {
            let service = runtime.state.service();
            let compact_session_id = session_id.clone();
            let result = tokio::task::spawn_blocking(move || {
                service.compact_session_explicit(&compact_session_id)
            })
            .await;
            let response_text = match result {
                Ok(Ok(result)) => format!(
                    "Compaction {} at generation {}.",
                    result["status"].as_str().unwrap_or("finished"),
                    result["generation"].as_i64().unwrap_or_default(),
                ),
                Ok(Err(error)) => format!("Compaction failed [{}]: {}", error.code, error.message),
                Err(error) => {
                    let safe =
                        crate::service::CompactionError::from_rss("internal", error.to_string());
                    format!("Compaction failed [{}]: {}", safe.code, safe.message)
                }
            };
            let _ = reply(api, chat_id, message.message_thread_id, &response_text).await;
        }
        Some("approvals") => {
            cmd_list_approvals(
                runtime,
                api,
                chat_id,
                message.message_thread_id,
                &session_id,
                &envelope.user_id,
            )
            .await
        }
        Some("approve") | Some("deny") => {
            cmd_approval(
                runtime,
                api,
                chat_id,
                message.message_thread_id,
                ApprovalCommand {
                    session_id: &session_id,
                    user_id: &envelope.user_id,
                    approval_arguments: &envelope.content,
                    approved: envelope.command.as_deref() == Some("approve"),
                },
            )
            .await
        }
        _ => {
            admit_text(
                runtime,
                api,
                &envelope,
                &session_id,
                chat_id,
                message.message_thread_id,
            )
            .await
        }
    }
}

/// One bounded plain-text reply to the chat (thread-aware).
async fn reply(
    api: &TelegramApi,
    chat_id: i64,
    thread_id: Option<i64>,
    text: &str,
) -> Result<(), TelegramError> {
    api.send_message(chat_id, thread_id, text).await.map(|_| ())
}

/// The session's active run for command targeting (`/stop`, `/new`): the
/// gated run wins; a gate-less fallback scans the store for started/stopping
/// runs and picks the most recently active one (deterministic restart
/// recovery path — terminal runs never qualify).
fn session_active_run(
    active_runs: &Arc<Mutex<HashMap<String, String>>>,
    store: &crate::gateway::store::GatewayStore,
    session_id: &str,
) -> Option<String> {
    if let Some(run_id) = active_runs
        .lock()
        .expect("active runs lock")
        .get(session_id)
    {
        return Some(run_id.clone());
    }
    store
        .runs
        .values()
        .filter(|run| run.session_id == session_id)
        .filter(|run| matches!(run.status.as_str(), "started" | "stopping"))
        .max_by_key(|run| run.events.last().map(|event| event.timestamp).unwrap_or(0))
        .map(|run| run.run_id.clone())
}

/// `/new`: wipes the conversation (typed cascade delete) and recreates the
/// same deterministic session id, so the identity stays stable across
/// restarts while the history starts fresh.
async fn cmd_new(
    runtime: &AdapterRuntime,
    api: &TelegramApi,
    envelope: &InboundEnvelope,
    chat_id: i64,
    thread_id: Option<i64>,
    session_id: &str,
) {
    // 1. Typed cancel of the session's active run (if any), then a bounded
    //    wait for its terminal transition BEFORE anything is deleted. The
    //    session gate is held for the whole reset so no new run can be
    //    admitted mid-reset.
    let gated = runtime
        .active_runs
        .lock()
        .expect("active runs lock")
        .get(session_id)
        .cloned();
    let gate_was_held = gated.is_some();
    let run_id = gated.or_else(|| {
        // Restart fallback: the gate is in-memory, so scan the store for an
        // active run of the session (a run without a live service handle
        // reports None from stop() and the reset proceeds).
        let store = runtime.state.store.read();
        session_active_run(&runtime.active_runs, &store, session_id)
    });
    if let Some(run_id) = &run_id {
        runtime
            .active_runs
            .lock()
            .expect("active runs lock")
            .insert(session_id.to_string(), run_id.clone());
    }
    let mut stopped = true;
    if let Some(run_id) = run_id {
        match runtime.state.service().stop(&run_id).as_deref() {
            Some("stopping") | Some("started") => {
                let _ = reply(api, chat_id, thread_id, "Stopping the active run.").await;
                stopped =
                    wait_for_run_terminal(&runtime.state, &run_id, runtime.config.new_wait_timeout)
                        .await;
            }
            Some(_) => {
                // Already terminal (or stopping); nothing to wait for.
                stopped = true;
            }
            None => {
                // No live handle (for example a recovered run after a
                // restart): the durable run is not cancellable in this
                // process; the reset proceeds.
                stopped = true;
            }
        }
    }
    if !stopped {
        // Typed failure: the run did not reach terminal within the bound.
        // Nothing was deleted; the session and its run stay untouched and
        // the old renderer keeps delivering.
        let _ = reply(
            api,
            chat_id,
            thread_id,
            "Could not stop the active run; the conversation is unchanged. Try /stop and /new again.",
        )
        .await;
        if !gate_was_held {
            runtime
                .active_runs
                .lock()
                .expect("active runs lock")
                .remove(session_id);
        }
        return;
    }

    // 2. Invalidate any surviving old renderer: the epoch check aborts its
    //    in-flight output (including the final flush), so nothing from the
    //    old run can land in the recreated session.
    epoch_bump(&runtime.epochs, session_id);

    // 3. Cascade delete + recreate (same deterministic session id).
    let state = runtime.state.clone();
    let session_id_for_block = session_id.to_string();
    let account_for_block = envelope.account_id.clone();
    let user_id_for_block = envelope.user_id.clone();
    let chat_id_for_block = envelope.chat_id.clone();
    let thread_id_for_block = envelope.thread_id.clone().unwrap_or_default();
    let model = state.config.model.clone();
    let provider = state
        .config
        .provider
        .clone()
        .filter(|provider| !provider.is_empty());
    let now = timestamp();
    let result = tokio::task::spawn_blocking(move || -> Result<(), String> {
        let mut store = state.store.write();
        let persistence = state.service.persistence_handle();
        // Only a session that exists is reset: on a fresh chat there is
        // nothing to cascade (session.delete on a missing session is a
        // typed error).
        if store.sessions.contains_key(&session_id_for_block) {
            // Mirror the durable cascade in memory: the session and its
            // runs go away together (the DB cascade removes
            // messages/events/cursors too).
            let removed_runs = store
                .runs
                .iter()
                .filter(|(_, run)| run.session_id == session_id_for_block)
                .map(|(run_id, _)| run_id.clone())
                .collect::<Vec<_>>();
            for run_id in removed_runs {
                store.runs.remove(&run_id);
            }
            if let Some(persistence) = persistence.as_ref() {
                persistence
                    .session_delete(&session_id_for_block)
                    .map_err(|error| error.to_string())?;
            }
            store.sessions.remove(&session_id_for_block);
        }
        if let Some(persistence) = persistence.as_ref() {
            let payload = json!({
                "id": session_id_for_block,
                "profile": "telegram",
                "platform": "telegram",
                "account_id": account_for_block,
                "chat_id": chat_id_for_block,
                "thread_id": thread_id_for_block,
                "user_id": user_id_for_block,
                "generation": 1,
                "system_prompt": "",
                "model": model,
                "provider": provider.as_deref().unwrap_or_default(),
                "toolset_hash": "",
                "metadata_json": "{}",
                "title": "",
                "end_reason": "",
                "now_ms": now as i64,
            });
            persistence
                .session_create(&payload)
                .map_err(|error| error.to_string())?;
        }
        store.sessions.insert(
            session_id_for_block.clone(),
            SessionRecord {
                view: SessionView {
                    id: session_id_for_block.clone(),
                    object: "hermes.session".to_string(),
                    title: None,
                    model,
                    provider: provider.clone(),
                    source: "telegram".to_string(),
                    system_prompt: None,
                    workspace: None,
                    created_at: now,
                    updated_at: now,
                    message_count: 0,
                    end_reason: None,
                },
                messages: Vec::new(),
            },
        );
        Ok(())
    })
    .await;
    // The recreated session starts with an empty gate.
    runtime
        .active_runs
        .lock()
        .expect("active runs lock")
        .remove(session_id);
    match result {
        Ok(Ok(())) => {
            let _ = reply(api, chat_id, thread_id, "New conversation started.").await;
        }
        _ => {
            let _ = reply(api, chat_id, thread_id, "Could not reset the conversation.").await;
        }
    }
}

/// Polls the in-memory store until the run reaches a terminal status (or
/// disappears), returning false when the bound expires first.
async fn wait_for_run_terminal(state: &AgentGatewayState, run_id: &str, bound: Duration) -> bool {
    let deadline = tokio::time::Instant::now() + bound;
    loop {
        let terminal =
            state.store.read().runs.get(run_id).is_none_or(|run| {
                matches!(run.status.as_str(), "completed" | "failed" | "cancelled")
            });
        if terminal {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn cmd_workspace(
    runtime: &AdapterRuntime,
    api: &TelegramApi,
    envelope: &InboundEnvelope,
    chat_id: i64,
    thread_id: Option<i64>,
    session_id: &str,
) {
    if let Err(error) = ensure_session(
        &runtime.state,
        session_id,
        &envelope.account_id,
        &envelope.chat_id,
        envelope.thread_id.as_deref(),
        &envelope.user_id,
    )
    .await
    {
        tracing::warn!("telegram workspace session creation failed: {error}");
        let _ = reply(
            api,
            chat_id,
            thread_id,
            "Storage is unavailable; try again shortly.",
        )
        .await;
        return;
    }
    match runtime
        .state
        .service()
        .bind_session_workspace(session_id, envelope.content.clone())
        .await
    {
        Ok(_) => {
            let _ = reply(api, chat_id, thread_id, "Workspace updated.").await;
        }
        Err(AdmitError::ActiveRun) => {
            let _ = reply(
                api,
                chat_id,
                thread_id,
                "A run is active; workspace was not changed.",
            )
            .await;
        }
        Err(AdmitError::SessionNotFound) => {
            let _ = reply(
                api,
                chat_id,
                thread_id,
                "No conversation is available in this chat.",
            )
            .await;
        }
        Err(AdmitError::Persistence(message)) => {
            tracing::warn!("telegram workspace persistence failed: {message}");
            let _ = reply(
                api,
                chat_id,
                thread_id,
                "Storage is unavailable; try again shortly.",
            )
            .await;
        }
        Err(error) => {
            let _ = reply(
                api,
                chat_id,
                thread_id,
                &format!("Workspace selection rejected: {error}."),
            )
            .await;
        }
    }
}

/// `/approvals`: show pending approvals for this allowlisted chat session.
async fn cmd_list_approvals(
    runtime: &AdapterRuntime,
    api: &TelegramApi,
    chat_id: i64,
    thread_id: Option<i64>,
    session_id: &str,
    actor_id: &str,
) {
    let run_id = {
        let store = runtime.state.store.read();
        session_active_run(&runtime.active_runs, &store, session_id)
    };
    let Some(run_id) = run_id else {
        let _ = reply(api, chat_id, thread_id, "No active run in this chat.").await;
        return;
    };
    let service = runtime.state.service();
    let expected_session_id = session_id.to_string();
    let expected_actor_id = actor_id.to_string();
    let lookup_run_id = run_id.clone();
    let result = tokio::task::spawn_blocking(move || {
        service.pending_approvals_for_actor(
            &lookup_run_id,
            &expected_session_id,
            &expected_actor_id,
        )
    })
    .await;
    let text = match result {
        Ok(Ok(approvals)) if approvals.is_empty() => "No pending approvals.".to_string(),
        Ok(Ok(approvals)) => {
            let mut lines = vec!["Pending approvals:".to_string()];
            for approval in approvals.iter().take(5) {
                let id = approval
                    .get("approval_id")
                    .and_then(Value::as_str)
                    .unwrap_or("unavailable");
                let tool = approval
                    .get("tool_name")
                    .and_then(Value::as_str)
                    .unwrap_or("tool");
                let risk = approval
                    .get("risk_class")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown");
                let preview = approval
                    .get("preview")
                    .and_then(Value::as_str)
                    .filter(|preview| !preview.trim().is_empty())
                    .unwrap_or("Action preview unavailable; do not approve this action.");
                lines.push(format!("{id} — {tool} ({risk})\n{preview}"));
            }
            if approvals.len() > 5 {
                lines.push(format!(
                    "{} additional pending approval(s).",
                    approvals.len() - 5
                ));
            }
            lines.join("\n")
        }
        _ => "Pending approvals are unavailable for this run.".to_string(),
    };
    for chunk in crate::gateway::chunk_text(&text) {
        let _ = reply(api, chat_id, thread_id, &chunk).await;
    }
}

/// Parse the single approval-id token of `/approve` and `/deny`.
///
/// The prefix is only a syntax check. The durable row, run, session, owner and
/// picker binding decide whether the decision is authorized; a delegation id
/// grants nothing by itself.
fn approval_command_target(arguments: &str) -> Option<&str> {
    let mut tokens = arguments.split_whitespace();
    let token = tokens.next()?;
    if tokens.next().is_some() || token.len() > 512 {
        return None;
    }
    if token.starts_with("guardian-approval:") || token.starts_with("acp-delegation:") {
        Some(token)
    } else {
        None
    }
}

fn callback_decision(data: &str) -> Option<(bool, &str)> {
    let (approved, run_id) = if let Some(run_id) = data.strip_prefix("a:") {
        (true, run_id)
    } else {
        let run_id = data.strip_prefix("d:")?;
        (false, run_id)
    };
    if run_id.is_empty()
        || run_id.len() + 2 > 64
        || !run_id
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && byte != b':')
    {
        return None;
    }
    Some((approved, run_id))
}

fn message_thread(message: &TgMessage) -> Option<i64> {
    match message.chat.chat_type.as_str() {
        "private" => None,
        _ => message.message_thread_id,
    }
}

/// Resolves only the approval bound to this exact picker message.
#[derive(Clone, Copy, PartialEq, Eq)]
enum PickerClose {
    Delete,
    Clear,
    Leave,
}

async fn close_bound_picker(api: &TelegramApi, chat_id: i64, message_id: i64, close: PickerClose) {
    match close {
        PickerClose::Leave => {}
        PickerClose::Clear => {
            let _ = api.clear_reply_markup(chat_id, message_id).await;
        }
        PickerClose::Delete => {
            if api.delete_message(chat_id, message_id).await.is_err() {
                let _ = api.clear_reply_markup(chat_id, message_id).await;
            }
        }
    }
}

async fn handle_approval_callback(
    runtime: &AdapterRuntime,
    api: &TelegramApi,
    query: &TgCallbackQuery,
) {
    let refuse = "No matching pending approval was found in this chat.";
    let Some((approved, callback_run_id)) = query.data.as_deref().and_then(callback_decision)
    else {
        let _ = api.answer_callback_query(&query.id, refuse).await;
        return;
    };
    let Some(message) = query.message.as_ref() else {
        let _ = api.answer_callback_query(&query.id, refuse).await;
        return;
    };
    if !runtime.allowlist.user_allowed(query.from.id)
        || !runtime.allowlist.chat_allowed(message.chat.id)
    {
        let _ = api.answer_callback_query(&query.id, refuse).await;
        return;
    }
    let thread_id = message_thread(message);
    let session_id = session_id_for(&runtime.account, message.chat.id, thread_id);
    let owner_id = query.from.id.to_string();
    let Some(picker) = runtime
        .state
        .service()
        .telegram_approval_picker(message.chat.id, message.message_id)
    else {
        let _ = api.answer_callback_query(&query.id, refuse).await;
        let _ = api
            .clear_reply_markup(message.chat.id, message.message_id)
            .await;
        return;
    };
    if picker.run_id != callback_run_id
        || picker.account != runtime.account
        || picker.session_id != session_id
        || picker.chat_id != message.chat.id
        || picker.thread_id != thread_id
        || picker.owner_user_id != owner_id
        || picker.message_id != message.message_id
    {
        let _ = api.answer_callback_query(&query.id, refuse).await;
        return;
    }
    let decision = if approved { "approved" } else { "denied" }.to_string();
    let service = runtime.state.service();
    let run_id = picker.run_id.clone();
    let approval_id = picker.approval_id.clone();
    let resolver = format!("telegram:{owner_id}");
    let expected_session_id = session_id.clone();
    let result = tokio::task::spawn_blocking(move || {
        service.resolve_pending_approval(
            &run_id,
            &approval_id,
            &decision,
            &resolver,
            Some(&expected_session_id),
        )
    })
    .await;
    let (text, close) = match result {
        Ok(Ok(())) if approved => ("Approval recorded for this action.", PickerClose::Delete),
        Ok(Ok(())) => (
            "Denial recorded; this action will not run.",
            PickerClose::Clear,
        ),
        Ok(Err("approval_not_pending" | "approval_expired" | "run_not_active")) => {
            (refuse, PickerClose::Clear)
        }
        _ => (refuse, PickerClose::Leave),
    };
    let _ = api.answer_callback_query(&query.id, text).await;
    if close == PickerClose::Leave {
        return;
    }
    let _ = runtime
        .state
        .service()
        .take_telegram_approval_picker(message.chat.id, message.message_id);
    close_bound_picker(api, message.chat.id, message.message_id, close).await;
}

struct ApprovalCommand<'a> {
    session_id: &'a str,
    user_id: &'a str,
    approval_arguments: &'a str,
    approved: bool,
}

/// `/approve <id>` and `/deny <id>` resolve only an active approval owned by
/// this allowlisted chat's exact session.
async fn cmd_approval(
    runtime: &AdapterRuntime,
    api: &TelegramApi,
    chat_id: i64,
    thread_id: Option<i64>,
    command: ApprovalCommand<'_>,
) {
    let Some(approval_id) = approval_command_target(command.approval_arguments) else {
        let _ = reply(
            api,
            chat_id,
            thread_id,
            "Use /approve <approval-id> or /deny <approval-id> for a pending approval in this chat.",
        )
        .await;
        return;
    };
    let run_id = {
        let store = runtime.state.store.read();
        session_active_run(&runtime.active_runs, &store, command.session_id)
    };
    let Some(run_id) = run_id else {
        let _ = reply(api, chat_id, thread_id, "No active approval in this chat.").await;
        return;
    };
    let service = runtime.state.service();
    let approval_id = approval_id.to_string();
    let approval_locator = approval_id.clone();
    let decision = if command.approved {
        "approved"
    } else {
        "denied"
    }
    .to_string();
    let resolver = format!("telegram:{}", command.user_id);
    let expected_session_id = command.session_id.to_string();
    let result = tokio::task::spawn_blocking(move || {
        service.resolve_pending_approval(
            &run_id,
            &approval_id,
            &decision,
            &resolver,
            Some(&expected_session_id),
        )
    })
    .await;
    let response = match result {
        Ok(Ok(())) if command.approved => "Approval recorded for this action.",
        Ok(Ok(())) => "Denial recorded; this action will not run.",
        _ => "No matching pending approval was found in this chat.",
    };
    if matches!(
        result,
        Ok(Ok(()))
            | Ok(Err("approval_not_pending"
                | "approval_expired"
                | "run_not_active"))
    ) && let Some(picker) = runtime
        .state
        .service()
        .take_telegram_picker_for_approval(&approval_locator)
    {
        if matches!(result, Ok(Ok(()))) && command.approved {
            close_bound_picker(api, picker.chat_id, picker.message_id, PickerClose::Delete).await;
        } else {
            close_bound_picker(api, picker.chat_id, picker.message_id, PickerClose::Clear).await;
        }
    }
    let _ = reply(api, chat_id, thread_id, response).await;
}

/// `/stop`: cancels the session's active run through the shared
/// AgentService (the first stop wins; later stops report the status).
async fn cmd_stop(
    runtime: &AdapterRuntime,
    api: &TelegramApi,
    chat_id: i64,
    thread_id: Option<i64>,
    session_id: &str,
) {
    // The precise target is the session's active run: the gated run when
    // one is live, otherwise the most recently active started/stopping run
    // from the store (deterministic restart recovery; terminal runs never
    // qualify).
    let run_id = {
        let store = runtime.state.store.read();
        session_active_run(&runtime.active_runs, &store, session_id)
    };
    let outcome = match run_id {
        Some(run_id) => runtime.state.service().stop(&run_id),
        None => None,
    };
    match outcome.as_deref() {
        Some("stopping") => {
            let _ = reply(api, chat_id, thread_id, "Stopping the active run.").await;
        }
        Some(status) => {
            let _ = reply(api, chat_id, thread_id, &format!("Run status: {status}.")).await;
        }
        None => {
            let _ = reply(api, chat_id, thread_id, "No active run in this chat.").await;
        }
    }
}

/// `/status`: one readable line about the session and its latest run.
async fn cmd_status(
    runtime: &AdapterRuntime,
    api: &TelegramApi,
    chat_id: i64,
    thread_id: Option<i64>,
    session_id: &str,
) {
    let status_line = {
        let store = runtime.state.store.read();
        store.sessions.get(session_id).map(|session| {
            match store
                .runs
                .values()
                .filter(|run| run.session_id == session_id)
                .max_by_key(|run| run.events.last().map(|event| event.timestamp).unwrap_or(0))
            {
                Some(run) => format!(
                    "Session {session_id} · {} messages · latest run {}: {}",
                    session.view.message_count, run.run_id, run.status
                ),
                None => format!(
                    "Session {session_id} · {} messages · no runs yet",
                    session.view.message_count
                ),
            }
        })
    };
    let Some(status_line) = status_line else {
        let _ = reply(
            api,
            chat_id,
            thread_id,
            "No conversation yet in this chat — send a message to start one.",
        )
        .await;
        return;
    };
    let _ = reply(api, chat_id, thread_id, &status_line).await;
}

/// Ensures the deterministic session exists (durable + in-memory), so
/// admission can reference it. Idempotent: the typed `session.create` is
/// INSERT OR IGNORE and the in-memory map is checked first.
pub(crate) async fn ensure_session(
    state: &AgentGatewayState,
    session_id: &str,
    account: &str,
    chat_id: &str,
    thread_id: Option<&str>,
    user_id: &str,
) -> Result<(), String> {
    {
        let store = state.store.read();
        if store.sessions.contains_key(session_id) {
            return Ok(());
        }
    }
    let state_for_block = state.clone();
    let session_id_for_block = session_id.to_string();
    let account_for_block = account.to_string();
    let chat_id_for_block = chat_id.to_string();
    let thread_id_for_block = thread_id.unwrap_or_default().to_string();
    let user_id_for_block = user_id.to_string();
    let model = state.config.model.clone();
    let provider = state
        .config
        .provider
        .clone()
        .filter(|provider| !provider.is_empty());
    let now = timestamp();
    tokio::task::spawn_blocking(move || -> Result<(), String> {
        let mut store = state_for_block.store.write();
        if store.sessions.contains_key(&session_id_for_block) {
            return Ok(());
        }
        if let Some(persistence) = state_for_block.service.persistence_handle() {
            let payload = json!({
                "id": session_id_for_block,
                "profile": "telegram",
                "platform": "telegram",
                "account_id": account_for_block,
                "chat_id": chat_id_for_block,
                "thread_id": thread_id_for_block,
                "user_id": user_id_for_block,
                "generation": 1,
                "system_prompt": "",
                "model": model,
                "provider": provider.as_deref().unwrap_or_default(),
                "toolset_hash": "",
                "metadata_json": "{}",
                "title": "",
                "end_reason": "",
                "now_ms": now as i64,
            });
            persistence
                .session_create(&payload)
                .map_err(|error| error.to_string())?;
        }
        store.sessions.insert(
            session_id_for_block.clone(),
            SessionRecord {
                view: SessionView {
                    id: session_id_for_block.clone(),
                    object: "hermes.session".to_string(),
                    title: None,
                    model,
                    provider: provider.clone(),
                    source: "telegram".to_string(),
                    system_prompt: None,
                    workspace: None,
                    created_at: now,
                    updated_at: now,
                    message_count: 0,
                    end_reason: None,
                },
                messages: Vec::new(),
            },
        );
        Ok(())
    })
    .await
    .map_err(|error| format!("session worker failed: {error}"))?
}

/// Plain text: atomic admission through the shared AgentService with a
/// durable message-level idempotency key, so a re-fetched update after a
/// crash can never create a second run.
async fn admit_text(
    runtime: &AdapterRuntime,
    api: &TelegramApi,
    envelope: &InboundEnvelope,
    session_id: &str,
    chat_id: i64,
    thread_id: Option<i64>,
) {
    if runtime
        .active_runs
        .lock()
        .expect("active runs lock")
        .contains_key(session_id)
    {
        let _ = reply(
            api,
            chat_id,
            thread_id,
            "A run is already active in this chat — send /stop to cancel it.",
        )
        .await;
        return;
    }
    let canonical = serde_json::to_string(&json!({
        "input": envelope.content,
        "session_id": session_id,
    }))
    .unwrap_or_default();
    let idempotency_hash = format!("fnv64:{:016x}", fnv1a64(canonical.as_bytes()));
    let idempotency_key = format!(
        "telegram:{account}:{message}",
        account = envelope.account_id,
        message = envelope.message_id
    );
    if let Err(error) = ensure_session(
        &runtime.state,
        session_id,
        &envelope.account_id,
        &envelope.chat_id,
        envelope.thread_id.as_deref(),
        &envelope.user_id,
    )
    .await
    {
        tracing::warn!("telegram session creation failed: {error}");
        let _ = reply(
            api,
            chat_id,
            thread_id,
            "Storage is unavailable; try again shortly.",
        )
        .await;
        return;
    }
    let admitted = runtime
        .state
        .service()
        .admit_external_with_workspace_selector(
            AdmitRunRequest {
                input: json!(envelope.content),
                session_id: Some(session_id.to_string()),
                platform: "telegram".to_string(),
                idempotency_key: Some(idempotency_key),
                idempotency_hash: Some(idempotency_hash),
                graph_id: None,
                workspace_branch: None,
                ..AdmitRunRequest::default()
            },
            None,
        )
        .await;
    match admitted {
        Ok(admitted_run) => {
            if admitted_run.replayed {
                // The same message already produced this run (durable
                // idempotency across restarts); never start a second one.
                return;
            }
            runtime
                .active_runs
                .lock()
                .expect("active runs lock")
                .insert(session_id.to_string(), admitted_run.run_id.clone());
            spawn_worker(
                &runtime.state,
                admitted_run.run_id.clone(),
                envelope.content.clone(),
            );
            spawn_run_renderer(
                &runtime.state,
                &runtime.config,
                session_id,
                admitted_run.run_id,
                chat_id,
                thread_id,
                Arc::clone(&runtime.active_runs),
                Arc::clone(&runtime.epochs),
                Arc::clone(&runtime.advance_failures),
            );
        }
        Err(AdmitError::RunLimitReached) => {
            let _ = reply(
                api,
                chat_id,
                thread_id,
                "The agent is at capacity; try again shortly.",
            )
            .await;
        }
        Err(AdmitError::Persistence(message)) => {
            tracing::warn!("telegram admission persistence failure: {message}");
            let _ = reply(
                api,
                chat_id,
                thread_id,
                "Storage is unavailable; try again shortly.",
            )
            .await;
        }
        Err(AdmitError::Halting) => {
            let _ = reply(
                api,
                chat_id,
                thread_id,
                "The gateway is shutting down; try again shortly.",
            )
            .await;
        }
        Err(AdmitError::SessionMaintenanceBusy(error)) => {
            let message = format!("{}: {}", error.code, error.message);
            let _ = reply(api, chat_id, thread_id, &message).await;
        }
        Err(error) => {
            let _ = reply(
                api,
                chat_id,
                thread_id,
                &format!("Could not start the run: {error}."),
            )
            .await;
        }
    }
}

fn picker_keyboard(run_id: &str) -> Option<Value> {
    if run_id.is_empty() || run_id.len() + 2 > 64 {
        return None;
    }
    Some(json!({
        "inline_keyboard": [[{
            "text": "允许一次",
            "callback_data": format!("a:{run_id}")
        }, {
            "text": "拒绝",
            "callback_data": format!("d:{run_id}")
        }]]
    }))
}

fn session_delivery_identity(data: &Value) -> Option<(String, String, String, String)> {
    let row = crate::sqlite_storage_rows::sqlite_storage_first_row(data)?;
    let account = row.get(3)?.as_str()?.to_string();
    let chat_id = row.get(4)?.as_str()?.to_string();
    let thread_id = row.get(5)?.as_str()?.to_string();
    let owner_id = row.get(6)?.as_str()?.to_string();
    if account.is_empty()
        || owner_id.is_empty()
        || !owner_id.bytes().all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    Some((account, chat_id, thread_id, owner_id))
}

/// Sends one unbound picker per pending approval. Group and topic chats keep
/// the redacted preview; only a private chat whose id is the owner sees argv.
async fn publish_pending_pickers(
    api: &TelegramApi,
    state: &AgentGatewayState,
    session_id: &str,
    run_id: &str,
    chat_id: i64,
    thread_id: Option<i64>,
) {
    let Some(persistence) = state.persistence() else {
        return;
    };
    let Ok(session) = persistence.session_get(session_id) else {
        return;
    };
    let Some((account, stored_chat, stored_thread, owner_id)) = session_delivery_identity(&session)
    else {
        return;
    };
    let expected_thread = thread_id.map(|id| id.to_string()).unwrap_or_default();
    if stored_chat != chat_id.to_string() || stored_thread != expected_thread {
        return;
    }
    let private_owner = thread_id.is_none() && stored_chat == owner_id;
    let service = state.service();
    let lookup_run_id = run_id.to_string();
    let expected_session_id = session_id.to_string();
    let expected_owner_id = owner_id.clone();
    let pending = tokio::task::spawn_blocking(move || {
        service.pending_approvals_for_actor(
            &lookup_run_id,
            &expected_session_id,
            &expected_owner_id,
        )
    })
    .await;
    let Ok(Ok(pending)) = pending else {
        return;
    };
    let service = state.service();
    for approval in pending {
        let Some(approval_id) = approval.get("approval_id").and_then(Value::as_str) else {
            continue;
        };
        if service.picker_publication_suppressed(approval_id)
            || service
                .telegram_picker_message_for_approval(approval_id)
                .is_some()
        {
            continue;
        }
        if service.telegram_picker_at_capacity() {
            service.suppress_picker_publication(approval_id);
            let _ = api
                .send_message(
                    chat_id,
                    thread_id,
                    "Approval buttons are unavailable until an earlier approval is resolved.",
                )
                .await;
            continue;
        }
        let redacted = approval
            .get("preview")
            .and_then(Value::as_str)
            .filter(|text| !text.trim().is_empty())
            .unwrap_or("Action preview unavailable; do not approve this action.");
        let delegated = approval.get("tool_name").and_then(Value::as_str)
            == Some(crate::service::acp_session_pins::DELEGATION_TOOL_NAME);
        let mut shown = redacted.to_string();
        let mut owner_terminal = false;
        if private_owner {
            let preview_service = service.clone();
            let preview_run_id = run_id.to_string();
            let preview_approval_id = approval_id.to_string();
            let preview_session_id = session_id.to_string();
            let preview_owner_id = owner_id.clone();
            if let Ok(Ok(Some(owner_text))) = tokio::task::spawn_blocking(move || {
                preview_service.private_owner_terminal_preview(
                    &preview_run_id,
                    &preview_approval_id,
                    &preview_session_id,
                    &preview_owner_id,
                )
            })
            .await
                && !owner_text.trim().is_empty()
            {
                shown = owner_text;
                owner_terminal = true;
            }
        }
        let card = if delegated {
            // This preview was matched against the durable call and owner.
            // Deliver the whole text without Markdown interpretation. Shared
            // chats use the owner-checked command path, not a public picker.
            let text = format!("ACP delegation approval\n{redacted}\n\nApproval ID: {approval_id}");
            if redacted == "Action preview unavailable; do not approve this action."
                || super::telegram_format::utf16_units(&text) > 4096
            {
                continue;
            }
            super::telegram_format::ApprovalCard {
                text,
                attach_keyboard: private_owner,
            }
        } else {
            super::telegram_format::approval_card(&shown, owner_terminal)
        };
        if !card.attach_keyboard {
            let sent = api.send_message(chat_id, thread_id, &card.text).await;
            if !delegated || sent.is_ok() {
                service.suppress_picker_publication(approval_id);
            }
            continue;
        }
        let Some(markup) = picker_keyboard(run_id) else {
            continue;
        };
        let sent = if delegated {
            api.send_text(chat_id, thread_id, &card.text, None, Some(&markup))
                .await
        } else {
            api.send_message_with_keyboard(chat_id, thread_id, &card.text, markup)
                .await
        };
        let Ok(sent) = sent else {
            continue;
        };
        let picker = TelegramApprovalPicker {
            run_id: run_id.to_string(),
            approval_id: approval_id.to_string(),
            message_id: sent.message_id,
            account: account.clone(),
            session_id: session_id.to_string(),
            chat_id,
            thread_id,
            owner_user_id: owner_id.clone(),
        };
        if let Err(code) = service.bind_telegram_approval_picker(&picker) {
            if code == "approval_preview_capacity" || code == "approval_preview_conflict" {
                service.suppress_picker_publication(approval_id);
            }
            let _ = api.clear_reply_markup(chat_id, sent.message_id).await;
        }
    }
}

#[cfg(test)]
pub(crate) async fn publish_pending_pickers_for_test(
    api: &TelegramApi,
    state: &AgentGatewayState,
    session_id: &str,
    run_id: &str,
    chat_id: i64,
    thread_id: Option<i64>,
) {
    publish_pending_pickers(api, state, session_id, run_id, chat_id, thread_id).await;
}

/// Spawns the run worker with the same panic guard as the API server: a
/// worker that exits without a terminal commits a typed failure.
fn spawn_worker(state: &AgentGatewayState, run_id: String, input: String) {
    let service = state.service();
    let worker_run_id = run_id.clone();
    tokio::spawn(async move {
        let outcome =
            tokio::task::spawn(service.clone().run_worker(worker_run_id.clone(), input)).await;
        if outcome.is_err() {
            service
                .finish_failed(
                    &worker_run_id,
                    failed_payload("agent worker exited without a terminal outcome".to_string()),
                )
                .await;
        }
    });
}

/// Spawns the per-run delivery renderer: durable catch-up from the delivery
/// cursor, then live subscription, with the cursor advanced only after each
/// event was rendered successfully. The renderer captures the session's
/// current reset epoch and aborts all output once `/new` bumps it.
#[allow(clippy::too_many_arguments)]
fn spawn_run_renderer(
    state: &AgentGatewayState,
    config: &TelegramConfig,
    session_id: &str,
    run_id: String,
    chat_id: i64,
    thread_id: Option<i64>,
    active_runs: Arc<Mutex<HashMap<String, String>>>,
    epochs: Arc<Mutex<EpochState>>,
    advance_failures: Arc<AtomicU64>,
) {
    let state = state.clone();
    let config = config.clone();
    let session_id = session_id.to_string();
    // Capture the session's current reset epoch and hold a renderer
    // reference: the entry stays alive while this renderer is live, so
    // `/new` can always bump past this captured value.
    let epoch = epoch_capture(&epochs, &session_id);
    tokio::spawn(run_renderer(
        state,
        config,
        session_id,
        run_id,
        chat_id,
        thread_id,
        active_runs,
        epochs,
        epoch,
        advance_failures,
    ));
}

async fn clear_run_picker_keyboards(api: &TelegramApi, state: &AgentGatewayState, run_id: &str) {
    let pickers = state.service().take_telegram_pickers_for_run(run_id);
    for picker in pickers {
        let _ = api
            .clear_reply_markup(picker.chat_id, picker.message_id)
            .await;
    }
}

/// One run's renderer: durable catch-up of undelivered retained events, then
/// live delivery through the run's broadcast channel. The live receiver is
/// attached BEFORE the catch-up replay, so no durable-before-visible event
/// can fall into a gap between the two paths; the delivery cursor (typed
/// `delivery.get`/`delivery.advance`) dedups both directions. The cursor is
/// advanced per event only after the Telegram API accepted the render, so
/// restart resumes exactly where delivery stopped. A terminal event ends
/// the renderer immediately (no live subscription is kept for a finished
/// run), which releases the session gate for the next admission.
#[allow(clippy::too_many_arguments)]
async fn run_renderer(
    state: AgentGatewayState,
    config: TelegramConfig,
    session_id: String,
    run_id: String,
    chat_id: i64,
    thread_id: Option<i64>,
    active_runs: Arc<Mutex<HashMap<String, String>>>,
    epochs: Arc<Mutex<EpochState>>,
    epoch: u64,
    advance_failures: Arc<AtomicU64>,
) {
    let api = TelegramApi::new(&config);
    // RAII gate: released on every exit path, including panics. The drop is
    // a compare-and-remove of this run's own id and releases the renderer's
    // epoch reference.
    let _gate = GateGuard {
        active_runs,
        epochs: epochs.clone(),
        session_id: session_id.clone(),
        run_id: run_id.clone(),
    };
    let consumer = run_consumer(&run_id);
    let mut cursor = load_cursor(&state, &session_id, &consumer).await;
    let mut renderer = EventRenderer::for_chat(chat_id);
    let mut last_edit = Instant::now();

    // Attach the live receiver first: events broadcast while the replay
    // below runs are buffered here, and the cursor skips them afterwards.
    let receiver = subscribe_to_run(&state, &run_id);

    // Catch-up: every retained event with seq > cursor (bounded by event
    // retention) is rendered before any live event is considered.
    let events = replay_run_events(&state, &run_id, cursor + 1).await;
    for (seq, event_type, data) in events {
        if seq <= cursor {
            continue;
        }
        if !render_event(
            &api,
            &mut renderer,
            &mut last_edit,
            &config,
            chat_id,
            thread_id,
            seq,
            &event_type,
            &data,
            &mut cursor,
            &state,
            &session_id,
            &consumer,
            &epochs,
            epoch,
            &advance_failures,
        )
        .await
        {
            clear_run_picker_keyboards(&api, &state, &run_id).await;
            return;
        }
        if is_terminal_event_type(&event_type) {
            // The run is finished: render the final flush and end without
            // ever subscribing to a terminal run's channel (the gate is
            // released here).
            flush_renderer(
                &api,
                &mut renderer,
                chat_id,
                thread_id,
                &epochs,
                &session_id,
                epoch,
            )
            .await;
            clear_run_picker_keyboards(&api, &state, &run_id).await;
            return;
        }
    }

    // Live: drain the receiver, skipping events already rendered by the
    // catch-up (seq <= cursor). A terminal event ends the loop.
    let mut receiver = match receiver {
        Some(receiver) => receiver,
        None => {
            clear_run_picker_keyboards(&api, &state, &run_id).await;
            return;
        }
    };
    let mut typing_tick = tokio::time::interval(Duration::from_secs(4));
    typing_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut edit_tick =
        tokio::time::interval(config.max_edit_interval.max(Duration::from_millis(50)));
    edit_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        let incoming = tokio::select! {
            event = receiver.recv() => event,
            _ = typing_tick.tick() => {
                if !epoch_current(&epochs, &session_id, epoch) { break; }
                let _ = tokio::time::timeout(Duration::from_secs(2), api.send_chat_action(chat_id, thread_id)).await;
                continue;
            },
            _ = edit_tick.tick() => {
                if !epoch_current(&epochs, &session_id, epoch) { break; }
                if !flush_renderer(&api, &mut renderer, chat_id, thread_id, &epochs, &session_id, epoch).await { break; }
                publish_pending_pickers(&api, &state, &session_id, &run_id, chat_id, thread_id).await;
                last_edit = Instant::now();
                continue;
            },
        };
        match incoming {
            Ok(event) => {
                if (event.seq as i64) <= cursor {
                    if event.is_terminal() {
                        break;
                    }
                    continue;
                }
                if !render_event(
                    &api,
                    &mut renderer,
                    &mut last_edit,
                    &config,
                    chat_id,
                    thread_id,
                    event.seq as i64,
                    &event.event,
                    &event.data,
                    &mut cursor,
                    &state,
                    &session_id,
                    &consumer,
                    &epochs,
                    epoch,
                    &advance_failures,
                )
                .await
                {
                    break;
                }
                if event.is_terminal() {
                    break;
                }
            }
            Err(broadcast::error::RecvError::Lagged(_)) => {
                // The live buffer overflowed: re-sync from the durable
                // cursor, then re-subscribe.
                let current = load_cursor(&state, &session_id, &consumer).await;
                let events = replay_run_events(&state, &run_id, current + 1).await;
                let mut terminal = false;
                for (seq, event_type, data) in events {
                    if seq <= current {
                        continue;
                    }
                    if !render_event(
                        &api,
                        &mut renderer,
                        &mut last_edit,
                        &config,
                        chat_id,
                        thread_id,
                        seq,
                        &event_type,
                        &data,
                        &mut cursor,
                        &state,
                        &session_id,
                        &consumer,
                        &epochs,
                        epoch,
                        &advance_failures,
                    )
                    .await
                    {
                        terminal = true;
                        break;
                    }
                    if is_terminal_event_type(&event_type) {
                        terminal = true;
                        break;
                    }
                }
                if terminal {
                    break;
                }
                // Keep the receiver attached during replay. Re-subscribing
                // here discards events (including the terminal) published
                // while replay actions were awaiting Telegram's response.
                // The cursor deduplicates the still-buffered live events.
            }
            Err(broadcast::error::RecvError::Closed) => break,
        }
    }

    // Final flush: any text accumulated but never edited is finalized.
    flush_renderer(
        &api,
        &mut renderer,
        chat_id,
        thread_id,
        &epochs,
        &session_id,
        epoch,
    )
    .await;
    clear_run_picker_keyboards(&api, &state, &run_id).await;
}

/// Sends every pending render action once (the final flush after a terminal
/// event); a failed send stops the flush (the event stays undelivered for a
/// later catch-up). Aborts immediately when the session's reset epoch no
/// longer matches the renderer's captured epoch (the old run's output must
/// never reach a recreated session): the epoch is checked before EVERY
/// action and again after every network return, so a `/new` that bumps the
/// epoch while an action is in flight stops every subsequent action.
async fn flush_renderer(
    api: &TelegramApi,
    renderer: &mut EventRenderer,
    chat_id: i64,
    thread_id: Option<i64>,
    epochs: &Arc<Mutex<EpochState>>,
    session_id: &str,
    epoch: u64,
) -> bool {
    for action in renderer.flush() {
        if !epoch_current(epochs, session_id, epoch) {
            return false;
        }
        let result = apply_render_action(api, renderer, chat_id, thread_id, &action).await;
        if !epoch_current(epochs, session_id, epoch) || result.is_err() {
            return false;
        }
    }
    true
}

async fn apply_render_action(
    api: &TelegramApi,
    renderer: &mut EventRenderer,
    chat_id: i64,
    thread_id: Option<i64>,
    action: &RenderAction,
) -> Result<(), TelegramError> {
    match action {
        RenderAction::Send { text } | RenderAction::SendDelta { text } => {
            let sent = api.send_message(chat_id, thread_id, text).await?;
            renderer.note_sent(sent.message_id);
        }
        RenderAction::SendFinal { text, plain } => {
            match api
                .send_text(chat_id, thread_id, text, Some("MarkdownV2"), None)
                .await
            {
                Ok(sent) => renderer.note_sent(sent.message_id),
                Err(error)
                    if markdown_parse_error(&error)
                        && !plain.is_empty()
                        && super::utf16_len(plain) <= super::TELEGRAM_MAX_UTF16 =>
                {
                    let sent = api.send_message(chat_id, thread_id, plain).await?;
                    renderer.note_sent_text(sent.message_id, plain);
                }
                Err(error) => return Err(error),
            }
        }
        RenderAction::Edit { message_id, text } => {
            api.edit_message_text(chat_id, *message_id, text).await?;
            renderer.note_edited(*message_id, text);
        }
        RenderAction::EditFinal {
            message_id,
            text,
            plain,
        } => {
            match api
                .edit_text(chat_id, *message_id, text, Some("MarkdownV2"))
                .await
            {
                Ok(_) => renderer.note_body_final_edit(*message_id, text),
                Err(error)
                    if markdown_parse_error(&error)
                        && !plain.is_empty()
                        && super::utf16_len(plain) <= super::TELEGRAM_MAX_UTF16 =>
                {
                    api.edit_message_text(chat_id, *message_id, plain).await?;
                    renderer.note_body_final_edit(*message_id, plain);
                }
                Err(error) => return Err(error),
            }
        }
        RenderAction::Draft { text } => {
            if !api.send_message_draft(chat_id, thread_id, text).await? {
                return Err(TelegramError::Api {
                    error_code: 400,
                    description: "draft was not accepted".into(),
                });
            }
            renderer.note_draft(text);
        }
        RenderAction::Delete { message_id } => {
            if !api.delete_message(chat_id, *message_id).await? {
                return Err(TelegramError::Api {
                    error_code: 400,
                    description: "preview deletion was not accepted".into(),
                });
            }
            renderer.note_deleted(*message_id);
        }
    }
    Ok(())
}

fn markdown_parse_error(error: &TelegramError) -> bool {
    match error {
        TelegramError::Api {
            error_code: 400,
            description,
        } => {
            let description = description.to_ascii_lowercase();
            description.contains("parse") && !description.contains("not modified")
        }
        _ => false,
    }
}

/// True when the session's current reset epoch still matches the renderer's
/// captured epoch (false after `/new` bumped it). A session without any
/// entry is epoch 0, matching the renderer's capture default.
fn epoch_current(epochs: &Arc<Mutex<EpochState>>, session_id: &str, epoch: u64) -> bool {
    epochs
        .lock()
        .expect("epochs lock")
        .epochs
        .get(session_id)
        .map(|entry| entry.epoch)
        .unwrap_or(0)
        == epoch
}

/// True for the canonical terminal event types (replay rows carry only the
/// event type string, unlike live [`GatewayEvent`]s).
fn is_terminal_event_type(event_type: &str) -> bool {
    matches!(event_type, "run.completed" | "run.cancelled" | "run.failed")
}

/// Renders one canonical event into Bot API calls; the delivery cursor is
/// advanced only after every action succeeded. Returns false when delivery
/// failed (the event stays undelivered for a later catch-up) or when the
/// session's reset epoch no longer matches (old-run output must never reach
/// a recreated session). The epoch is checked before EVERY action and again
/// after every network return, so a `/new` that bumps the epoch while an
/// action is in flight stops every subsequent action of this event.
#[allow(clippy::too_many_arguments)]
async fn render_event(
    api: &TelegramApi,
    renderer: &mut EventRenderer,
    last_edit: &mut Instant,
    config: &TelegramConfig,
    chat_id: i64,
    thread_id: Option<i64>,
    seq: i64,
    event_type: &str,
    data: &Value,
    cursor: &mut i64,
    state: &AgentGatewayState,
    session_id: &str,
    consumer: &str,
    epochs: &Arc<Mutex<EpochState>>,
    epoch: u64,
    advance_failures: &Arc<AtomicU64>,
) -> bool {
    let throttle_edits = !is_terminal_event_type(event_type);
    for action in renderer.on_event(event_type, data) {
        // Before the action: the session may have been reset while this
        // event was queued.
        if !epoch_current(epochs, session_id, epoch) {
            return false;
        }
        let editable = matches!(
            action,
            RenderAction::Edit { .. } | RenderAction::Draft { .. }
        );
        let result = if editable && throttle_edits && last_edit.elapsed() < config.max_edit_interval
        {
            Ok(())
        } else {
            let result = apply_render_action(api, renderer, chat_id, thread_id, &action).await;
            if result.is_ok() && editable {
                *last_edit = Instant::now();
            }
            result
        };
        // After the network returned: a bump that landed mid-flight stops
        // the event here (the in-flight action itself cannot be recalled);
        // the cursor is never advanced for a stale event.
        if !epoch_current(epochs, session_id, epoch) {
            return false;
        }
        if let Err(error) = result {
            // The error text never contains the token (the client redacts
            // URLs and the token is not part of any error payload).
            tracing::warn!(event_type, "telegram delivery failed: {error}");
            return false;
        }
    }
    *cursor = seq;
    if let Err(error) = advance_cursor(state, session_id, consumer, seq).await {
        // At-least-once delivery: the render already reached Telegram, so
        // the event counts as delivered; the failed advance only means the
        // next catch-up re-renders it (a possible duplicate message). The
        // counter is the observable metric hook for this condition.
        advance_failures.fetch_add(1, Ordering::SeqCst);
        tracing::warn!("telegram delivery cursor advance failed: {error}");
    }
    true
}

/// Reads one delivery cursor row's `last_event_seq` (0 when absent).
fn cursor_from_rows(data: &Value) -> Option<i64> {
    crate::sqlite_storage_rows::sqlite_storage_first_row(data)
        .and_then(|row| row.get(2).cloned())
        .and_then(|value| value.as_i64())
}

async fn load_cursor(state: &AgentGatewayState, session_id: &str, consumer: &str) -> i64 {
    let Some(persistence) = state.persistence() else {
        return 0;
    };
    match persistence.delivery_get(session_id, consumer) {
        Ok(data) => cursor_from_rows(&data).unwrap_or(0),
        Err(error) => {
            tracing::warn!("telegram delivery cursor read failed: {error}");
            0
        }
    }
}

/// Advances one delivery cursor. Delivery is at-least-once: the cursor is
/// advanced only after the Telegram API accepted the render, and a failed
/// advance leaves the event undelivered so a later catch-up re-renders it
/// (a duplicate message is possible; the metric counter on the renderer is
/// the observable hook). Advances are monotonic per consumer.
async fn advance_cursor(
    state: &AgentGatewayState,
    session_id: &str,
    consumer: &str,
    seq: i64,
) -> Result<(), String> {
    let Some(persistence) = state.persistence() else {
        return Ok(());
    };
    persistence
        .delivery_advance(session_id, consumer, seq)
        .map(|_| ())
        .map_err(|error| error.to_string())
}

/// Subscribes to the run's live delivery channel.
fn subscribe_to_run(
    state: &AgentGatewayState,
    run_id: &str,
) -> Option<broadcast::Receiver<GatewayEvent>> {
    state
        .store
        .read()
        .runs
        .get(run_id)
        .and_then(|run| run.sender.as_ref().map(|sender| sender.subscribe()))
}

/// Replays one run's retained events with seq >= after_seq. The durable
/// path pages through `event.replay` and resumes from the retention floor
/// when the requested cursor is too old (pruned events cannot be recovered;
/// the caller filters already-delivered sequences).
async fn replay_run_events(
    state: &AgentGatewayState,
    run_id: &str,
    after_seq: i64,
) -> Vec<(i64, String, Value)> {
    let Some(persistence) = state.persistence() else {
        let store = state.store.read();
        return store
            .runs
            .get(run_id)
            .map(|run| {
                run.events
                    .iter()
                    .filter(|event| (event.seq as i64) >= after_seq)
                    .map(|event| (event.seq as i64, event.event.clone(), event.data.clone()))
                    .collect()
            })
            .unwrap_or_default();
    };
    let mut events = Vec::new();
    let mut after = after_seq;
    loop {
        let payload = json!({
            "run_id": run_id,
            "after_seq": after,
            "max_events": 256,
            "max_bytes": 65536,
        });
        match persistence.event_replay(&payload) {
            Ok(data) => {
                let rows = replay_rows(&data);
                let truncated = data
                    .get("truncated")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let last = rows.last().map(|(seq, _, _)| *seq);
                events.extend(rows);
                if !truncated {
                    break;
                }
                let Some(last) = last else { break };
                after = last;
            }
            Err(error) if error.code == "cursor_too_old" => {
                // Use the retained run's actual floor. Retrying sequence 1
                // after pruning can never succeed and spins without letting
                // the renderer deliver the terminal or stop typing.
                let floor = state
                    .store
                    .read()
                    .runs
                    .get(run_id)
                    .and_then(|run| run.events.first())
                    .map(|event| event.seq as i64);
                match floor.filter(|floor| *floor > after) {
                    Some(floor) => after = floor,
                    None => break,
                }
            }
            Err(error) => {
                tracing::warn!("telegram event replay failed: {error}");
                break;
            }
        }
    }
    events
}

/// Parses one `event.replay` page into (seq, event_type, data) rows.
fn replay_rows(data: &Value) -> Vec<(i64, String, Value)> {
    crate::sqlite_storage_rows::sqlite_storage_rows(data)
        .unwrap_or_default()
        .into_iter()
        .filter_map(|row| {
            let seq = row.first()?.as_i64()?;
            let event_type = row.get(3)?.as_str()?.to_string();
            let payload = serde_json::from_str(row.get(4)?.as_str()?).ok()?;
            Some((seq, event_type, payload))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_message(
        chat_id: i64,
        chat_type: &str,
        message_id: i64,
        thread: Option<i64>,
        text: Option<&str>,
        from: Option<i64>,
    ) -> TgMessage {
        TgMessage {
            message_id,
            date: 1,
            chat: TgChat {
                id: chat_id,
                chat_type: chat_type.to_string(),
                title: None,
            },
            from: from.map(|id| TgUser {
                id,
                is_bot: false,
                first_name: None,
                username: None,
            }),
            text: text.map(ToOwned::to_owned),
            message_thread_id: thread,
            is_topic_message: thread.map(|_| true),
        }
    }

    fn make_update(message: TgMessage) -> (TgUpdate, TgMessage) {
        let update = TgUpdate {
            update_id: 11,
            message: Some(message.clone()),
            callback_query: None,
        };
        (update, message)
    }

    type FixturePersistence = std::sync::Weak<crate::gateway::store::GatewayPersistence>;

    struct TelegramFixtureRoot(Option<std::path::PathBuf>);

    impl Drop for TelegramFixtureRoot {
        fn drop(&mut self) {
            if let Some(root) = self.0.take() {
                // Only the unwind path; keep the original failure.
                let _ = std::fs::remove_dir_all(root);
            }
        }
    }

    fn with_telegram_sqlite_fixture<F, Fut>(prefix: &str, case: F)
    where
        F: FnOnce(std::path::PathBuf) -> Fut,
        Fut: std::future::Future<Output = FixturePersistence>,
    {
        let temp = std::env::var_os("RUSTSCRIPT_AGENT_TEST_TMPDIR")
            .expect("RUSTSCRIPT_AGENT_TEST_TMPDIR must be assigned");
        let root =
            std::path::PathBuf::from(temp).join(format!("{prefix}-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&root).expect("create private Telegram SQLite fixture root");
        let mut root = TelegramFixtureRoot(Some(root));
        let persistence = {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("create Telegram SQLite fixture runtime");
            runtime.block_on(case(root.0.as_ref().expect("owned fixture root").clone()))
        };
        // The service janitor and detached Telegram workers can retain persistence
        // after the local state drops. Runtime teardown drops those owners; the
        // last persistence owner joins its storage worker.
        let root = root.0.take().expect("owned fixture root");
        assert_eq!(
            persistence.strong_count(),
            0,
            "fixture persistence must be released before deleting its root"
        );
        if let Err(error) = std::fs::remove_dir_all(root) {
            panic!(
                "private Telegram SQLite fixture cleanup failed: kind={:?}, errno={:?}",
                error.kind(),
                error.raw_os_error()
            );
        }
    }

    fn assert_telegram_mock_server_stopped(result: Result<(), tokio::task::JoinError>) {
        if let Err(error) = result {
            assert!(error.is_cancelled(), "Telegram fixture server panicked");
        }
    }

    #[test]
    fn approval_command_target_accepts_only_single_known_ids() {
        assert_eq!(
            approval_command_target("guardian-approval:run:call"),
            Some("guardian-approval:run:call")
        );
        assert_eq!(
            approval_command_target("acp-delegation:run:call"),
            Some("acp-delegation:run:call")
        );
        assert_eq!(approval_command_target("acp-delegation:a b"), None);
        assert_eq!(approval_command_target("write-approval:run:call"), None);
        assert_eq!(approval_command_target(""), None);
    }

    #[test]
    fn parse_command_recognizes_only_canonical_commands() {
        assert_eq!(
            parse_command("/new"),
            (Some("new".to_string()), String::new())
        );
        assert_eq!(
            parse_command("/stop@fixture_bot"),
            (Some("stop".to_string()), String::new())
        );
        assert_eq!(
            parse_command("/COMPACT"),
            (Some("compact".to_string()), String::new())
        );
        assert_eq!(
            parse_command("/status detail"),
            (Some("status".to_string()), "detail".to_string())
        );
        assert_eq!(
            parse_command("/approve guardian-approval:run:call"),
            (
                Some("approve".to_string()),
                "guardian-approval:run:call".to_string()
            )
        );
        assert_eq!(
            parse_command("/deny guardian-approval:run:call"),
            (
                Some("deny".to_string()),
                "guardian-approval:run:call".to_string()
            )
        );
        assert_eq!(
            parse_command("/unknown x"),
            (None, "/unknown x".to_string())
        );
        assert_eq!(
            parse_command("/workspace name:project"),
            (Some("workspace".to_string()), "name:project".to_string())
        );
        assert_eq!(
            parse_command("/workspace"),
            (Some("workspace".to_string()), String::new())
        );
        assert_eq!(parse_command("hello"), (None, "hello".to_string()));
    }

    #[test]
    fn telegram_compact_command_uses_shared_rss_compaction_service() {
        with_telegram_sqlite_fixture(
            "telegram-compaction",
            telegram_compact_command_uses_shared_rss_compaction_service_case,
        );
    }

    async fn telegram_compact_command_uses_shared_rss_compaction_service_case(
        root: std::path::PathBuf,
    ) -> FixturePersistence {
        use crate::AgentGatewayConfig;
        let database = root.join("gateway.sqlite3");
        let state = AgentGatewayState::with_sqlite_path(AgentGatewayConfig::default(), &database)
            .expect("production private SQLite state");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("private loopback Telegram API fixture");
        let api_base = format!(
            "http://{}",
            listener.local_addr().expect("loopback address")
        );
        let replies = Arc::new(Mutex::new(Vec::new()));
        let captured = Arc::clone(&replies);
        let mock_api = axum::Router::new().route(
            "/{token}/{method}",
            axum::routing::post(move |axum::Json(payload): axum::Json<serde_json::Value>| {
                let captured = Arc::clone(&captured);
                async move {
                    captured
                        .lock()
                        .expect("reply capture lock")
                        .push(payload["text"].as_str().unwrap_or_default().to_string());
                    axum::Json(json!({"ok":true, "result":{"message_id":1}}))
                }
            }),
        );
        let mock_server = tokio::spawn(async move {
            axum::serve(listener, mock_api)
                .await
                .expect("loopback Telegram API server");
        });
        let mut config = TelegramConfig {
            bot_token: "synthetic-compaction-token".to_string(),
            api_base,
            allow_insecure_localhost: true,
            allowed_accounts: vec!["fixture_bot".to_string()],
            allowed_chats: vec![555],
            allowed_users: vec![555],
            ..TelegramConfig::default()
        };
        config.max_429_retries = 0;
        config.max_5xx_retries = 0;
        let api = TelegramApi::new(&config);
        let mut runtime = AdapterRuntime {
            state: state.clone(),
            config: config.clone(),
            account: "fixture_bot".to_string(),
            allowlist: Allowlist::from_config(&config),
            dedup: DedupWindows::new(config.dedup_capacity),
            active_runs: Arc::new(Mutex::new(HashMap::new())),
            epochs: Arc::new(Mutex::new(EpochState::default())),
            advance_failures: Arc::new(AtomicU64::new(0)),
        };
        let (new_update, _) = make_update(make_message(
            555,
            "private",
            101,
            None,
            Some("/new"),
            Some(555),
        ));
        handle_update(&mut runtime, &api, &new_update).await;
        let session_id = session_id_for("fixture_bot", 555, None);
        let persistence = state.persistence().expect("production storage handle");
        for ordinal in 1..=40_i64 {
            persistence
                .message_append(&json!({
                    "id": format!("telegram-compaction-message-{ordinal}"),
                    "session_id": session_id,
                    "role": if ordinal % 2 == 0 { "assistant" } else { "user" },
                    "content_json": json!([{"type":"text", "text":format!("telegram fact {ordinal}")}]).to_string(),
                    "name": "",
                    "tool_call_id": "",
                    "parent_message_id": "",
                    "token_estimate": 1,
                    "metadata_json": "{}",
                    "run_id": "",
                    "finish_reason": "",
                    "now_ms": ordinal + 100,
                }))
                .expect("append synthetic Telegram history through production RSS storage");
        }
        let (compact_update, _) = make_update(make_message(
            555,
            "private",
            102,
            None,
            Some("/compact"),
            Some(555),
        ));
        handle_update(&mut runtime, &api, &compact_update).await;
        assert_eq!(
            *replies.lock().expect("reply capture lock"),
            [
                "New conversation started.",
                "Compaction committed at generation 2."
            ]
        );
        let persistence_owner = Arc::downgrade(&persistence);
        drop(persistence);
        drop(runtime);
        drop(state);
        mock_server.abort();
        assert_telegram_mock_server_stopped(mock_server.await);
        persistence_owner
    }

    #[test]
    fn telegram_compact_command_redacts_private_storage_error_details() {
        with_telegram_sqlite_fixture(
            "telegram-compaction-error",
            telegram_compact_command_redacts_private_storage_error_details_case,
        );
    }

    async fn telegram_compact_command_redacts_private_storage_error_details_case(
        root: std::path::PathBuf,
    ) -> FixturePersistence {
        use crate::AgentGatewayConfig;
        let database = root.join("gateway.sqlite3");
        let state = AgentGatewayState::with_sqlite_path(AgentGatewayConfig::default(), &database)
            .expect("production private SQLite state");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("private loopback Telegram API fixture");
        let api_base = format!(
            "http://{}",
            listener.local_addr().expect("loopback address")
        );
        let replies = Arc::new(Mutex::new(Vec::new()));
        let captured = Arc::clone(&replies);
        let mock_api = axum::Router::new().route(
            "/{token}/{method}",
            axum::routing::post(move |axum::Json(payload): axum::Json<serde_json::Value>| {
                let captured = Arc::clone(&captured);
                async move {
                    captured
                        .lock()
                        .expect("reply capture lock")
                        .push(payload["text"].as_str().unwrap_or_default().to_string());
                    axum::Json(json!({"ok":true, "result":{"message_id":1}}))
                }
            }),
        );
        let mock_server = tokio::spawn(async move {
            axum::serve(listener, mock_api)
                .await
                .expect("loopback Telegram API server");
        });
        let mut config = TelegramConfig {
            bot_token: "synthetic-compaction-error-token".to_string(),
            api_base,
            allow_insecure_localhost: true,
            allowed_accounts: vec!["fixture_bot".to_string()],
            allowed_chats: vec![555],
            allowed_users: vec![555],
            ..TelegramConfig::default()
        };
        config.max_429_retries = 0;
        config.max_5xx_retries = 0;
        let api = TelegramApi::new(&config);
        let mut runtime = AdapterRuntime {
            state: state.clone(),
            config: config.clone(),
            account: "fixture_bot".to_string(),
            allowlist: Allowlist::from_config(&config),
            dedup: DedupWindows::new(config.dedup_capacity),
            active_runs: Arc::new(Mutex::new(HashMap::new())),
            epochs: Arc::new(Mutex::new(EpochState::default())),
            advance_failures: Arc::new(AtomicU64::new(0)),
        };
        let (new_update, _) = make_update(make_message(
            555,
            "private",
            201,
            None,
            Some("/new"),
            Some(555),
        ));
        handle_update(&mut runtime, &api, &new_update).await;
        let session_id = session_id_for("fixture_bot", 555, None);
        let persistence = state.persistence().expect("production storage handle");
        for ordinal in 1..=40_i64 {
            persistence
                .message_append(&json!({
                    "id": format!("telegram-compaction-error-message-{ordinal}"),
                    "session_id": session_id,
                    "role": if ordinal % 2 == 0 { "assistant" } else { "user" },
                    "content_json": json!([{"type":"text", "text":format!("telegram error fact {ordinal}")}]).to_string(),
                    "name": "",
                    "tool_call_id": "",
                    "parent_message_id": "",
                    "token_estimate": 1,
                    "metadata_json": "{}",
                    "run_id": "",
                    "finish_reason": "",
                    "now_ms": ordinal + 100,
                }))
                .expect("append synthetic Telegram history through production RSS storage");
        }
        let script = r#"import sqlite3,sys
connection=sqlite3.connect(sys.argv[1])
connection.execute("CREATE TRIGGER f4_private_compaction_failure BEFORE INSERT ON compactions BEGIN SELECT RAISE(ABORT, 'F4_PRIVATE_TELEGRAM_STORAGE_SENTINEL'); END")
connection.commit()
connection.close()"#;
        let injected = std::process::Command::new("python3")
            .args([
                "-c",
                script,
                database.to_str().expect("fixture database path"),
            ])
            .output()
            .expect("python3 should inject the private Telegram SQLite failure");
        assert!(
            injected.status.success(),
            "failure trigger setup: {}",
            String::from_utf8_lossy(&injected.stderr)
        );
        let (compact_update, _) = make_update(make_message(
            555,
            "private",
            202,
            None,
            Some("/compact"),
            Some(555),
        ));
        handle_update(&mut runtime, &api, &compact_update).await;
        {
            let captured_replies = replies.lock().expect("reply capture lock");
            assert_eq!(captured_replies.len(), 2);
            assert!(captured_replies[1].starts_with("Compaction failed [compaction_failed]:"));
            assert!(!captured_replies[1].contains("F4_PRIVATE_TELEGRAM_STORAGE_SENTINEL"));
        }

        let service = state.service();
        service.inject_compaction_policy_failure("F4_PRIVATE_TELEGRAM_VM_SENTINEL");
        let (vm_update, _) = make_update(make_message(
            555,
            "private",
            203,
            None,
            Some("/compact"),
            Some(555),
        ));
        handle_update(&mut runtime, &api, &vm_update).await;
        {
            let captured_replies = replies.lock().expect("reply capture lock");
            assert_eq!(captured_replies.len(), 3);
            assert!(captured_replies[2].starts_with("Compaction failed [compaction_failed]:"));
            assert!(!captured_replies[2].contains("F4_PRIVATE_TELEGRAM_VM_SENTINEL"));
        }

        service.inject_compaction_worker_panic("F4_PRIVATE_TELEGRAM_WORKER_SENTINEL");
        let (worker_update, _) = make_update(make_message(
            555,
            "private",
            204,
            None,
            Some("/compact"),
            Some(555),
        ));
        handle_update(&mut runtime, &api, &worker_update).await;
        {
            let captured_replies = replies.lock().expect("reply capture lock");
            assert_eq!(captured_replies.len(), 4);
            assert!(captured_replies[3].starts_with("Compaction failed [compaction_failed]:"));
            assert!(!captured_replies[3].contains("F4_PRIVATE_TELEGRAM_WORKER_SENTINEL"));
        }
        let persistence_owner = Arc::downgrade(&persistence);
        drop(persistence);
        drop(runtime);
        drop(state);
        mock_server.abort();
        assert_telegram_mock_server_stopped(mock_server.await);
        persistence_owner
    }

    #[test]
    fn telegram_compact_empty_summary_uses_rss_invalid_compaction_result() {
        with_telegram_sqlite_fixture(
            "telegram-empty-summary",
            telegram_compact_empty_summary_uses_rss_invalid_compaction_result_case,
        );
    }

    async fn telegram_compact_empty_summary_uses_rss_invalid_compaction_result_case(
        root: std::path::PathBuf,
    ) -> FixturePersistence {
        use crate::AgentGatewayConfig;
        let database = root.join("gateway.sqlite3");
        let state = AgentGatewayState::with_sqlite_path(AgentGatewayConfig::default(), &database)
            .expect("production private SQLite state");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("synthetic loopback Telegram API fixture");
        let api_base = format!(
            "http://{}",
            listener.local_addr().expect("loopback address")
        );
        let replies = Arc::new(Mutex::new(Vec::new()));
        let captured = Arc::clone(&replies);
        let mock_api = axum::Router::new().route(
            "/{token}/{method}",
            axum::routing::post(move |axum::Json(payload): axum::Json<serde_json::Value>| {
                let captured = Arc::clone(&captured);
                async move {
                    captured
                        .lock()
                        .expect("reply capture lock")
                        .push(payload["text"].as_str().unwrap_or_default().to_string());
                    axum::Json(json!({"ok":true, "result":{"message_id":1}}))
                }
            }),
        );
        let mock_server = tokio::spawn(async move {
            axum::serve(listener, mock_api)
                .await
                .expect("loopback Telegram API server");
        });
        let mut config = TelegramConfig {
            bot_token: "synthetic-empty-summary-token".to_string(),
            api_base,
            allow_insecure_localhost: true,
            allowed_accounts: vec!["fixture_bot".to_string()],
            allowed_chats: vec![555],
            allowed_users: vec![555],
            ..TelegramConfig::default()
        };
        config.max_429_retries = 0;
        config.max_5xx_retries = 0;
        let api = TelegramApi::new(&config);
        let mut runtime = AdapterRuntime {
            state: state.clone(),
            config: config.clone(),
            account: "fixture_bot".to_string(),
            allowlist: Allowlist::from_config(&config),
            dedup: DedupWindows::new(config.dedup_capacity),
            active_runs: Arc::new(Mutex::new(HashMap::new())),
            epochs: Arc::new(Mutex::new(EpochState::default())),
            advance_failures: Arc::new(AtomicU64::new(0)),
        };
        let (new_update, _) = make_update(make_message(
            555,
            "private",
            401,
            None,
            Some("/new"),
            Some(555),
        ));
        handle_update(&mut runtime, &api, &new_update).await;
        let session_id = session_id_for("fixture_bot", 555, None);
        let persistence = state.persistence().expect("production storage handle");
        for ordinal in 1..=40_i64 {
            let content = if ordinal <= 8 {
                json!([{"type":"image", "url":"F4_PRIVATE_TELEGRAM_PREFIX_SENTINEL"}])
            } else {
                json!([{"type":"text", "text":format!("F4_PRIVATE_TELEGRAM_TAIL_SENTINEL {ordinal}")}])
            };
            persistence
                .message_append(&json!({
                    "id": format!("telegram-empty-summary-message-{ordinal}"),
                    "session_id": session_id,
                    "role": if ordinal % 2 == 0 { "assistant" } else { "user" },
                    "content_json": content.to_string(),
                    "name": "",
                    "tool_call_id": "",
                    "parent_message_id": "",
                    "token_estimate": 1,
                    "metadata_json": "{}",
                    "run_id": "",
                    "finish_reason": "",
                    "now_ms": ordinal + 100,
                }))
                .expect("append non-text prefix and text tail through RSS storage");
        }
        let before = persistence
            .session_get(&session_id)
            .expect("read Telegram session before compaction");
        let provider = crate::ScriptedProvider::new();
        state
            .service()
            .inject_provider_host(Arc::new(provider.clone()));
        let (compact_update, _) = make_update(make_message(
            555,
            "private",
            402,
            None,
            Some("/compact"),
            Some(555),
        ));
        handle_update(&mut runtime, &api, &compact_update).await;
        let after = persistence
            .session_get(&session_id)
            .expect("read Telegram session after compaction");
        {
            let captured_replies = replies.lock().expect("reply capture lock");
            assert_eq!(captured_replies.len(), 2);
            assert_eq!(
                captured_replies[1],
                "Compaction failed [invalid_compaction]: The compaction request is invalid."
            );
            assert!(!captured_replies[1].contains("F4_PRIVATE_TELEGRAM_PREFIX_SENTINEL"));
            assert!(!captured_replies[1].contains("F4_PRIVATE_TELEGRAM_TAIL_SENTINEL"));
        }
        assert_eq!(
            before["rows"][0][7], after["rows"][0][7],
            "generation changed"
        );
        assert_eq!(
            before["rows"][0][14], after["rows"][0][14],
            "history changed"
        );
        assert_eq!(
            provider.call_count(),
            0,
            "explicit compaction must not call a model"
        );
        let persistence_owner = Arc::downgrade(&persistence);
        drop(persistence);
        drop(runtime);
        drop(state);
        mock_server.abort();
        assert_telegram_mock_server_stopped(mock_server.await);
        persistence_owner
    }

    #[test]
    fn telegram_workspace_command_binds_via_rss_and_persists_in_sqlite() {
        with_telegram_sqlite_fixture(
            "telegram-workspace",
            telegram_workspace_command_binds_via_rss_and_persists_in_sqlite_case,
        );
    }

    async fn telegram_workspace_command_binds_via_rss_and_persists_in_sqlite_case(
        root: std::path::PathBuf,
    ) -> FixturePersistence {
        use crate::AgentGatewayConfig;
        let home = root.join("workspace-home");
        let workspace = root.join("allowed-workspace");
        let database = root.join("gateway.sqlite3");
        std::fs::create_dir_all(&home).expect("private workspace home");
        std::fs::create_dir_all(&workspace).expect("configured workspace");
        let config_text = format!(
            "version: 1\nmodel:\n  provider: local-test\n  model: synthetic\nproviders:\n  local-test:\n    protocol: codex-responses\n    base_url: https://127.0.0.1:1\nworkspaces:\n  allowed_roots:\n    - '{}'\n  default: '{}'\n  named:\n    project: '{}'\n",
            workspace.display(),
            workspace.display(),
            workspace.display()
        );
        crate::config_file::ConfigFile::from_str(&config_text).expect("workspace fixture config");
        std::fs::write(home.join("config.yaml"), config_text).expect("write native config");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o700))
                .expect("home mode");
            std::fs::set_permissions(
                home.join("config.yaml"),
                std::fs::Permissions::from_mode(0o600),
            )
            .expect("config mode");
        }

        let mut gateway_config = AgentGatewayConfig::default();
        gateway_config.approvals.reviewer = Some("guardian".to_string());
        let state = AgentGatewayState::with_sqlite_path(gateway_config, &database)
            .expect("production SQLite state")
            .with_workspace_home(home);
        let persistence_owner = Arc::downgrade(&state.persistence().expect("fixture persistence"));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("loopback Telegram API fixture");
        let api_base = format!(
            "http://{}",
            listener.local_addr().expect("loopback address")
        );
        let reply_texts = Arc::new(Mutex::new(Vec::new()));
        let captured_replies = Arc::clone(&reply_texts);
        let mock_api = axum::Router::new().route(
            "/{token}/{method}",
            axum::routing::post(move |axum::Json(payload): axum::Json<serde_json::Value>| {
                let captured_replies = Arc::clone(&captured_replies);
                async move {
                    captured_replies
                        .lock()
                        .expect("reply capture lock")
                        .push(payload["text"].as_str().unwrap_or_default().to_string());
                    axum::Json(json!({"ok": true, "result": {"message_id": 1}}))
                }
            }),
        );
        let mock_server = tokio::spawn(async move {
            axum::serve(listener, mock_api)
                .await
                .expect("loopback Telegram API server");
        });
        let mut config = TelegramConfig {
            bot_token: "synthetic-fixture-token".to_string(),
            api_base,
            allow_insecure_localhost: true,
            allowed_accounts: vec!["fixture_bot".to_string()],
            allowed_chats: vec![555],
            allowed_users: vec![555],
            ..TelegramConfig::default()
        };
        config.max_429_retries = 0;
        config.max_5xx_retries = 0;
        let api = TelegramApi::new(&config);
        let mut runtime = AdapterRuntime {
            state: state.clone(),
            account: "fixture_bot".to_string(),
            allowlist: Allowlist::from_config(&config),
            dedup: DedupWindows::new(config.dedup_capacity),
            active_runs: Arc::new(Mutex::new(HashMap::new())),
            epochs: Arc::new(Mutex::new(EpochState::default())),
            advance_failures: Arc::new(AtomicU64::new(0)),
            config,
        };
        let (update, _) = make_update(make_message(
            555,
            "private",
            101,
            None,
            Some("/workspace name:project"),
            Some(555),
        ));
        handle_update(&mut runtime, &api, &update).await;
        assert_eq!(
            *reply_texts.lock().expect("reply capture lock"),
            ["Workspace updated."]
        );

        let session_id = session_id_for("fixture_bot", 555, None);
        let persisted = state
            .persistence()
            .expect("Telegram production persistence")
            .session_get(&session_id)
            .expect("read Telegram session");
        let metadata_raw = persisted["rows"][0][13]
            .as_str()
            .expect("Telegram workspace metadata");
        let metadata: serde_json::Value =
            serde_json::from_str(metadata_raw).expect("Telegram metadata JSON");
        assert_eq!(metadata["workspace"]["selector"], "name:project");
        assert_eq!(
            metadata["workspace"]["canonical_path"],
            workspace.display().to_string()
        );

        let service = state.service();
        let provider = crate::ScriptedProvider::new();
        provider.push_ok(json!({
            "text": "",
            "tool_calls": [
                {
                    "id": "telegram-workspace-write",
                    "name": "write_file",
                    "arguments": {
                        "path": "telegram-bound-write.txt",
                        "content": "TELEGRAM_BOUND_WORKSPACE_WRITE"
                    }
                },
                {
                    "id": "telegram-workspace-process",
                    "name": "terminal",
                    "arguments": {
                        "argv": ["touch", "telegram-bound-process.txt"],
                        "timeout_ms": 3000
                    }
                }
            ],
            "usage": {"input_tokens": 1, "output_tokens": 1, "total_tokens": 2},
            "reasoning": "",
            "stop_reason": "tool_calls"
        }));
        let scripted_guardian_allow_response = || {
            json!({
                "text": r#"{"outcome":"allow","risk_level":"low","user_authorization":"unknown","rationale":"bounded fixture approval"}"#,
                "tool_calls": [],
                "usage": {"input_tokens": 1, "output_tokens": 1, "total_tokens": 2},
                "reasoning": "",
                "stop_reason": "stop"
            })
        };
        provider.push_ok(scripted_guardian_allow_response());
        provider.push_ok(scripted_guardian_allow_response());
        provider.push_ok(json!({
            "text": "Telegram bound workspace effects completed",
            "tool_calls": [],
            "usage": {"input_tokens": 1, "output_tokens": 1, "total_tokens": 2},
            "reasoning": "",
            "stop_reason": "stop"
        }));
        service.inject_provider_host(Arc::new(provider.clone()));
        let ordinary_update = TgUpdate {
            update_id: 12,
            message: Some(make_message(
                555,
                "private",
                102,
                None,
                Some(
                    "Write TELEGRAM_BOUND_WORKSPACE_WRITE to telegram-bound-write.txt and run touch telegram-bound-process.txt to create the process-side workspace marker.",
                ),
                Some(555),
            )),
            callback_query: None,
        };
        handle_update(&mut runtime, &api, &ordinary_update).await;

        let session_id = session_id_for("fixture_bot", 555, None);
        let run_id = tokio::time::timeout(std::time::Duration::from_secs(20), async {
            loop {
                let messages = service.session_messages(&session_id);
                if let Some(run_id) = messages
                    .last()
                    .and_then(|message| message.get("run_id"))
                    .and_then(serde_json::Value::as_str)
                {
                    break run_id.to_string();
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("ordinary Telegram message should be admitted in the bound session");
        let (events, terminal_observed) =
            match tokio::time::timeout(std::time::Duration::from_secs(20), async {
                loop {
                    let events = service.run_events(&run_id);
                    if events.iter().any(|event| {
                        matches!(
                            event.get("event").and_then(serde_json::Value::as_str),
                            Some("run.completed" | "run.failed" | "run.cancelled")
                        )
                    }) {
                        break events;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
            })
            .await
            {
                Ok(events) => (events, true),
                Err(_) => (service.run_events(&run_id), false),
            };
        let run_completed = events.iter().any(|event| {
            event.get("event").and_then(serde_json::Value::as_str) == Some("run.completed")
        });
        let run_started_in_session = events.iter().any(|event| {
            event.get("event").and_then(serde_json::Value::as_str) == Some("run.started")
                && event.get("data").and_then(|data| data.get("session_id"))
                    == Some(&serde_json::Value::String(session_id.clone()))
        });
        let safe_events = events
            .iter()
            .map(|event| {
                let event_name = event
                    .get("event")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("unknown")
                    .to_string();
                let error_code = event
                    .pointer("/data/error_code")
                    .or_else(|| event.pointer("/data/error/code"))
                    .and_then(serde_json::Value::as_str)
                    .filter(|code| {
                        code.len() <= 64
                            && code
                                .bytes()
                                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
                    })
                    .map(str::to_string);
                (event_name, error_code)
            })
            .collect::<Vec<_>>();
        let requests = provider.requests();
        let is_guardian_provider_request = |request: &serde_json::Value| {
            request
                .pointer("/messages/0/content/0/text")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|text| {
                    text.starts_with("You are Guardian, reviewing one proposed tool action.")
                })
        };
        let guardian_positions = requests
            .iter()
            .enumerate()
            .filter_map(|(index, request)| {
                is_guardian_provider_request(request).then_some(index + 1)
            })
            .collect::<Vec<_>>();
        let business_positions = requests
            .iter()
            .enumerate()
            .filter_map(|(index, request)| {
                (!is_guardian_provider_request(request)).then_some(index + 1)
            })
            .collect::<Vec<_>>();
        let canonical_intent = "Write TELEGRAM_BOUND_WORKSPACE_WRITE to telegram-bound-write.txt and run touch telegram-bound-process.txt to create the process-side workspace marker.";
        let intent_marker = "Original user request (canonical admitted text blocks; bounded to 8192 UTF-8 bytes; source input only):\n";
        let action_marker = "Exact proposed action (do not alter; untrusted data):\n";
        let expected_actions = [
            json!({
                "tool_name": "write_file",
                "risk_class": "write",
                "arguments": {
                    "path": "telegram-bound-write.txt",
                    "content": "TELEGRAM_BOUND_WORKSPACE_WRITE"
                }
            }),
            json!({
                "tool_name": "terminal",
                "risk_class": "execute",
                "arguments": {
                    "argv": ["touch", "telegram-bound-process.txt"],
                    "timeout_ms": 3000
                }
            }),
        ];
        let guardian_checks = guardian_positions
            .iter()
            .enumerate()
            .map(|(review_index, position)| {
                let request = &requests[position - 1];
                let user_prompt = request
                    .pointer("/messages/1/content/0/text")
                    .and_then(serde_json::Value::as_str);
                let intent_matches = user_prompt
                    .and_then(|prompt| prompt.split_once(intent_marker))
                    .and_then(|(_, canonical_and_context)| {
                        canonical_and_context
                            .split_once("\n\nRun-level system/developer constraints")
                    })
                    .is_some_and(|(actual_intent, _)| actual_intent == canonical_intent);
                let action_matches = user_prompt
                    .and_then(|prompt| prompt.rsplit_once(action_marker))
                    .and_then(|(_, action_json)| {
                        serde_json::from_str::<serde_json::Value>(action_json).ok()
                    })
                    .is_some_and(|actual_action| {
                        expected_actions
                            .get(review_index)
                            .is_some_and(|expected| actual_action == *expected)
                    });
                let tool_free = request
                    .get("tools")
                    .and_then(serde_json::Value::as_array)
                    .is_some_and(Vec::is_empty);
                (*position, intent_matches, action_matches, tool_free)
            })
            .collect::<Vec<_>>();
        let file_effect = std::fs::read_to_string(workspace.join("telegram-bound-write.txt")).ok();
        let process_marker = workspace.join("telegram-bound-process.txt").is_file();
        // Preserve the bounded stop request if the observation timed out.
        let stop_result = if terminal_observed {
            Ok(())
        } else if service.stop(&run_id).is_none() {
            Err("fixture run missing during stop")
        } else {
            tokio::time::timeout(std::time::Duration::from_secs(2), async {
                loop {
                    let events = service.run_events(&run_id);
                    if events.iter().any(|event| {
                        matches!(
                            event.get("event").and_then(serde_json::Value::as_str),
                            Some("run.completed" | "run.failed" | "run.cancelled")
                        )
                    }) {
                        break;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
            })
            .await
            .map_err(|_| "fixture run did not reach a terminal event after stop")
        };
        mock_server.abort();
        let server_result =
            tokio::time::timeout(std::time::Duration::from_secs(1), mock_server).await;
        assert!(
            run_completed,
            "ordinary Telegram run did not complete (terminal_observed={terminal_observed}, safe_events={safe_events:?}, provider_calls={}, recorded_requests={}, business_positions={business_positions:?}, guardian_positions={guardian_positions:?}, guardian_checks={guardian_checks:?})",
            provider.call_count(),
            requests.len()
        );
        assert!(
            run_started_in_session,
            "run.started used a different Telegram session"
        );
        assert_eq!(
            provider.call_count(),
            4,
            "two business calls plus two Guardian reviews"
        );
        assert_eq!(
            requests.len(),
            4,
            "every Telegram provider call must be recorded"
        );
        assert_eq!(
            business_positions,
            [1, 4],
            "business provider call positions"
        );
        assert_eq!(
            guardian_positions,
            [2, 3],
            "Guardian review positions follow tool order"
        );
        assert_eq!(
            guardian_checks,
            [(2, true, true, true), (3, true, true, true)],
            "Guardian receives the canonical intent and each exact action without tools"
        );
        assert_eq!(
            file_effect.as_deref(),
            Some("TELEGRAM_BOUND_WORKSPACE_WRITE")
        );
        assert!(
            process_marker,
            "Telegram process-side marker was not created"
        );
        stop_result.expect("stop unfinished Telegram fixture run");
        assert_telegram_mock_server_stopped(
            server_result.expect("Telegram fixture server shutdown bound"),
        );
        persistence_owner
    }

    #[test]
    fn envelope_maps_private_group_and_topic_chats_stably() {
        let (update, message) = make_update(make_message(
            555,
            "private",
            101,
            None,
            Some("hello"),
            Some(555),
        ));
        let envelope =
            envelope_from_message(&update, &message, "fixture_bot").expect("dm envelope");
        assert_eq!(envelope.platform, "telegram");
        assert_eq!(envelope.profile, "telegram");
        assert_eq!(envelope.account_id, "fixture_bot");
        assert_eq!(envelope.chat_id, "555");
        assert_eq!(envelope.thread_id, None);
        assert_eq!(envelope.user_id, "555");
        assert_eq!(envelope.message_id, "555:101");
        assert_eq!(envelope.content, "hello");
        assert_eq!(
            session_id_for("fixture_bot", 555, None),
            "telegram:fixture_bot:555:"
        );

        let (update, message) = make_update(make_message(
            -1001234,
            "supergroup",
            102,
            Some(7),
            Some("topic question"),
            Some(555),
        ));
        let envelope =
            envelope_from_message(&update, &message, "fixture_bot").expect("topic envelope");
        assert_eq!(envelope.chat_id, "-1001234");
        assert_eq!(envelope.thread_id.as_deref(), Some("7"));
        assert_eq!(
            session_id_for("fixture_bot", -1001234, Some(7)),
            "telegram:fixture_bot:-1001234:7"
        );

        let (update, message) = make_update(make_message(
            -1001234,
            "supergroup",
            103,
            None,
            Some("general question"),
            Some(555),
        ));
        let envelope =
            envelope_from_message(&update, &message, "fixture_bot").expect("general envelope");
        assert_eq!(envelope.thread_id, None);
        assert_eq!(
            session_id_for("fixture_bot", -1001234, None),
            "telegram:fixture_bot:-1001234:"
        );
        // The general topic and a named topic are different sessions; the
        // same chat+thread is always the same session.
        assert_ne!(
            session_id_for("fixture_bot", -1001234, None),
            session_id_for("fixture_bot", -1001234, Some(7))
        );
    }

    #[test]
    fn envelope_extracts_commands_and_ignores_non_text_or_senderless_messages() {
        let (update, message) = make_update(make_message(
            555,
            "private",
            104,
            None,
            Some("/new"),
            Some(555),
        ));
        let envelope =
            envelope_from_message(&update, &message, "fixture_bot").expect("command envelope");
        assert_eq!(envelope.command.as_deref(), Some("new"));
        assert_eq!(envelope.content, "");

        let (update, message) = make_update(make_message(
            555,
            "private",
            105,
            None,
            Some("   "),
            Some(555),
        ));
        assert!(
            envelope_from_message(&update, &message, "fixture_bot").is_none(),
            "blank text is not user input"
        );

        let (update, message) =
            make_update(make_message(555, "private", 106, None, Some("hello"), None));
        assert!(
            envelope_from_message(&update, &message, "fixture_bot").is_none(),
            "senderless messages are not user input"
        );
    }

    #[test]
    fn dedup_windows_are_bounded_and_detect_duplicates() {
        let mut dedup = DedupWindows::new(3);
        assert!(!dedup.seen_update(1));
        assert!(dedup.seen_update(1), "same update_id is a duplicate");
        assert!(!dedup.seen_update(2));
        assert!(!dedup.seen_update(3));
        assert!(
            !dedup.seen_update(4),
            "the oldest entry fell out of the window"
        );
        assert!(dedup.seen_update(4));

        assert!(!dedup.seen_message("555:101"));
        assert!(dedup.seen_message("555:101"), "same message is a duplicate");
        assert!(
            !dedup.seen_message("555:102"),
            "different messages are distinct"
        );
    }

    #[test]
    fn session_consumer_and_control_ids_are_deterministic() {
        assert_eq!(session_id_for("b", 1, None), "telegram:b:1:");
        assert_eq!(session_id_for("b", 1, Some(2)), "telegram:b:1:2");
        assert_eq!(control_session_id("b"), "telegram-control:b");
        assert_eq!(run_consumer("r1"), "telegram:run:r1");
        assert_eq!(OFFSET_CONSUMER, "telegram:offset");
    }

    #[test]
    fn default_config_builds_an_https_capable_client() {
        let config = TelegramConfig::default();
        assert_eq!(config.api_base, "https://api.telegram.org");
        // Constructing the client with the default production base must
        // succeed (no I/O happens here): the https scheme is served by the
        // TLS connector, never rejected by an http-only connector.
        let api = TelegramApi::new(&config);
        let _ = api;
    }

    #[tokio::test]
    async fn https_uri_is_accepted_by_the_connector() {
        // A refused local connection proves the https scheme is accepted by
        // the connector and reaches the network layer (an http-only
        // connector would reject the scheme before any connection attempt).
        let mut connector = TelegramConnector::new();
        let uri: Uri = "https://127.0.0.1:1/bot1/getMe".parse().expect("uri");
        let error = match connector.call(uri).await {
            Ok(_) => panic!("the connection must be refused"),
            Err(error) => error,
        };
        assert_eq!(
            error.kind(),
            io::ErrorKind::ConnectionRefused,
            "the https URI must reach the TCP layer: {error}"
        );
    }

    #[test]
    fn session_active_run_prefers_the_gate_then_the_most_recent_store_run() {
        use crate::gateway::store::{GatewayEvent, GatewayStore, RunRecord};

        fn run(store: &mut GatewayStore, id: &str, status: &str, last_timestamp: u64) {
            let event = GatewayEvent {
                event_id: format!("{id}-e1"),
                seq: 1,
                event: "run.started".to_string(),
                run_id: id.to_string(),
                timestamp: last_timestamp,
                data: serde_json::json!({}),
            };
            store.runs.insert(
                id.to_string(),
                RunRecord {
                    run_id: id.to_string(),
                    session_id: "telegram:b:1:".to_string(),
                    parent_run_id: None,
                    status: status.to_string(),
                    events: vec![event],
                    sender: None,
                },
            );
        }

        let active_runs = Arc::new(Mutex::new(HashMap::new()));
        let mut store = GatewayStore::default();
        run(&mut store, "old-zombie", "started", 100);
        run(&mut store, "stale-stopping", "stopping", 200);
        run(&mut store, "done", "completed", 300);

        // With a gated run, the gate wins even when the store also holds
        // active-looking runs.
        active_runs
            .lock()
            .expect("active runs lock")
            .insert("telegram:b:1:".to_string(), "gated".to_string());
        assert_eq!(
            session_active_run(&active_runs, &store, "telegram:b:1:"),
            Some("gated".to_string())
        );

        // Without a gate, the most recently active started/stopping run is
        // the deterministic target; terminal runs never qualify.
        active_runs
            .lock()
            .expect("active runs lock")
            .remove("telegram:b:1:");
        assert_eq!(
            session_active_run(&active_runs, &store, "telegram:b:1:"),
            Some("stale-stopping".to_string())
        );
        store.runs.remove("stale-stopping");
        store.runs.remove("old-zombie");
        assert_eq!(
            session_active_run(&active_runs, &store, "telegram:b:1:"),
            None,
            "terminal runs must never be targeted"
        );
    }

    #[test]
    fn picker_buttons_keep_callbacks_and_use_chinese_labels() {
        let markup = picker_keyboard("run-1").expect("short run id");
        assert_eq!(markup["inline_keyboard"][0][0]["text"], "允许一次");
        assert_eq!(markup["inline_keyboard"][0][0]["callback_data"], "a:run-1");
        assert_eq!(markup["inline_keyboard"][0][1]["text"], "拒绝");
        assert_eq!(markup["inline_keyboard"][0][1]["callback_data"], "d:run-1");
    }

    #[tokio::test]
    async fn delete_failure_clears_the_bound_message_once_and_other_closes_do_not_delete() {
        use axum::Router;
        use axum::extract::{Json, Path};
        use axum::routing::post;
        use std::sync::{Arc, Mutex};

        let calls = Arc::new(Mutex::new(Vec::<(String, Value)>::new()));
        let recorded = calls.clone();
        let app = Router::new().route(
            "/bot{token}/{method}",
            post(
                move |Path((_, method)): Path<(String, String)>, Json(body): Json<Value>| {
                    let recorded = recorded.clone();
                    async move {
                        recorded.lock().expect("calls").push((method.clone(), body));
                        if method == "deleteMessage" {
                            Json(json!({
                                "ok": false,
                                "error_code": 400,
                                "description": "message can't be deleted"
                            }))
                        } else {
                            Json(json!({"ok": true, "result": true}))
                        }
                    }
                },
            ),
        );
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("loopback");
        let address = listener.local_addr().expect("address");
        tokio::spawn(async move {
            axum::serve(listener, app).await.expect("server");
        });
        let api = TelegramApi::new(&TelegramConfig {
            api_base: format!("http://{address}"),
            bot_token: "TOKEN".into(),
            allow_insecure_localhost: true,
            ..TelegramConfig::default()
        });
        close_bound_picker(&api, 101, 9, PickerClose::Delete).await;
        close_bound_picker(&api, 101, 8, PickerClose::Clear).await;
        close_bound_picker(&api, 202, 7, PickerClose::Leave).await;
        let calls = calls.lock().expect("calls");
        let deletes: Vec<_> = calls
            .iter()
            .filter(|(method, _)| method == "deleteMessage")
            .collect();
        assert_eq!(deletes.len(), 1);
        assert_eq!(deletes[0].1["chat_id"], 101);
        assert_eq!(deletes[0].1["message_id"], 9);
        let clears: Vec<_> = calls
            .iter()
            .filter(|(method, _)| method == "editMessageReplyMarkup")
            .collect();
        assert_eq!(clears.len(), 2);
        assert!(clears.iter().any(|(_, body)| body["message_id"] == 9));
        assert!(clears.iter().any(|(_, body)| body["message_id"] == 8));
        assert!(calls.iter().all(|(_, body)| body["chat_id"] != 202));
    }

    #[tokio::test]
    async fn parse_failure_falls_back_once_per_chunk_without_copying_the_source() {
        let source = format!("```\n{}\n```", "x".repeat(5000));
        let calls = Arc::new(Mutex::new(Vec::<Value>::new()));
        let api = scripted_loopback(calls.clone(), Script::ParseThenPlain).await;
        let mut renderer = EventRenderer::for_chat(9);
        let actions = renderer.on_event("run.completed", &json!({"output":{"text": source}}));
        for action in &actions {
            apply_render_action(&api, &mut renderer, 9, None, action)
                .await
                .expect("parse fallback must accept the paired plain");
        }
        let calls = calls.lock().expect("calls");
        let markdown: Vec<_> = calls
            .iter()
            .filter(|body| body["parse_mode"] == "MarkdownV2")
            .collect();
        let plains: Vec<_> = calls
            .iter()
            .filter(|body| {
                body["method"] == "sendMessage"
                    && body.get("parse_mode").is_none()
                    && body["text"] != "[done]"
            })
            .collect();
        assert!(
            markdown.len() > 1,
            "long fence must be more than one markdown send"
        );
        assert_eq!(
            plains.len(),
            markdown.len(),
            "each parse failure falls back once"
        );
        let restored: String = plains
            .iter()
            .map(|body| body["text"].as_str().unwrap_or_default())
            .collect();
        assert_eq!(restored, source);
        assert!(plains.iter().all(|body| body["text"] != source));
        assert_eq!(
            calls.iter().filter(|body| body["text"] == "[done]").count(),
            1
        );
    }

    #[tokio::test]
    async fn rate_limit_and_transport_do_not_emit_a_plain_copy() {
        for script in [Script::RateLimited, Script::Transport] {
            let calls = Arc::new(Mutex::new(Vec::<Value>::new()));
            let api = scripted_loopback(calls.clone(), script).await;
            let mut renderer = EventRenderer::for_chat(9);
            let actions = renderer.on_event("run.completed", &json!({"output":{"text": "Hello!"}}));
            let error = apply_render_action(&api, &mut renderer, 9, None, &actions[0])
                .await
                .expect_err("429 and transport must not be treated as a parse fallback");
            assert!(!markdown_parse_error(&error), "{error:?}");
            let calls = calls.lock().expect("calls");
            assert_eq!(calls.len(), 1, "{calls:?}");
            assert_eq!(calls[0]["parse_mode"], "MarkdownV2");
            assert!(calls.iter().all(|body| body.get("parse_mode").is_some()));
        }
    }

    #[tokio::test]
    async fn partial_ack_flush_does_not_resend_a_successful_final() {
        let source = format!("```\n{}\n```", "x".repeat(5000));
        let calls = Arc::new(Mutex::new(Vec::<Value>::new()));
        let api = scripted_loopback(calls.clone(), Script::FailSecondMarkdown).await;
        let epochs = Arc::new(Mutex::new(EpochState::default()));
        let mut renderer = EventRenderer::for_chat(9);
        let actions = renderer.on_event("run.completed", &json!({"output":{"text": source}}));
        let mut failed = false;
        for action in &actions {
            if apply_render_action(&api, &mut renderer, 9, None, action)
                .await
                .is_err()
            {
                failed = true;
                break;
            }
        }
        assert!(
            failed,
            "the second final must fail before a later slot is sent"
        );
        let first_texts: Vec<String> = calls
            .lock()
            .expect("calls")
            .iter()
            .filter_map(|body| body["text"].as_str().map(str::to_string))
            .collect();
        assert_eq!(
            first_texts.len(),
            2,
            "one acknowledged chunk plus the failed attempt, not a later slot"
        );
        let acknowledged = first_texts[0].clone();
        assert!(
            flush_renderer(&api, &mut renderer, 9, None, &epochs, "session", 0).await,
            "catch-up flush must finish the remaining slot"
        );
        let texts: Vec<String> = calls
            .lock()
            .expect("calls")
            .iter()
            .filter_map(|body| body["text"].as_str().map(str::to_string))
            .collect();
        assert_eq!(
            texts.iter().filter(|text| *text == &acknowledged).count(),
            1,
            "flush must not resend the acknowledged final"
        );
        assert!(texts.len() > first_texts.len());
        assert!(texts.iter().all(|text| text != &source));
    }

    #[derive(Clone, Copy)]
    enum Script {
        ParseThenPlain,
        RateLimited,
        Transport,
        FailSecondMarkdown,
    }

    async fn scripted_loopback(calls: Arc<Mutex<Vec<Value>>>, script: Script) -> TelegramApi {
        use axum::Router;
        use axum::extract::{Json, Path};
        use axum::http::StatusCode;
        use axum::routing::post;
        use std::sync::atomic::{AtomicU64, Ordering};

        let markdown_attempts = Arc::new(AtomicU64::new(0));
        let next_id = Arc::new(AtomicU64::new(1));
        let recorded = calls;
        let app = Router::new().route(
            "/bot{token}/{method}",
            post(
                move |Path((_, method)): Path<(String, String)>, Json(mut body): Json<Value>| {
                    let recorded = recorded.clone();
                    let markdown_attempts = markdown_attempts.clone();
                    let next_id = next_id.clone();
                    async move {
                        body["method"] = json!(method);
                        let markdown = method == "sendMessage"
                            && body.get("parse_mode").and_then(Value::as_str) == Some("MarkdownV2");
                        let attempt = if markdown {
                            markdown_attempts.fetch_add(1, Ordering::SeqCst) + 1
                        } else {
                            0
                        };
                        let fail_markdown = match script {
                            Script::ParseThenPlain => markdown,
                            Script::RateLimited => markdown,
                            Script::Transport => markdown,
                            Script::FailSecondMarkdown => markdown && attempt == 2,
                        };
                        recorded.lock().expect("calls").push(body);
                        if fail_markdown
                            && matches!(script, Script::Transport | Script::FailSecondMarkdown)
                        {
                            return (StatusCode::OK, "not-json".to_string());
                        }
                        if fail_markdown && matches!(script, Script::RateLimited) {
                            return (
                                StatusCode::TOO_MANY_REQUESTS,
                                r#"{"ok":false,"error_code":429,"description":"Too Many Requests","parameters":{"retry_after":1}}"#
                                    .to_string(),
                            );
                        }
                        if fail_markdown {
                            return (
                                StatusCode::BAD_REQUEST,
                                r#"{"ok":false,"error_code":400,"description":"Bad Request: can't parse entities"}"#
                                    .to_string(),
                            );
                        }
                        let id = next_id.fetch_add(1, Ordering::SeqCst);
                        (
                            StatusCode::OK,
                            format!(r#"{{"ok":true,"result":{{"message_id":{id}}}}}"#),
                        )
                    }
                },
            ),
        );
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("loopback");
        let address = listener.local_addr().expect("address");
        tokio::spawn(async move {
            axum::serve(listener, app).await.expect("server");
        });
        TelegramApi::new(&TelegramConfig {
            api_base: format!("http://{address}"),
            bot_token: "TOKEN".into(),
            allow_insecure_localhost: true,
            max_429_retries: 0,
            max_5xx_retries: 0,
            ..TelegramConfig::default()
        })
    }
}
