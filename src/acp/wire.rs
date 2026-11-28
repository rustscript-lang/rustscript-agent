//! Resource policy around the SDK's `Lines` transport. The SDK still parses,
//! dispatches, assigns forwarded IDs and correlates replies.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::process::{ExitStatus, Stdio};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use agent_client_protocol::{
    Error, Lines, RawJsonRpcId, RawJsonRpcMessage, RawJsonRpcNotification, RawJsonRpcParams,
    TransportFrame, UntypedMessage,
};
use futures_util::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use futures_util::{Sink, Stream, sink, stream};
use serde_json::Value;
use tokio::io::ReadBuf;
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::time::{sleep, timeout};

use super::{AcpProxyConfig, Shutdown, TerminationCause};

// Counts bytes before LF (including any CR), before the SDK can accumulate a
// line. SDK-assigned IDs and injected declarations may add bytes on output.
const MAX_LINE_BYTES: usize = 1024 * 1024;
const MAX_PENDING_REQUESTS: usize = 1024;
const MAX_PENDING_REQUEST_BYTES: usize = 16 * MAX_LINE_BYTES;
const NON_REQUEST_LIMIT: Limits = Limits {
    count: 1024,
    bytes: 16 * MAX_LINE_BYTES,
};
const NOTICE_RECEIPT: &str = "rustscript-acp-write-receipt";
// These are subordinate to the proxy's existing absolute shutdown deadline.
const HARNESS_EXIT_GRACE: Duration = Duration::from_secs(1);
const HARNESS_TERM_GRACE: Duration = Duration::from_secs(2);

#[derive(Default)]
struct RequestWindow {
    ids: HashMap<RawJsonRpcId, RequestCharge>,
    bytes: usize,
}

struct RequestCharge {
    bytes: usize,
    forwarded: Option<RawJsonRpcId>,
    reply_bytes: Option<usize>,
}

impl RequestWindow {
    fn admit(&mut self, id: RawJsonRpcId, bytes: usize) -> bool {
        if self.ids.len() >= MAX_PENDING_REQUESTS
            || self.bytes + bytes > MAX_PENDING_REQUEST_BYTES
            || self.ids.contains_key(&id)
        {
            return false;
        }
        self.ids.insert(
            id,
            RequestCharge {
                bytes,
                forwarded: None,
                reply_bytes: None,
            },
        );
        self.bytes += bytes;
        true
    }

    fn retire(&mut self, id: &RawJsonRpcId) -> Option<RequestCharge> {
        let charge = self.ids.remove(id)?;
        self.bytes -= charge.bytes;
        Some(charge)
    }
}

#[derive(Clone, Copy)]
struct Limits {
    count: usize,
    bytes: usize,
}

#[derive(Default)]
struct Budget {
    count: usize,
    bytes: usize,
}

impl Budget {
    fn admit(&mut self, len: usize, limit: Limits) -> bool {
        if self.count >= limit.count || len > limit.bytes - self.bytes {
            return false;
        }
        self.count += 1;
        self.bytes += len;
        true
    }

    fn retire(&mut self, len: usize) {
        self.count -= 1;
        self.bytes -= len;
    }
}

#[derive(Clone, Copy)]
pub(super) enum Peer {
    Client,
    Harness,
}

impl Peer {
    fn opposite(self) -> Self {
        match self {
            Self::Client => Self::Harness,
            Self::Harness => Self::Client,
        }
    }
}

#[derive(Default)]
struct PeerWindow {
    requests: RequestWindow,
    // SDK-assigned ID -> original ID. Only the first response can spend a
    // credit. No values for unsolicited or duplicate replies enter the SDK.
    expected: HashMap<RawJsonRpcId, (RawJsonRpcId, bool)>,
    replies: Budget,
    notices: Budget,
    undispatched: VecDeque<usize>,
    dispatched: BTreeMap<u64, (usize, Option<RawJsonRpcParams>)>,
    next_notice: u64,
    saturated: bool,
}

/// Per-source, per-class count and byte limits for every unbounded queue in
/// the SDK and bridge. The SDK still owns routing and dispatch. This side
/// ledger owns only credits, and returns them on physical write + flush.
#[derive(Clone)]
pub(super) struct WirePolicy {
    windows: Arc<Mutex<[PeerWindow; 2]>>,
    limit: Limits,
}

impl Default for WirePolicy {
    fn default() -> Self {
        Self {
            windows: Arc::default(),
            limit: NON_REQUEST_LIMIT,
        }
    }
}

#[derive(Debug, Eq, PartialEq)]
enum Admission {
    Forward,
    Ignore,
    Cutoff,
}

impl WirePolicy {
    pub(super) fn close_cause(&self, peer: Peer, shutdown: &Shutdown, failure: TerminationCause) {
        if self.windows.lock().unwrap()[peer as usize].saturated {
            // The SDK invokes on_close after dispatching its accepted input
            // prefix. Claiming earlier drops already-admitted client notices.
            shutdown.claim(failure);
        }
    }

    /// Bind a reply credit to the request's existing wire lifetime. The SDK
    /// still chooses the forwarded ID and correlates the actual reply.
    pub(super) fn expect_reply(
        &self,
        target: Peer,
        sdk_id: &RawJsonRpcId,
        original: &RawJsonRpcId,
    ) {
        let mut windows = self.windows.lock().unwrap();
        let Some(request) = windows[target.opposite() as usize]
            .requests
            .ids
            .get_mut(original)
        else {
            return;
        };
        request.forwarded = Some(sdk_id.clone());
        windows[target as usize]
            .expected
            .insert(sdk_id.clone(), (original.clone(), false));
    }

    fn begin_request_write(&self, target: Peer, id: &RawJsonRpcId) {
        if let Some((_, writing)) = self.windows.lock().unwrap()[target as usize]
            .expected
            .get_mut(id)
        {
            *writing = true;
        }
    }

    fn admit(&self, source: Peer, frame: RawJsonRpcMessage, len: usize) -> Admission {
        let mut windows = self.windows.lock().unwrap();
        let source_index = source as usize;
        match frame {
            RawJsonRpcMessage::Request(request) => {
                if windows[source_index].requests.admit(request.id, len) {
                    Admission::Forward
                } else {
                    Admission::Cutoff
                }
            }
            RawJsonRpcMessage::Notification(notice) => {
                let value = notice
                    .params
                    .map_or(Value::Null, RawJsonRpcParams::into_value);
                let len = notice_size(&notice.method, &value);
                let window = &mut windows[source_index];
                if !window.notices.admit(len, self.limit) {
                    window.saturated = true;
                    return Admission::Cutoff;
                }
                window.undispatched.push_back(len);
                Admission::Forward
            }
            response @ RawJsonRpcMessage::Response(_) => {
                let window = &mut windows[source_index];
                let id = response.response_id().unwrap();
                if !window.expected.get(id).is_some_and(|(_, writing)| *writing) {
                    return Admission::Ignore;
                }
                let (original, _) = window.expected.remove(id).unwrap();
                if !window.replies.admit(len, self.limit) {
                    window.saturated = true;
                    return Admission::Cutoff;
                }
                let request = windows[source.opposite() as usize]
                    .requests
                    .ids
                    .get_mut(&original)
                    .expect("expected reply belongs to an active request");
                request.reply_bytes = Some(len);
                Admission::Forward
            }
        }
    }

    /// Before publication, move the ingress charge to a local write receipt.
    /// The locked v1 SDK dispatches at most one unchanged notification per
    /// frame, in order. A skipped prefix (e.g. pre-initialize) can be retired;
    /// an equal-sized skipped item is indistinguishable but transfers exactly
    /// the same credit, retaining the other item until a later dispatch.
    pub(super) fn track_notice(&self, source: Peer, mut notice: UntypedMessage) -> UntypedMessage {
        let len = notice_size(&notice.method, &notice.params);
        let mut windows = self.windows.lock().unwrap();
        let window = &mut windows[source as usize];
        let index = window
            .undispatched
            .iter()
            .position(|&size| size == len)
            .expect("v1 dispatch must match a wire notification charge");
        for skipped in window.undispatched.drain(..index) {
            window.notices.retire(skipped);
        }
        window.undispatched.pop_front();
        window.next_notice += 1;
        let ticket = window.next_notice;
        let params = RawJsonRpcParams::from_value(notice.params).expect("validated v1 params");
        window.dispatched.insert(ticket, (len, params));
        // The SDK checks the original method. Its output queues hold a local
        // receipt; the bounded ledger owns the original params. SDK-generated
        // cancellations carry no receipt. Receipt-shaped peer data stays behind
        // its own receipt and is restored only once, at the physical sink.
        notice.params = serde_json::json!([NOTICE_RECEIPT, ticket]);
        notice
    }

    fn restore_notice(
        &self,
        source: Peer,
        mut notice: RawJsonRpcNotification,
        ticket: u64,
    ) -> io::Result<String> {
        notice.params = self.windows.lock().unwrap()[source as usize]
            .dispatched
            .get_mut(&ticket)
            .ok_or_else(|| io::Error::other("invalid ACP write receipt"))?
            .1
            .take();
        Ok(serde_json::to_string(&RawJsonRpcMessage::Notification(
            notice,
        ))?)
    }

    fn begin_reply_write(&self, target: Peer, id: &RawJsonRpcId) -> Option<usize> {
        let mut windows = self.windows.lock().unwrap();
        let request = windows[target as usize].requests.retire(id)?;
        if let Some(sdk_id) = request.forwarded {
            windows[target.opposite() as usize].expected.remove(&sdk_id);
        }
        request.reply_bytes
    }

    fn finish_write(&self, source: Peer, reply: Option<usize>, notice: Option<u64>) {
        let mut windows = self.windows.lock().unwrap();
        let window = &mut windows[source as usize];
        if let Some(len) = reply {
            window.replies.retire(len);
        }
        if let Some(ticket) = notice {
            // Output from the SDK is FIFO. An earlier receipt still present
            // here was suppressed during publication or by the SDK.
            while window
                .dispatched
                .first_key_value()
                .is_some_and(|(&n, _)| n <= ticket)
            {
                let (_, (len, _)) = window.dispatched.pop_first().unwrap();
                window.notices.retire(len);
            }
        }
    }
}

fn notice_size(method: &str, params: &Value) -> usize {
    serde_json::to_vec(&(method, params))
        .expect("JSON value serializes")
        .len()
}

fn notice_receipt(notice: &RawJsonRpcNotification) -> Option<u64> {
    if let Some(RawJsonRpcParams::Array(args)) = &notice.params
        && let [marker, ticket] = args.as_slice()
        && marker.as_str() == Some(NOTICE_RECEIPT)
    {
        return ticket.as_u64();
    }
    None
}

/// Track inbound requests from before SDK dispatch (including readiness) to
/// their terminal SDK output. Each peer has an independent ID namespace. A
/// same-peer collision has no unambiguous second response, and exhausting the
/// window is a terminal admission cutoff. Neither frame enters the SDK; the
/// synthetic EOF lets it drain and settle the already accepted prefix.
pub(super) fn bounded_transport(
    writer: impl AsyncWrite + Send + Unpin + 'static,
    reader: impl AsyncRead + Send + Unpin + 'static,
    shutdown: Shutdown,
    failure: TerminationCause,
    policy: WirePolicy,
    peer: Peer,
) -> Lines<
    impl Sink<String, Error = io::Error> + Send + 'static,
    impl Stream<Item = io::Result<String>> + Send + 'static,
> {
    let incoming = stream::try_unfold(BufReader::new(reader), {
        let policy = policy.clone();
        move |mut reader| {
            let policy = policy.clone();
            let shutdown = shutdown.clone();
            async move {
                'next: loop {
                    // SDK channels use nonblocking sends. Charge the Tokio
                    // budget for each frame without stalling a short coalesced
                    // prefix on individual scheduler turns.
                    tokio::task::consume_budget().await;
                    let mut bytes = Vec::new();
                    loop {
                        let chunk = reader.fill_buf().await?;
                        if chunk.is_empty() {
                            if bytes.is_empty() {
                                return Ok(None);
                            }
                            break;
                        }
                        let lf = chunk.iter().position(|byte| *byte == b'\n');
                        let take = lf.unwrap_or(chunk.len());
                        if bytes.len() + take > MAX_LINE_BYTES {
                            shutdown.claim(failure);
                            return Ok(None);
                        }
                        bytes.extend_from_slice(&chunk[..take]);
                        reader.consume_unpin(take + usize::from(lf.is_some()));
                        if lf.is_some() {
                            if bytes.last() == Some(&b'\r') {
                                bytes.pop();
                            }
                            break;
                        }
                    }
                    let len = bytes.len();
                    let line = String::from_utf8(bytes).unwrap_or_else(|error| {
                        String::from_utf8_lossy(error.as_bytes()).into_owned()
                    });
                    match TransportFrame::parse_json(&line) {
                        TransportFrame::Single(frame) => {
                            let request = matches!(frame, RawJsonRpcMessage::Request(_));
                            match policy.admit(peer, frame, len) {
                                Admission::Forward => return Ok(Some((line, reader))),
                                Admission::Ignore => continue 'next,
                                Admission::Cutoff => {
                                    if request {
                                        shutdown.claim(failure);
                                    }
                                    return Ok(None);
                                }
                            }
                        }
                        _ => {
                            // SDK parse errors can contain the original line. Do
                            // not dispatch malformed input into that error path.
                            shutdown.claim(failure);
                            return Ok(None);
                        }
                    }
                }
            }
        }
    });
    let outgoing = sink::unfold(writer, move |mut writer, mut line: String| {
        let policy = policy.clone();
        async move {
            let mut reply = None;
            let mut receipt = None;
            match serde_json::from_str::<RawJsonRpcMessage>(&line) {
                Ok(RawJsonRpcMessage::Request(request)) => {
                    policy.begin_request_write(peer, &request.id)
                }
                Ok(response @ RawJsonRpcMessage::Response(_)) => {
                    // Free the ID before writing so reuse cannot race the
                    // final flush. Keep the reply payload itself charged.
                    reply = policy.begin_reply_write(peer, response.response_id().unwrap());
                }
                Ok(RawJsonRpcMessage::Notification(notice)) => {
                    if let Some(ticket) = notice_receipt(&notice) {
                        line = policy.restore_notice(peer.opposite(), notice, ticket)?;
                        receipt = Some(ticket);
                    }
                }
                _ => {}
            }
            line.push('\n');
            writer.write_all(line.as_bytes()).await?;
            writer.flush().await?;
            if reply.is_some() || receipt.is_some() {
                policy.finish_write(peer.opposite(), reply, receipt);
            }
            Ok(writer)
        }
    });
    Lines::new(outgoing, incoming)
}

/// `Lines` uses futures I/O, whereas the locally owned child uses Tokio I/O.
pub(super) struct ChildIo<T>(pub T);

impl<T: tokio::io::AsyncRead + Unpin> AsyncRead for ChildIo<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let mut buf = ReadBuf::new(bytes);
        std::task::ready!(Pin::new(&mut self.0).poll_read(cx, &mut buf))?;
        Poll::Ready(Ok(buf.filled().len()))
    }
}

impl<T: tokio::io::AsyncWrite + Unpin> AsyncWrite for ChildIo<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, bytes)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

/// The locked SDK does not expose the child pipes or a pre-buffer size limit.
/// Own only the process and its byte streams here; the SDK owns the protocol.
pub(super) struct HarnessChild(Child);

impl HarnessChild {
    pub(super) fn spawn(config: &AcpProxyConfig) -> io::Result<(Self, ChildStdin, ChildStdout)> {
        let mut command = Command::new(config.command());
        command
            .args(config.arguments())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            // A null sink cannot backpressure the child or retain secrets.
            .stderr(Stdio::null())
            .kill_on_drop(true);
        #[cfg(unix)]
        command.process_group(0);
        let mut child = Self(command.spawn()?);
        let stdin = child.0.stdin.take().ok_or_else(pipe_unavailable)?;
        let stdout = child.0.stdout.take().ok_or_else(pipe_unavailable)?;
        Ok((child, stdin, stdout))
    }

    pub(super) async fn supervise(
        mut self,
        driver: impl Future<Output = Result<(), Error>>,
    ) -> Result<(), Error> {
        let mut driver = Box::pin(driver);
        tokio::select! {
            biased;
            result = &mut driver => result?,
            status = self.wait() => {
                check_exit(status)?;
                // A descendant may have kept pipes open. The group is
                // already terminated; give the SDK time to drain the exit.
                return timeout(HARNESS_EXIT_GRACE, driver).await.unwrap_or(Ok(()));
            }
        }
        // Drop the SDK transport (in particular, child stdin) before waiting
        // for the child's reaction to the ACP stdio shutdown signal.
        drop(driver);
        if let Ok(status) = timeout(HARNESS_EXIT_GRACE, self.wait()).await {
            return check_exit(status);
        }
        #[cfg(unix)]
        {
            signal_owned_group(&self.0, libc::SIGTERM);
            if timeout(HARNESS_TERM_GRACE, self.wait()).await.is_ok() {
                return Ok(());
            }
        }
        self.kill();
        // The outer absolute budget still applies to reaping a killed child.
        self.0.wait().await.map_err(|_| Error::internal_error())?;
        Ok(())
    }

    async fn wait(&mut self) -> io::Result<ExitStatus> {
        #[cfg(unix)]
        {
            // Keep the unreaped leader as the group identity anchor. A
            // normal Child::wait would release it before group cleanup.
            loop {
                let pid = self.0.id().ok_or_else(pipe_unavailable)? as libc::pid_t;
                if child_exited(pid)? {
                    signal_owned_group(&self.0, libc::SIGKILL);
                    break;
                }
                sleep(Duration::from_millis(20)).await;
            }
        }
        self.0.wait().await
    }

    fn kill(&mut self) {
        #[cfg(unix)]
        signal_owned_group(&self.0, libc::SIGKILL);
        let _ = self.0.start_kill();
    }
}

impl Drop for HarnessChild {
    fn drop(&mut self) {
        // Cancellation cannot await. Tokio owns the direct-child reap; signal
        // the group while the unreaped direct child's identity still exists.
        self.kill();
    }
}

fn check_exit(status: io::Result<ExitStatus>) -> Result<(), Error> {
    if status.is_ok_and(|status| status.success()) {
        Ok(())
    } else {
        Err(Error::internal_error())
    }
}

fn pipe_unavailable() -> io::Error {
    io::Error::other("ACP harness pipe unavailable")
}

#[cfg(unix)]
fn child_exited(pid: libc::pid_t) -> io::Result<bool> {
    loop {
        // SAFETY: waitid initializes the output; a zero si_pid means no exit.
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        let result = unsafe {
            libc::waitid(
                libc::P_PID,
                pid as libc::id_t,
                &mut info,
                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
            )
        };
        if result == 0 {
            // SAFETY: waitid returned a child status or a zeroed structure.
            return Ok(unsafe { info.si_pid() } == pid);
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

#[cfg(unix)]
fn signal_owned_group(child: &Child, signal: libc::c_int) {
    if let Some(pid) = child.id()
        && child_exited(pid as libc::pid_t).is_ok()
    {
        // SAFETY: group was created at spawn, and the ownership check did
        // not reap its leader. No other code holds this child's wait handle.
        unsafe { libc::kill(-(pid as libc::pid_t), signal) };
    }
}

#[cfg(test)]
mod tests {
    use agent_client_protocol::{Agent, ConnectTo};
    use futures_util::{StreamExt, io};
    use serde_json::json;
    use tokio::sync::{Notify, oneshot};

    use super::*;

    #[tokio::test]
    async fn backpressure_unsolicited_reply_stays_out_of_sdk() {
        let input = concat!(
            "{\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{\"label\":\"fixture\"}}\n",
            "{\"jsonrpc\":\"2.0\",\"method\":\"fixture/notice\",\"params\":{}}\n",
        );
        let lines = bounded_transport(
            io::sink(),
            io::Cursor::new(input.as_bytes()),
            Shutdown::new(),
            TerminationCause::Transport,
            WirePolicy::default(),
            Peer::Client,
        );
        let (mut channel, driver) = ConnectTo::<Agent>::into_channel_and_future(lines);
        let driver = tokio::spawn(driver.unwrap());
        let frame = channel.rx.next().await.unwrap();
        assert!(
            matches!(frame, TransportFrame::Single(RawJsonRpcMessage::Notification(n))
                if &*n.method == "fixture/notice"),
            "only the ordinary notification should enter the SDK"
        );
        assert!(channel.rx.next().await.is_none());
        driver.abort();
    }

    fn policy(count: usize, bytes: usize) -> WirePolicy {
        WirePolicy {
            limit: Limits { count, bytes },
            ..WirePolicy::default()
        }
    }

    fn request(policy: &WirePolicy, source: Peer, original: i64, forwarded: i64) {
        let original = RawJsonRpcId::Number(original);
        let forwarded = RawJsonRpcId::Number(forwarded);
        let message =
            RawJsonRpcMessage::request("fixture/get".into(), Value::Null, original.clone())
                .unwrap();
        assert_eq!(policy.admit(source, message, 75), Admission::Forward);
        policy.expect_reply(source.opposite(), &forwarded, &original);
        policy.begin_request_write(source.opposite(), &forwarded);
    }

    #[test]
    fn backpressure_reply_budget_is_per_source_and_independent_of_notices() {
        // Each reply below costs 60 bytes. The second distinct reply crosses
        // the byte limit without crossing the count limit.
        let policy = policy(3, 100);
        let reply =
            |id| RawJsonRpcMessage::response(RawJsonRpcId::Number(id), Ok(json!({"ok": true})));
        request(&policy, Peer::Client, 1, 1);
        request(&policy, Peer::Client, 2, 2);
        request(&policy, Peer::Harness, 1, 1);
        assert_eq!(
            policy.admit(Peer::Harness, reply(1), 60),
            Admission::Forward
        );
        assert_eq!(policy.admit(Peer::Harness, reply(1), 60), Admission::Ignore);
        assert_eq!(policy.admit(Peer::Client, reply(1), 60), Admission::Forward);
        let notice = RawJsonRpcMessage::notification("fixture/notice".into(), json!({})).unwrap();
        assert_eq!(policy.admit(Peer::Harness, notice, 60), Admission::Forward);
        assert_eq!(policy.admit(Peer::Harness, reply(2), 60), Admission::Cutoff);
    }

    struct FlushGate {
        bytes: Arc<Mutex<Vec<u8>>>,
        waiting: Arc<Notify>,
        flushed: Arc<Notify>,
        release: oneshot::Receiver<()>,
    }

    impl AsyncWrite for FlushGate {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.bytes.lock().unwrap().extend_from_slice(bytes);
            Poll::Ready(Ok(bytes.len()))
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.waiting.notify_one();
            std::task::ready!(Pin::new(&mut self.release).poll(cx)).unwrap();
            self.flushed.notify_one();
            Poll::Ready(Ok(()))
        }

        fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.poll_flush(cx)
        }
    }

    #[tokio::test]
    async fn backpressure_notification_credit_survives_sdk_enqueue_and_pending_flush() {
        let policy = policy(1, 256);
        let peer = Peer::Client;
        let params = json!(["rustscript-acp-write-receipt", 77]);
        let input =
            || RawJsonRpcMessage::notification("fixture/notice".into(), params.clone()).unwrap();
        assert_eq!(policy.admit(peer, input(), 85), Admission::Forward);
        let notice = policy.track_notice(
            peer,
            UntypedMessage::new("fixture/notice", &params).unwrap(),
        );
        let bytes = Arc::new(Mutex::new(Vec::new()));
        let waiting = Arc::new(Notify::new());
        let flushed = Arc::new(Notify::new());
        let (release_tx, release) = oneshot::channel();
        let lines = bounded_transport(
            FlushGate {
                bytes: bytes.clone(),
                waiting: waiting.clone(),
                flushed: flushed.clone(),
                release,
            },
            io::Cursor::new(b""),
            Shutdown::new(),
            TerminationCause::HarnessExited,
            policy.clone(),
            Peer::Harness,
        );
        let (channel, driver) = ConnectTo::<Agent>::into_channel_and_future(lines);
        let driver = tokio::spawn(driver.unwrap());
        channel
            .tx
            .unbounded_send(TransportFrame::Single(
                RawJsonRpcMessage::notification(notice.method, notice.params).unwrap(),
            ))
            .unwrap();
        timeout(Duration::from_secs(1), waiting.notified())
            .await
            .unwrap();
        let emitted: Value = serde_json::from_slice(&bytes.lock().unwrap()).unwrap();
        assert_eq!(emitted["params"], params);
        assert_eq!(policy.admit(peer, input(), 85), Admission::Cutoff);
        release_tx.send(()).unwrap();
        timeout(Duration::from_secs(1), flushed.notified())
            .await
            .unwrap();
        assert_eq!(
            policy.admit(peer, input(), 85),
            Admission::Forward,
            "credit replenishes after flush"
        );
        driver.abort();
    }
}
