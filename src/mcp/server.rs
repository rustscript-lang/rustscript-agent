//! MCP stdio service over the provider-free RustScript tool executor.
//!
//! The service is a thin protocol shell around [`McpToolExecutor`]:
//!
//! - `initialize` advertises exactly one capability, `tools`;
//! - `tools/list` is the admitted registry catalog for the selected profile;
//! - `tools/call` runs the executor and converts its canonical result through
//!   [`super::result`];
//! - executor refusals are protocol errors carrying the typed
//!   `org.rustscript/error_code` value, so a caller can distinguish a policy
//!   refusal from a tool failure.
//!
//! Transport handling is delegated to `rmcp`'s server lifecycle and its
//! newline-delimited stdio transport. This module never folds, frames, or
//! parses JSON-RPC itself. stdout carries protocol bytes only; every
//! diagnostic is a bounded, single-line write to stderr.
//!
//! A retained call ([`McpToolExecutorError::Retained`]) is deliberately mapped
//! to a nonterminal protocol error. It is not a tool failure: the effect may
//! still settle under the executor's own publication ownership, and replaying
//! the call would be a second effect. The wire error therefore says
//! `terminal: false` and `replay: false`.

use std::collections::VecDeque;
use std::future::Future;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex, OnceLock};
use std::task::{Context, Poll};
use std::time::Duration;

use rmcp::model::{
    CallToolRequestParams, CallToolResponse, ErrorCode, Implementation, InitializeResult,
    JsonObject, ListToolsResult, PaginatedRequestParams, ServerCapabilities, ServerConfig, Tool,
};
use rmcp::service::{
    QuitReason, RequestContext, RoleServer, RunningServiceCancellationToken, RxJsonRpcMessage,
    TxJsonRpcMessage,
};
use rmcp::transport::Transport;
use rmcp::transport::async_rw::AsyncRwTransport;
use rmcp::{ServerHandler, ServiceExt};
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::sync::{Notify, mpsc, watch};

use super::ToolProfile;
use super::catalog;
use super::executor::{
    AdmissionCancellation, DEFAULT_SERVER_LIFETIME, McpToolExecutor, McpToolExecutorConfig,
    McpToolExecutorError,
};
use super::result::to_call_tool_result;
use crate::capabilities::ProcessCleanupProof;
use crate::tool_result::ToolResult;

/// Stable MCP server name advertised at initialization.
pub const SERVER_NAME: &str = "rustscript-agent-tools";

/// Hard bound for any single stderr diagnostic line.
pub const MAX_DIAGNOSTIC_BYTES: usize = 512;

/// Bounded grace for one cancelled call to stop before the handler answers.
pub const CANCEL_GRACE: Duration = Duration::from_secs(5);

/// JSON-RPC error code for a retained (nonterminal) call disposition.
///
/// `-32000..=-32099` is the implementation-defined server-error range. This
/// code is not a tool failure: the effect is owned by a publisher that has not
/// settled yet.
pub const RETAINED_ERROR_CODE: i32 = -32010;

/// MCP `RequestCancelled` code used when a cancelled call does not stop in
/// time to produce its own receipt.
pub const CANCELLED_ERROR_CODE: i32 = -32800;

/// JSON-RPC error data key carrying the stable executor error code.
pub const ERROR_CODE_DATA_KEY: &str = "org.rustscript/error_code";
/// JSON-RPC error data key recording whether the disposition is terminal.
pub const TERMINAL_DATA_KEY: &str = "org.rustscript/terminal";
/// JSON-RPC error data key recording whether the caller may replay the call.
pub const REPLAY_DATA_KEY: &str = "org.rustscript/replay";

const MAX_ERROR_MESSAGE_BYTES: usize = 512;
const IN_FLIGHT_POLL_INTERVAL: Duration = Duration::from_millis(10);
/// Bound for the reader pump's pre-read queue. A peer that keeps writing while
/// rmcp is blocked on stdout is drained (and its excess discarded) so EOF is
/// still observed; the protocol is already unusable in that state.
const INPUT_QUEUE_CHUNKS: usize = 64;
/// One reader-pump chunk.
const INPUT_CHUNK_BYTES: usize = 8 * 1024;
/// Bound for queued stderr diagnostics. A stalled sink fills the queue and
/// later lines are dropped instead of blocking the server.
const DIAGNOSTIC_QUEUE_LINES: usize = 32;
/// Bound for draining the diagnostic queue at shutdown.
const DIAGNOSTIC_FLUSH_BOUND: Duration = Duration::from_millis(500);
/// Extra grace, after the executor's absolute cleanup cutoff, allowed for the
/// rmcp service task to close its transport before the transport is aborted.
const EOF_TASK_GRACE: Duration = Duration::from_secs(1);
/// Brief opportunity for rmcp to report its own handshake verdict before an
/// observed EOF is allowed to abort the initialize writer.
const INIT_EOF_GRACE: Duration = Duration::from_secs(1);
/// Test-only readiness line emitted before serving starts, and the
/// file-based readiness signal used by packaged-process tests. Both are inert
/// unless the corresponding environment variable is set; they are available in
/// default builds so the bounded-teardown regression runs without the fault
/// feature.
const READY_DIAGNOSTIC: &str = "rustscript-agent tools serve ready";
/// Fixed, peer-free warning emitted when a stalled peer keeps rmcp from
/// closing the transport within the cleanup deadline.
const TRANSPORT_CLOSE_TIMEOUT_DIAGNOSTIC: &str =
    "rustscript-agent tools serve: transport close timed out";

/// Typed tool-server construction or lifecycle failure.
///
/// Every message is bounded and free of credentials; the code is the
/// machine-readable value the CLI writes to stderr before exiting.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ToolServerError {
    WorkspaceEmpty,
    WorkspaceNotAbsolute,
    WorkspaceUnresolvable {
        message: String,
    },
    WorkspaceNotDirectory,
    InvalidConfiguration {
        message: String,
    },
    CatalogUnavailable {
        message: String,
    },
    /// rmcp rejected the initialization handshake. The variant carries no
    /// peer-derived detail on purpose: the received message can contain
    /// free-form metadata, and only the stable code may reach stderr.
    Initialization,
}

impl ToolServerError {
    pub const fn code(&self) -> &'static str {
        match self {
            Self::WorkspaceEmpty => "tools_workspace_empty",
            Self::WorkspaceNotAbsolute => "tools_workspace_not_absolute",
            Self::WorkspaceUnresolvable { .. } => "tools_workspace_unresolvable",
            Self::WorkspaceNotDirectory => "tools_workspace_not_directory",
            Self::InvalidConfiguration { .. } => "tools_config_invalid",
            Self::CatalogUnavailable { .. } => "tools_catalog_invalid",
            Self::Initialization => "tools_initialize_failed",
        }
    }

    /// Bounded detail for a stderr diagnostic, if the variant carries one.
    pub fn message(&self) -> Option<&str> {
        match self {
            Self::WorkspaceUnresolvable { message }
            | Self::InvalidConfiguration { message }
            | Self::CatalogUnavailable { message } => Some(message),
            Self::WorkspaceEmpty
            | Self::WorkspaceNotAbsolute
            | Self::WorkspaceNotDirectory
            | Self::Initialization => None,
        }
    }
}

impl std::fmt::Display for ToolServerError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.message() {
            Some(message) => write!(formatter, "{}: {message}", self.code()),
            None => formatter.write_str(self.code()),
        }
    }
}

impl std::error::Error for ToolServerError {}

/// Why the service stopped.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ToolServerQuit {
    /// The peer closed stdin (or the transport reported EOF).
    Closed,
    /// An external shutdown request or signal stopped the service.
    Cancelled,
    /// The executor lifetime bound elapsed.
    LifetimeElapsed,
    /// The reader queue overflowed, so protocol input can no longer be framed
    /// and the service stopped forwarding it.
    InputTerminated,
    /// The rmcp service task aborted unexpectedly.
    Aborted,
}

impl ToolServerQuit {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Closed => "closed",
            Self::Cancelled => "cancelled",
            Self::LifetimeElapsed => "lifetime_elapsed",
            Self::InputTerminated => "input_terminated",
            Self::Aborted => "aborted",
        }
    }
}

/// Typed proof returned after the service and its executor stopped.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ToolServerOutcome {
    pub profile: ToolProfile,
    pub quit: ToolServerQuit,
    pub cleanup: ProcessCleanupProof,
    pub admitted_calls: u64,
}

impl ToolServerOutcome {
    /// Single bounded stderr line describing the teardown and its proof.
    pub fn diagnostic(&self) -> String {
        let (cleanup, retained) = match &self.cleanup {
            ProcessCleanupProof::Clean => ("clean", 0),
            ProcessCleanupProof::TimedOut { retained } => ("timed_out", *retained),
            ProcessCleanupProof::Failed { retained, .. } => ("failed", *retained),
        };
        let mut line = format!(
            "rustscript-agent tools serve stopped: profile={} quit={} cleanup={cleanup} retained={retained} admitted_calls={}",
            self.profile,
            self.quit.as_str(),
            self.admitted_calls
        );
        if let ProcessCleanupProof::Failed { code, .. } = &self.cleanup {
            line.push_str(" code=");
            line.push_str(code);
        }
        truncate_diagnostic(&line)
    }
}

/// One in-process MCP tool server over a shared executor.
///
/// The server never takes exclusive ownership of the executor: embedders and
/// tests may keep an `Arc` handle for lifecycle assertions. Construction
/// canonicalizes the workspace before any capability exists.
#[derive(Clone)]
pub struct RustScriptToolServer {
    executor: Arc<McpToolExecutor>,
    tools: Arc<Vec<Tool>>,
    info: InitializeResult,
    profile: ToolProfile,
    lifetime: Duration,
    cancel_grace: Duration,
    in_flight: Arc<AtomicUsize>,
    /// Handlers that outlived `cancel_grace` and answered with the synthetic
    /// cancelled error instead of a worker receipt.
    cancelled_after_grace: Arc<AtomicUsize>,
    /// Latched once the reader queue overflows. The protocol input is then
    /// unusable: no further byte may be forwarded, and new calls are refused.
    input: Arc<InputTermination>,
    #[cfg(target_os = "linux")]
    delegated_actions: Option<Arc<crate::service::acp_actions::DelegatedActions>>,
    delegated_read: Option<(
        super::executor::DelegatedReadAdmission,
        Arc<tokio::sync::Semaphore>,
    )>,
}

impl RustScriptToolServer {
    /// Validates the workspace, constructs the executor, and freezes the
    /// catalog for the configured profile before serving.
    pub fn new(config: McpToolExecutorConfig) -> Result<Self, ToolServerError> {
        let profile = config.profile;
        let lifetime = config.server_lifetime;
        let mut config = config;
        config.workspace_root = canonical_workspace(&config.workspace_root)?;
        let executor =
            Arc::new(McpToolExecutor::new(config).map_err(|error| invalid_configuration(&error))?);
        Self::assemble(executor, profile, lifetime)
    }

    /// Builds a server over an existing executor.
    ///
    /// The executor already owns workspace validation and its lifetime bound.
    /// The serve-side lifetime fallback is the executor's documented default;
    /// the executor's own watchdog remains authoritative.
    pub fn from_executor(executor: Arc<McpToolExecutor>) -> Result<Self, ToolServerError> {
        let profile = executor.profile();
        Self::assemble(executor, profile, DEFAULT_SERVER_LIFETIME)
    }

    fn assemble(
        executor: Arc<McpToolExecutor>,
        profile: ToolProfile,
        lifetime: Duration,
    ) -> Result<Self, ToolServerError> {
        let tools =
            catalog::catalog_from_registry(executor.registry(), profile).map_err(|error| {
                ToolServerError::CatalogUnavailable {
                    message: truncate_diagnostic(&error.to_string()),
                }
            })?;
        let capabilities = ServerCapabilities::builder().enable_tools().build();
        let info = InitializeResult::new(capabilities)
            .with_server_info(Implementation::new(SERVER_NAME, env!("CARGO_PKG_VERSION")))
            .with_instructions(
                "RustScript workspace tools. The configured workspace and capability bounds are authoritative.",
            );
        let input = Arc::new(InputTermination::new());
        // Admission reads the exact latch the reader pump closes, so a request
        // that was already queued when the queue overflowed is refused even
        // when its worker starts before the watchdog's teardown. The hook
        // cancels every active call the moment the latch closes instead of
        // waiting for that task to be scheduled.
        executor.set_admission_gate(input.latch());
        let cancel_executor = Arc::clone(&executor);
        input.set_on_terminate(Box::new(move || cancel_executor.cancel_active_calls()));
        Ok(Self {
            executor,
            tools: Arc::new(tools),
            info,
            profile,
            lifetime,
            cancel_grace: CANCEL_GRACE,
            in_flight: Arc::new(AtomicUsize::new(0)),
            cancelled_after_grace: Arc::new(AtomicUsize::new(0)),
            input,
            delegated_read: None,
            #[cfg(target_os = "linux")]
            delegated_actions: None,
        })
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn with_delegated_read_admission(
        mut self,
        admission: super::executor::DelegatedReadAdmission,
        slots: Arc<tokio::sync::Semaphore>,
        actions: Option<Arc<crate::service::acp_actions::DelegatedActions>>,
        reads: bool,
    ) -> Result<Self, ToolServerError> {
        let tools = Arc::make_mut(&mut self.tools);
        if !reads {
            tools.clear();
        }
        if let Some(actions) = &actions {
            for descriptor in actions.descriptors() {
                tools.push(catalog::tool_from_descriptor(descriptor).map_err(|error| {
                    ToolServerError::CatalogUnavailable {
                        message: truncate_diagnostic(&error.to_string()),
                    }
                })?);
            }
        }
        self.delegated_actions = actions;
        self.delegated_read = Some((admission, slots));
        Ok(self)
    }

    /// Test-only: shorten the handler grace so a held worker can prove the
    /// timeout branch deterministically.
    #[cfg(any(test, feature = "workspace-io-fault"))]
    #[doc(hidden)]
    pub fn with_cancel_grace_for_test(mut self, grace: Duration) -> Self {
        self.cancel_grace = grace;
        self
    }

    /// Test-only: handlers that answered with the synthetic cancelled error
    /// after `cancel_grace` elapsed.
    #[cfg(any(test, feature = "workspace-io-fault"))]
    #[doc(hidden)]
    pub fn cancelled_after_grace_for_test(&self) -> usize {
        self.cancelled_after_grace.load(Ordering::SeqCst)
    }

    /// Test-only: whether the reader queue overflowed and made protocol input
    /// terminal.
    #[cfg(any(test, feature = "workspace-io-fault"))]
    #[doc(hidden)]
    pub fn input_terminated_for_test(&self) -> bool {
        self.input.is_terminated()
    }

    /// Test-only: close the terminal input latch exactly as a reader-queue
    /// overflow does, including the active-call cancellation hook.
    #[cfg(any(test, feature = "workspace-io-fault"))]
    #[doc(hidden)]
    pub fn terminate_input_for_test(&self) {
        self.input.terminate();
    }

    /// The shared executor this server drives.
    pub fn executor(&self) -> &Arc<McpToolExecutor> {
        &self.executor
    }

    /// The exact catalog advertised by `tools/list`.
    pub fn tools(&self) -> &[Tool] {
        self.tools.as_slice()
    }

    /// The initialization result, including the advertised capability shape.
    pub fn info(&self) -> &InitializeResult {
        &self.info
    }

    /// Serves the MCP stdio transport until stdin closes, the executor
    /// lifetime elapses, or SIGINT requests shutdown.
    pub async fn serve_stdio(self) -> Result<ToolServerOutcome, ToolServerError> {
        let (stop_tx, stop_rx) = watch::channel(false);
        tokio::spawn(async move {
            if tokio::signal::ctrl_c().await.is_ok() {
                let _ = stop_tx.send(true);
            }
        });
        let (reader, writer) = rmcp::transport::stdio_pipes();
        let outcome = self
            .serve_with_shutdown(reader, writer, Some(stop_rx))
            .await;
        if let Err(error) = &outcome {
            // Serve-time failures can originate in a peer-influenced handshake;
            // only the stable code is emitted.
            emit_diagnostic(&format!(
                "rustscript-agent tools serve failed: {}",
                error.code()
            ));
            flush_diagnostics(DIAGNOSTIC_FLUSH_BOUND);
        }
        outcome
    }

    /// Serves any newline-delimited JSON-RPC stream.
    ///
    /// A dedicated reader pump owns the input and observes EOF independently
    /// of whether rmcp is currently polling `receive`. That matters when rmcp
    /// is blocked flushing an invalid-request response (or the initialize
    /// response) into a stalled stdout: the peer can close stdin while no
    /// `poll_read` is outstanding, and the watchdog still starts the same
    /// bounded cleanup as an ordinary orderly close.
    ///
    /// Every wait is bounded by the executor's absolute cleanup cutoff. If
    /// rmcp cannot close the transport in that window (a stalled peer can hold
    /// the writer lock), the transport is aborted and abandoned. Diagnostics
    /// are queued to a bounded sink, so a stalled stderr cannot extend the
    /// bound. The returned proof is authoritative.
    pub async fn serve_with_shutdown<R, W>(
        self,
        reader: R,
        writer: W,
        shutdown: Option<watch::Receiver<bool>>,
    ) -> Result<ToolServerOutcome, ToolServerError>
    where
        R: AsyncRead + Send + Unpin + 'static,
        W: AsyncWrite + Send + Unpin + 'static,
    {
        // The watchdog is installed before the first log record and before
        // any fallible startup step. A stalled stderr sink can then never
        // delay the only bounded teardown owner.
        let deadline = tokio::time::Instant::now() + self.lifetime;
        let eof_seen = Arc::new(AtomicBool::new(false));
        let eof_notify = Arc::new(Notify::new());
        let input_termination = Arc::clone(&self.input);

        let (stop_tx, mut stop_rx) = watch::channel::<Option<StopCause>>(None);
        let cause_slot = Arc::new(StdMutex::new(None::<StopCause>));
        let init_complete = Arc::new(AtomicBool::new(false));
        let transport_abort = TransportAbort::new();
        let (cancel_tx, mut cancel_rx) = mpsc::channel::<RunningServiceCancellationToken>(1);

        // The watchdog owns the deadline, the EOF signal, and the terminal
        // input latch. It runs before `serve` is created and therefore covers
        // the initialize handshake, where rmcp can be blocked in `send` before
        // ever polling the reader.
        let mut watchdog = {
            let abort = transport_abort.clone();
            let cause = Arc::clone(&cause_slot);
            let executor = Arc::clone(&self.executor);
            let eof_seen = Arc::clone(&eof_seen);
            let eof_notify = Arc::clone(&eof_notify);
            let init_complete = Arc::clone(&init_complete);
            let input_termination = Arc::clone(&input_termination);
            let mut shutdown = shutdown;
            tokio::spawn(async move {
                let stop = tokio::select! {
                    _ = tokio::time::sleep_until(deadline) => StopCause::Lifetime,
                    _ = wait_for_eof(&eof_seen, &eof_notify) => StopCause::Eof,
                    _ = wait_for_input_termination(&input_termination) => StopCause::InputOverflow,
                    _ = wait_shutdown_requested(&mut shutdown) => StopCause::Requested,
                };
                *cause
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(stop);
                let _ = stop_tx.send(Some(stop));
                // The service token is registered after initialization. If it
                // arrived first, cancel it; otherwise the post-init loop sees
                // the stop watch and cancels it there.
                if let Ok(token) = cancel_rx.try_recv() {
                    token.cancel();
                }
                // An EOF during the handshake is given a brief, bounded chance
                // to surface rmcp's own protocol verdict (for example a
                // rejected non-initialize message) before the abort is
                // blamed for the close. Cleanup starts right after that
                // window, so the total bound stays finite.
                if stop == StopCause::Eof && !init_complete.load(Ordering::SeqCst) {
                    tokio::time::sleep(INIT_EOF_GRACE).await;
                }
                abort.abort();
                // No join here: the bounded teardown runs on the blocking
                // pool and the serving path waits for its proof under the
                // same absolute cutoff instead of joining it synchronously.
                drop(tokio::task::spawn_blocking(move || executor.shutdown()));
            })
        };

        // From here on every record, including startup, is written through
        // the bounded non-blocking sink.
        install_redacting_tracing();
        tracing::debug!(
            profile = %self.profile,
            "rustscript-agent tool server starting"
        );
        if std::env::var_os("RUSTSCRIPT_AGENT_TEST_READY_MARKER").is_some() {
            emit_diagnostic(READY_DIAGNOSTIC);
            flush_diagnostics(Duration::from_millis(100));
        }
        // A file-based readiness signal, independent of the (possibly
        // stalled) stderr sink. Test processes use it to apply a tight
        // post-readiness teardown bound. Inert unless the variable is set, so
        // it is part of default builds too. The write is deliberately
        // non-blocking and failure-tolerant: the path may be a FIFO with no
        // reader, and a readiness marker must never be able to stop the
        // serving future from reaching its bounded exit.
        if let Some(path) = std::env::var_os("RUSTSCRIPT_AGENT_TEST_READY_FILE") {
            write_readiness_file(&path);
        }

        let (input, pump) = PumpReader::spawn(
            reader,
            Arc::clone(&eof_seen),
            Arc::clone(&eof_notify),
            input_termination,
        );

        let transport = AbortableTransport::new(input, writer, transport_abort.clone());
        let serve = self.clone().serve(transport);
        tokio::pin!(serve);

        let init = tokio::select! {
            result = &mut serve => InitOutcome::Served(Box::new(result)),
            _ = stop_requested(&mut stop_rx) => {
                // The watchdog gives an EOF during the handshake a bounded
                // protocol-verdict window before it aborts the transport.
                // Wait for that same window plus the teardown grace.
                match tokio::time::timeout(
                    INIT_EOF_GRACE + EOF_TASK_GRACE,
                    &mut serve,
                )
                .await
                {
                    Ok(result) => InitOutcome::Served(Box::new(result)),
                    Err(_) => InitOutcome::Stalled,
                }
            }
        };
        init_complete.store(true, Ordering::SeqCst);

        let running = match init {
            InitOutcome::Served(result) => match *result {
                Ok(running) => running,
                Err(error) => {
                    pump.abort();
                    watchdog.abort();
                    let cleanup = self
                        .bounded_shutdown(self.cleanup_deadline(EOF_TASK_GRACE))
                        .await;
                    let quit = match &error {
                        rmcp::service::ServerInitializeError::ConnectionClosed(_) => Some(
                            read_cause(&cause_slot)
                                .map(StopCause::into_quit)
                                .unwrap_or(ToolServerQuit::Closed),
                        ),
                        rmcp::service::ServerInitializeError::Cancelled => Some(
                            read_cause(&cause_slot)
                                .map(StopCause::into_quit)
                                .unwrap_or(ToolServerQuit::Cancelled),
                        ),
                        // A transport error caused by our own bounded abort of
                        // a stalled handshake write is not a protocol
                        // rejection: the recorded stop cause (EOF, lifetime,
                        // requested shutdown, or terminal input) is
                        // authoritative. Only an unrecorded transport failure
                        // is the initialization error.
                        rmcp::service::ServerInitializeError::TransportError { .. } => {
                            read_cause(&cause_slot).map(StopCause::into_quit)
                        }
                        _ => None,
                    };
                    flush_diagnostics(DIAGNOSTIC_FLUSH_BOUND);
                    let Some(quit) = quit else {
                        return Err(ToolServerError::Initialization);
                    };
                    let outcome = self.outcome(quit, cleanup);
                    emit_guaranteed_diagnostic(&outcome.diagnostic());
                    flush_diagnostics(DIAGNOSTIC_FLUSH_BOUND);
                    return Ok(outcome);
                }
            },
            InitOutcome::Stalled => {
                pump.abort();
                let deadline = self.cleanup_deadline(EOF_TASK_GRACE);
                let _ = tokio::time::timeout_at(deadline, &mut watchdog).await;
                watchdog.abort();
                let cleanup = self.bounded_shutdown(deadline).await;
                let outcome = self.outcome(quit_for_cause(read_cause(&cause_slot)), cleanup);
                emit_guaranteed_diagnostic(&outcome.diagnostic());
                flush_diagnostics(DIAGNOSTIC_FLUSH_BOUND);
                return Ok(outcome);
            }
        };

        let mut cancel_token = Some(running.cancellation_token());
        let _ = cancel_tx.try_send(running.cancellation_token());
        let mut waiting = Box::pin(running.waiting());
        let quit = loop {
            if stop_requested_now(&stop_rx) {
                if let Some(token) = cancel_token.take() {
                    token.cancel();
                }
                match tokio::time::timeout_at(self.cleanup_deadline(EOF_TASK_GRACE), &mut waiting)
                    .await
                {
                    Ok(result) => break quit_from_result(result, &cause_slot),
                    Err(_) => {
                        // A pending response write is most likely holding
                        // rmcp's writer lock while the peer is not reading.
                        // Abort the transport so every send future releases
                        // that lock and `close` can finish instead of waiting
                        // on it.
                        emit_diagnostic(TRANSPORT_CLOSE_TIMEOUT_DIAGNOSTIC);
                        transport_abort.abort();
                        match tokio::time::timeout(EOF_TASK_GRACE, &mut waiting).await {
                            Ok(result) => break quit_from_result(result, &cause_slot),
                            Err(_) => break quit_for_cause(read_cause(&cause_slot)),
                        }
                    }
                }
            }
            tokio::select! {
                result = &mut waiting => break quit_from_result(result, &cause_slot),
                _ = stop_requested(&mut stop_rx) => {
                    if let Some(token) = cancel_token.take() {
                        token.cancel();
                    }
                }
            }
        };

        let in_flight_deadline = (tokio::time::Instant::now() + self.cancel_grace)
            .min(self.cleanup_deadline(EOF_TASK_GRACE));
        self.wait_for_in_flight(in_flight_deadline).await;
        let _ = tokio::time::timeout_at(self.cleanup_deadline(EOF_TASK_GRACE), &mut watchdog).await;
        watchdog.abort();
        pump.abort();
        let cleanup = self
            .bounded_shutdown(self.cleanup_deadline(EOF_TASK_GRACE))
            .await;
        // Test-only: fill the diagnostic queue exactly before the teardown
        // proof, modelling TRACE pressure at the moment the proof is emitted.
        #[cfg(any(test, feature = "workspace-io-fault"))]
        flood_diagnostics_for_test();
        let outcome = self.outcome(quit, cleanup);
        emit_guaranteed_diagnostic(&outcome.diagnostic());
        flush_diagnostics(DIAGNOSTIC_FLUSH_BOUND);
        Ok(outcome)
    }

    /// Runs one executor teardown on the blocking pool and waits for its proof
    /// only until `deadline`.
    ///
    /// The teardown itself is internally bounded by the executor's fixed
    /// cleanup cutoff, but joining it from the serving thread must not add a
    /// second, unbounded wait. If the join cannot complete in time, the proof
    /// already recorded by that teardown (or a conservative timeout) is
    /// returned instead, and the blocking work keeps running under its own
    /// cutoff.
    async fn bounded_shutdown(&self, deadline: tokio::time::Instant) -> ProcessCleanupProof {
        let executor = Arc::clone(&self.executor);
        let join = tokio::task::spawn_blocking(move || executor.shutdown());
        match tokio::time::timeout_at(deadline, join).await {
            Ok(Ok(proof)) => proof,
            Ok(Err(_)) => self
                .executor
                .cleanup_outcome()
                .unwrap_or(ProcessCleanupProof::Failed {
                    retained: 1,
                    code: "cleanup_join_failed".to_string(),
                }),
            Err(_) => self
                .executor
                .cleanup_outcome()
                .unwrap_or(ProcessCleanupProof::TimedOut { retained: 1 }),
        }
    }

    fn outcome(&self, quit: ToolServerQuit, cleanup: ProcessCleanupProof) -> ToolServerOutcome {
        ToolServerOutcome {
            profile: self.profile,
            quit,
            cleanup,
            admitted_calls: self.executor.admitted_call_count(),
        }
    }

    /// Absolute deadline derived from the executor's fixed cleanup cutoff (or
    /// the configured cleanup timeout before teardown starts), plus `extra`.
    fn cleanup_deadline(&self, extra: Duration) -> tokio::time::Instant {
        let cutoff = self
            .executor
            .cleanup_cutoff()
            .map(tokio::time::Instant::from_std)
            .unwrap_or_else(|| tokio::time::Instant::now() + self.executor.cleanup_timeout());
        cutoff + extra
    }

    async fn wait_for_in_flight(&self, deadline: tokio::time::Instant) {
        while self.in_flight.load(Ordering::SeqCst) > 0 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(IN_FLIGHT_POLL_INTERVAL).await;
        }
    }
}

impl ServerHandler for RustScriptToolServer {
    fn get_info(&self) -> ServerConfig {
        self.info.clone()
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, rmcp::ErrorData> {
        Ok(ListToolsResult::with_all_items(self.tools.as_ref().clone()))
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, rmcp::ErrorData> {
        // A queue overflow lost the framing of the input stream. No byte after
        // it can be trusted, so no new call may be admitted into this session.
        if self.input.is_terminated() {
            return Err(input_terminated_error());
        }
        self.in_flight.fetch_add(1, Ordering::SeqCst);
        let _in_flight = InFlightGuard(Arc::clone(&self.in_flight));

        let call_id = self.executor.next_call_id();
        // An already-cancelled request never reaches the blocking pool: the
        // identity is burned under the admission lock (charged to the same
        // quota as an admitted call) and the typed refusal is returned without
        // spawning or queueing any work.
        if context.ct.is_cancelled() {
            let error = self.executor.refuse_cancelled_call(&call_id);
            return Err(executor_error_to_mcp_error(&error));
        }
        let tool_name = request.name.to_string();
        if self.delegated_read.is_some() && !self.tools.iter().any(|tool| tool.name == tool_name) {
            return Err(rmcp::ErrorData::invalid_params(
                "tool not offered for this turn",
                None,
            ));
        }
        let arguments = request
            .arguments
            .map(Value::Object)
            .unwrap_or_else(|| Value::Object(JsonObject::new()));
        let request_token = context.ct.clone();
        let (delegated, permit) = if let Some((binding, slots)) = &self.delegated_read {
            let permit = Arc::clone(slots).try_acquire_owned().map_err(|_| {
                rmcp::ErrorData::new(
                    ErrorCode(-32011),
                    "a delegated RSS tool is already running",
                    None,
                )
            })?;
            (Some(binding.clone()), Some(permit))
        } else {
            (None, None)
        };
        let live = delegated.as_ref().map(|binding| Arc::clone(&binding.live));
        let input = Arc::clone(&self.input);
        let request_cancellation = AdmissionCancellation::new(move || {
            request_token.is_cancelled()
                || input.is_terminated()
                || live.as_ref().is_some_and(|live| !live())
        });
        #[cfg(target_os = "linux")]
        let actions = self
            .delegated_actions
            .as_ref()
            .filter(|actions| {
                actions
                    .descriptors()
                    .iter()
                    .any(|tool| tool.name == tool_name)
            })
            .cloned();
        let executor = Arc::clone(&self.executor);
        let blocking_id = call_id.clone();
        let mut task = tokio::task::spawn_blocking(move || {
            // The worker, not the response future, owns capacity until exit.
            let _permit = permit;
            #[cfg(target_os = "linux")]
            if let Some(actions) = actions {
                return Ok(actions.execute(&tool_name, &arguments, request_cancellation));
            }
            executor.execute_bound_tool(
                Some(&blocking_id),
                &tool_name,
                &arguments,
                Some(request_cancellation),
                delegated.as_ref(),
            )
        });

        tokio::select! {
            joined = &mut task => finish_call(joined),
            _ = context.ct.cancelled() => {
                // Durable before the wait: if the worker has not reached
                // admission yet, the executor records the intent and refuses
                // the call there instead of executing it after this handler
                // gives up. `admit_call` additionally re-checks the cancelled
                // request token under the admission lock.
                let _ = self.executor.cancel_call(&call_id);
                match tokio::time::timeout(self.cancel_grace, &mut task).await {
                    Ok(joined) => finish_call(joined),
                    Err(_) => {
                        self.cancelled_after_grace.fetch_add(1, Ordering::SeqCst);
                        Err(cancelled_error(&call_id))
                    }
                }
            }
        }
    }
}

struct InFlightGuard(Arc<AtomicUsize>);

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Maps one executor refusal to its protocol error.
///
/// Retention is the one nonterminal executor disposition: it keeps
/// `terminal: false`, names the executor error code, and forbids replay.
pub fn executor_error_to_mcp_error(error: &McpToolExecutorError) -> rmcp::ErrorData {
    let mut data = json!({
        ERROR_CODE_DATA_KEY: error.code(),
        TERMINAL_DATA_KEY: true,
        REPLAY_DATA_KEY: false,
    });
    let (wire_code, message) = match error {
        McpToolExecutorError::UnknownTool { name } => {
            (ErrorCode::INVALID_PARAMS.0, format!("unknown tool: {name}"))
        }
        McpToolExecutorError::DisabledTool { name, risk_class } => (
            ErrorCode::INVALID_PARAMS.0,
            format!("tool {name} ({risk_class}) is disabled by the selected profile"),
        ),
        McpToolExecutorError::InvalidArguments { message } => (
            ErrorCode::INVALID_PARAMS.0,
            format!("invalid tool arguments: {message}"),
        ),
        McpToolExecutorError::InvalidCallId { message } => (
            ErrorCode::INVALID_PARAMS.0,
            format!("invalid tool call id: {message}"),
        ),
        McpToolExecutorError::DuplicateCallId { call_id } => (
            ErrorCode::INVALID_PARAMS.0,
            format!("duplicate tool call id: {call_id}"),
        ),
        McpToolExecutorError::Cancelled { call_id } => {
            data[TERMINAL_DATA_KEY] = json!(false);
            data["call_id"] = json!(call_id);
            (
                CANCELLED_ERROR_CODE,
                format!("tool call {call_id} was cancelled before admission"),
            )
        }
        McpToolExecutorError::Retained { call_id } => {
            data[TERMINAL_DATA_KEY] = json!(false);
            data["call_id"] = json!(call_id);
            (
                RETAINED_ERROR_CODE,
                format!(
                    "tool call {call_id} is retained until its publisher settles; do not re-execute"
                ),
            )
        }
        McpToolExecutorError::CallQuotaExhausted { limit } => (
            ErrorCode::INTERNAL_ERROR.0,
            format!("tool call admission quota exhausted (limit {limit})"),
        ),
        McpToolExecutorError::Closed => (ErrorCode::INTERNAL_ERROR.0, error.to_string()),
        McpToolExecutorError::LifetimeElapsed => (ErrorCode::INTERNAL_ERROR.0, error.to_string()),
        McpToolExecutorError::InvalidConfig { .. }
        | McpToolExecutorError::RegistryUnavailable { .. }
        | McpToolExecutorError::DispatchUnavailable { .. }
        | McpToolExecutorError::CapabilityUnavailable { .. }
        | McpToolExecutorError::DispatchFailed { .. }
        | McpToolExecutorError::InvalidDispatchOutput { .. } => {
            (ErrorCode::INTERNAL_ERROR.0, error.to_string())
        }
    };
    rmcp::ErrorData::new(
        ErrorCode(wire_code),
        truncate_error_message(&message),
        Some(data),
    )
}

fn input_terminated_error() -> rmcp::ErrorData {
    rmcp::ErrorData::new(
        ErrorCode::INTERNAL_ERROR,
        "tool server input is no longer usable",
        Some(json!({
            ERROR_CODE_DATA_KEY: "input_terminated",
            TERMINAL_DATA_KEY: true,
            REPLAY_DATA_KEY: false,
        })),
    )
}

fn cancelled_error(call_id: &str) -> rmcp::ErrorData {
    rmcp::ErrorData::new(
        ErrorCode(CANCELLED_ERROR_CODE),
        "tool call cancelled before it settled",
        Some(json!({
            ERROR_CODE_DATA_KEY: "cancelled",
            TERMINAL_DATA_KEY: false,
            REPLAY_DATA_KEY: false,
            "call_id": call_id,
        })),
    )
}

fn finish_call(
    joined: Result<Result<ToolResult, McpToolExecutorError>, tokio::task::JoinError>,
) -> Result<CallToolResponse, rmcp::ErrorData> {
    match joined {
        Ok(Ok(result)) => Ok(to_call_tool_result(&result).into()),
        Ok(Err(error)) => Err(executor_error_to_mcp_error(&error)),
        Err(_) => Err(rmcp::ErrorData::new(
            ErrorCode::INTERNAL_ERROR,
            "tool call task failed",
            Some(json!({
                ERROR_CODE_DATA_KEY: "task_failed",
                TERMINAL_DATA_KEY: false,
                REPLAY_DATA_KEY: false,
            })),
        )),
    }
}

/// One-way abort shared with the wrapper transport.
///
/// Once aborted, every pending `send` future returns an error instead of
/// waiting for rmcp's writer lock, and `close` stops waiting for that lock.
#[derive(Clone)]
struct TransportAbort {
    aborted: Arc<AtomicBool>,
    notify: Arc<Notify>,
}

impl TransportAbort {
    fn new() -> Self {
        Self {
            aborted: Arc::new(AtomicBool::new(false)),
            notify: Arc::new(Notify::new()),
        }
    }

    fn abort(&self) {
        if !self.aborted.swap(true, Ordering::SeqCst) {
            self.notify.notify_waiters();
        }
    }

    fn is_aborted(&self) -> bool {
        self.aborted.load(Ordering::SeqCst)
    }

    async fn cancelled(&self) {
        loop {
            if self.is_aborted() {
                return;
            }
            let notified = self.notify.notified();
            if self.is_aborted() {
                return;
            }
            notified.await;
        }
    }
}

/// rmcp transport wrapper that can be aborted when a peer stops reading.
struct AbortableTransport<R: AsyncRead, W: AsyncWrite> {
    inner: AsyncRwTransport<RoleServer, R, W>,
    abort: TransportAbort,
}

impl<R, W> AbortableTransport<R, W>
where
    R: AsyncRead + Send + Unpin + 'static,
    W: AsyncWrite + Send + Unpin + 'static,
{
    fn new(reader: R, writer: W, abort: TransportAbort) -> Self {
        Self {
            inner: AsyncRwTransport::new(reader, writer),
            abort,
        }
    }
}

impl<R, W> Transport<RoleServer> for AbortableTransport<R, W>
where
    R: AsyncRead + Send + Unpin + 'static,
    W: AsyncWrite + Send + Unpin + 'static,
{
    type Error = std::io::Error;

    fn send(
        &mut self,
        item: TxJsonRpcMessage<RoleServer>,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send + 'static {
        let send = self.inner.send(item);
        let abort = self.abort.clone();
        async move {
            tokio::select! {
                result = send => result,
                _ = abort.cancelled() => Err(std::io::Error::new(
                    std::io::ErrorKind::NotConnected,
                    "tool server transport aborted",
                )),
            }
        }
    }

    async fn receive(&mut self) -> Option<RxJsonRpcMessage<RoleServer>> {
        tokio::select! {
            message = self.inner.receive() => message,
            _ = self.abort.cancelled() => None,
        }
    }

    async fn close(&mut self) -> Result<(), Self::Error> {
        if self.abort.is_aborted() {
            // A blocked response write must not keep rmcp waiting on the
            // writer lock during teardown.
            return Ok(());
        }
        self.inner.close().await
    }
}

/// Async reader fed by a dedicated pump task that owns the peer input.
///
/// The pump reads regardless of whether rmcp is polling this reader. EOF is
/// therefore observed while rmcp is blocked in `send` (initialize response) or
/// in the transport's own invalid-request flush inside `receive`.
///
/// Overflow of the pre-read queue is terminal for protocol input. Bytes are
/// never discarded and forwarding resumed: a parser that lost an arbitrary
/// chunk could silently drop a cancellation or accept a spliced request. The
/// pump instead latches [`InputTermination`], stops forwarding, refuses new
/// calls, starts bounded cleanup, and keeps reading only to observe EOF.
struct PumpReader {
    chunks: mpsc::Receiver<Vec<u8>>,
    current: Vec<u8>,
    offset: usize,
    eof_seen: Arc<AtomicBool>,
}

impl PumpReader {
    fn spawn<R>(
        mut reader: R,
        eof_seen: Arc<AtomicBool>,
        eof_notify: Arc<Notify>,
        termination: Arc<InputTermination>,
    ) -> (Self, tokio::task::JoinHandle<()>)
    where
        R: AsyncRead + Send + Unpin + 'static,
    {
        let (sender, chunks) = mpsc::channel::<Vec<u8>>(INPUT_QUEUE_CHUNKS);
        let pump_eof = Arc::clone(&eof_seen);
        let task = tokio::spawn(async move {
            let mut buffer = vec![0u8; INPUT_CHUNK_BYTES];
            loop {
                match reader.read(&mut buffer).await {
                    Ok(0) => break,
                    Ok(filled) => {
                        if termination.is_terminated() {
                            // Framing is already lost. Keep draining the peer
                            // so EOF stays observable, but never forward
                            // another byte to the parser.
                            continue;
                        }
                        match sender.try_send(buffer[..filled].to_vec()) {
                            Ok(()) => {}
                            // The parser fell far enough behind that the
                            // bounded queue is full: the transport input is
                            // terminal, not merely backpressured.
                            Err(mpsc::error::TrySendError::Full(_)) => {
                                termination.terminate();
                            }
                            Err(mpsc::error::TrySendError::Closed(_)) => return,
                        }
                    }
                    Err(_) => break,
                }
            }
            pump_eof.store(true, Ordering::SeqCst);
            eof_notify.notify_one();
        });
        (
            Self {
                chunks,
                current: Vec::new(),
                offset: 0,
                eof_seen,
            },
            task,
        )
    }
}

impl AsyncRead for PumpReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if buffer.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if self.offset < self.current.len() {
                let remaining = &self.current[self.offset..];
                let take = remaining.len().min(buffer.remaining());
                buffer.put_slice(&remaining[..take]);
                self.offset += take;
                return Poll::Ready(Ok(()));
            }
            match self.chunks.poll_recv(context) {
                Poll::Ready(Some(chunk)) => {
                    self.current = chunk;
                    self.offset = 0;
                }
                // The pump dropped its sender: the stream ended (cleanly or
                // with an I/O error, both are terminal here).
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Pending => {
                    if self.eof_seen.load(Ordering::SeqCst) {
                        // The pump observed EOF but this channel currently has
                        // no queued chunk; deliver the zero-length read.
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Pending;
                }
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum StopCause {
    Requested,
    Lifetime,
    Eof,
    InputOverflow,
}

impl StopCause {
    const fn into_quit(self) -> ToolServerQuit {
        match self {
            Self::Requested => ToolServerQuit::Cancelled,
            Self::Lifetime => ToolServerQuit::LifetimeElapsed,
            Self::Eof => ToolServerQuit::Closed,
            Self::InputOverflow => ToolServerQuit::InputTerminated,
        }
    }
}

/// One-way latch for a terminal protocol-input overflow.
///
/// The reader pump, the watchdog, every call handler, and the executor's
/// admission path share it. Setting it is non-blocking and idempotent: the
/// pump stops forwarding bytes, the watchdog starts the same bounded cleanup
/// as an orderly close, every active call is cancelled through the installed
/// hook, and new calls are refused at admission instead of being admitted
/// into a stream that lost framing.
struct InputTermination {
    terminated: Arc<AtomicBool>,
    notify: Notify,
    /// Runs once when the latch first closes. The server installs the
    /// executor's `cancel_active_calls` here so in-flight work stops without
    /// waiting for the watchdog task to be scheduled.
    on_terminate: OnceLock<Box<dyn Fn() + Send + Sync>>,
}

impl InputTermination {
    fn new() -> Self {
        Self {
            terminated: Arc::new(AtomicBool::new(false)),
            notify: Notify::new(),
            on_terminate: OnceLock::new(),
        }
    }

    /// The exact latch the executor's admission path reads.
    fn latch(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.terminated)
    }

    fn set_on_terminate(&self, hook: Box<dyn Fn() + Send + Sync>) {
        let _ = self.on_terminate.set(hook);
    }

    fn terminate(&self) {
        if !self.terminated.swap(true, Ordering::SeqCst) {
            if let Some(hook) = self.on_terminate.get() {
                hook();
            }
            self.notify.notify_waiters();
        }
    }

    fn is_terminated(&self) -> bool {
        self.terminated.load(Ordering::SeqCst)
    }

    async fn wait_terminated(&self) {
        loop {
            if self.is_terminated() {
                return;
            }
            let notified = self.notify.notified();
            if self.is_terminated() {
                return;
            }
            notified.await;
        }
    }
}

async fn wait_for_input_termination(termination: &InputTermination) {
    termination.wait_terminated().await;
}

type ToolServerInit = Result<
    rmcp::service::RunningService<RoleServer, RustScriptToolServer>,
    rmcp::service::ServerInitializeError,
>;

enum InitOutcome {
    Served(Box<ToolServerInit>),
    Stalled,
}

fn read_cause(slot: &StdMutex<Option<StopCause>>) -> Option<StopCause> {
    *slot.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn quit_for_cause(cause: Option<StopCause>) -> ToolServerQuit {
    match cause {
        Some(cause) => cause.into_quit(),
        None => ToolServerQuit::Aborted,
    }
}

fn quit_from_result(
    result: Result<QuitReason, tokio::task::JoinError>,
    cause_slot: &StdMutex<Option<StopCause>>,
) -> ToolServerQuit {
    match result {
        // A stop cause recorded before the service closed is authoritative:
        // the watchdog aborts the transport, so rmcp reports `Closed` even
        // when the cause was the lifetime bound or an external shutdown.
        Ok(QuitReason::Closed) => match read_cause(cause_slot) {
            Some(cause) => cause.into_quit(),
            None => ToolServerQuit::Closed,
        },
        Ok(QuitReason::Cancelled) => match read_cause(cause_slot) {
            Some(cause) => cause.into_quit(),
            None => ToolServerQuit::Cancelled,
        },
        Ok(_) | Err(_) => ToolServerQuit::Aborted,
    }
}

async fn wait_for_eof(eof_seen: &AtomicBool, notify: &Notify) {
    loop {
        if eof_seen.load(Ordering::SeqCst) {
            return;
        }
        notify.notified().await;
    }
}

async fn wait_shutdown_requested(shutdown: &mut Option<watch::Receiver<bool>>) {
    match shutdown.as_mut() {
        Some(receiver) => watch_requested(receiver).await,
        None => std::future::pending::<()>().await,
    }
}

fn stop_requested_now(receiver: &watch::Receiver<Option<StopCause>>) -> bool {
    receiver.borrow().is_some()
}

async fn stop_requested(receiver: &mut watch::Receiver<Option<StopCause>>) {
    loop {
        if receiver.borrow().is_some() {
            return;
        }
        if receiver.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

async fn watch_requested(receiver: &mut watch::Receiver<bool>) {
    loop {
        let requested = *receiver.borrow();
        if requested {
            return;
        }
        if receiver.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

fn canonical_workspace(workspace: &Path) -> Result<PathBuf, ToolServerError> {
    if workspace.as_os_str().is_empty() {
        return Err(ToolServerError::WorkspaceEmpty);
    }
    if workspace.to_string_lossy().contains('\0') {
        return Err(ToolServerError::WorkspaceUnresolvable {
            message: "workspace path contains NUL".to_string(),
        });
    }
    if !workspace.is_absolute() {
        return Err(ToolServerError::WorkspaceNotAbsolute);
    }
    let canonical = std::fs::canonicalize(workspace).map_err(|error| {
        ToolServerError::WorkspaceUnresolvable {
            message: truncate_diagnostic(&error.to_string()),
        }
    })?;
    if !canonical.is_dir() {
        return Err(ToolServerError::WorkspaceNotDirectory);
    }
    Ok(canonical)
}

fn invalid_configuration(error: &McpToolExecutorError) -> ToolServerError {
    ToolServerError::InvalidConfiguration {
        message: truncate_diagnostic(&error.to_string()),
    }
}

fn truncate_error_message(value: &str) -> String {
    truncate_to(value, MAX_ERROR_MESSAGE_BYTES)
}

fn sanitize_diagnostic(value: &str) -> String {
    value
        .chars()
        .map(|character| {
            if character == '\n' || character == '\t' || character.is_control() {
                ' '
            } else {
                character
            }
        })
        .collect()
}

fn truncate_diagnostic(value: &str) -> String {
    truncate_to(value, MAX_DIAGNOSTIC_BYTES)
}

fn truncate_to(value: &str, limit: usize) -> String {
    let sanitized = sanitize_diagnostic(value);
    if sanitized.len() <= limit {
        return sanitized;
    }
    let mut end = limit;
    while !sanitized.is_char_boundary(end) {
        end -= 1;
    }
    sanitized[..end].to_string()
}

fn emit_diagnostic(line: &str) {
    enqueue_diagnostic(truncate_diagnostic(line), false);
}

/// Writes the readiness marker without ever blocking the serving path.
///
/// The marker path is environment-selected, so it can be a FIFO whose reader
/// never opens it; a blocking `open`/`write` there would stop the serving
/// future before the reader pump even starts and keep the process alive past
/// its watchdog. Unix opens the path with `O_NONBLOCK` (which fails fast with
/// `ENXIO` on a reader-less FIFO) and ignores every error. Windows has no
/// blocking FIFO semantics for a plain file write, so it keeps the direct
/// write and still ignores the result.
fn write_readiness_file(path: &std::ffi::OsStr) {
    #[cfg(unix)]
    {
        use std::io::Write as _;
        use std::os::unix::fs::OpenOptionsExt as _;

        let opened = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(path);
        if let Ok(mut file) = opened {
            let _ = file.write_all(READY_DIAGNOSTIC.as_bytes());
        }
    }
    #[cfg(not(unix))]
    {
        let _ = std::fs::write(path, READY_DIAGNOSTIC);
    }
}

/// Emits a line that must not be lost to TRACE pressure.
///
/// The queue always keeps one slot free for these lines, and a guaranteed
/// line is accepted even when every normal slot is occupied (evicting the
/// oldest normal line instead). The teardown proof and constructor failures
/// use this path; a stalled sink still bounds delivery by [`flush_diagnostics`].
fn emit_guaranteed_diagnostic(line: &str) {
    enqueue_diagnostic(truncate_diagnostic(line), true);
}

/// Enqueues one bounded diagnostic line without blocking.
fn enqueue_diagnostic(line: String, guaranteed: bool) {
    let sink = diagnostic_sink();
    let mut queue = sink
        .queue
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if guaranteed {
        // The reserved slot: accept even at capacity, evicting the oldest
        // normal line so the queue stays inside its documented bound. The
        // evicted line will never be written, so its pending credit is
        // released here; otherwise a flush could spend its whole budget
        // waiting for a line that no longer exists.
        if queue.len() >= DIAGNOSTIC_QUEUE_LINES {
            queue.pop_front();
            sink.pending.fetch_sub(1, Ordering::SeqCst);
        }
    } else if queue.len() >= DIAGNOSTIC_QUEUE_LINES.saturating_sub(1) {
        // Keep one slot free for the guaranteed cleanup proof.
        return;
    }
    sink.pending.fetch_add(1, Ordering::SeqCst);
    queue.push_back(line);
    drop(queue);
    sink.wake.notify_one();
}

/// `MakeWriter` that routes every tracing record through the bounded,
/// non-blocking diagnostic sink.
///
/// tracing-subscriber formats each event into an in-memory buffer and then
/// calls `write_all` once on this writer. The writer only appends to its own
/// buffer; dropping it enqueues one bounded line with `try_send`. No caller,
/// including the serving thread during startup, can ever block on stderr.
#[derive(Clone, Copy, Default)]
struct DiagnosticMakeWriter;

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for DiagnosticMakeWriter {
    type Writer = DiagnosticLineWriter;

    fn make_writer(&'a self) -> Self::Writer {
        DiagnosticLineWriter::default()
    }
}

#[derive(Default)]
struct DiagnosticLineWriter {
    line: Vec<u8>,
}

impl std::io::Write for DiagnosticLineWriter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let room = MAX_DIAGNOSTIC_BYTES.saturating_sub(self.line.len());
        if room > 0 {
            self.line.extend_from_slice(&bytes[..bytes.len().min(room)]);
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        if !self.line.is_empty() {
            let line = String::from_utf8_lossy(&self.line);
            emit_diagnostic(&line);
            self.line.clear();
        }
        Ok(())
    }
}

impl Drop for DiagnosticLineWriter {
    fn drop(&mut self) {
        let _ = self.flush();
    }
}

/// Bounded, non-blocking diagnostic sink.
///
/// The writer thread is the only caller of `stderr`; a peer that stalls the
/// stderr pipe blocks that thread, never the server. Normal lines are dropped
/// once the queue is full, except that one slot is reserved for guaranteed
/// lines (the teardown proof and constructor failures), which are never lost
/// to TRACE pressure.
struct DiagnosticSink {
    queue: StdMutex<VecDeque<String>>,
    wake: std::sync::Condvar,
    pending: Arc<AtomicUsize>,
}

fn diagnostic_sink() -> &'static DiagnosticSink {
    static SINK: OnceLock<Arc<DiagnosticSink>> = OnceLock::new();
    SINK.get_or_init(|| {
        let sink = Arc::new(DiagnosticSink {
            queue: StdMutex::new(VecDeque::new()),
            wake: std::sync::Condvar::new(),
            pending: Arc::new(AtomicUsize::new(0)),
        });
        let writer = Arc::clone(&sink);
        let _ = std::thread::Builder::new()
            .name("mcp-diagnostics".to_string())
            .spawn(move || diagnostic_writer(writer));
        sink
    })
    .as_ref()
}

/// Drains the bounded queue to stderr. The only stderr writer in the server.
fn diagnostic_writer(sink: Arc<DiagnosticSink>) {
    loop {
        let line = {
            let mut queue = sink
                .queue
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            loop {
                if let Some(line) = queue.pop_front() {
                    break line;
                }
                queue = sink
                    .wake
                    .wait(queue)
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
            }
        };
        let mut stderr = std::io::stderr().lock();
        let _ = stderr.write_all(line.as_bytes());
        let _ = stderr.write_all(b"\n");
        let _ = stderr.flush();
        sink.pending.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Waits, bounded, for already-queued diagnostics to reach the sink.
fn flush_diagnostics(bound: Duration) {
    let sink = diagnostic_sink();
    let deadline = std::time::Instant::now() + bound;
    while sink.pending.load(Ordering::SeqCst) > 0 && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Test-only: fill the diagnostic queue to simulate TRACE pressure right
/// before the teardown proof. Inert unless the flood variable is set.
#[cfg(any(test, feature = "workspace-io-fault"))]
fn flood_diagnostics_for_test() {
    if std::env::var_os("RUSTSCRIPT_AGENT_TEST_DIAGNOSTIC_FLOOD").is_none() {
        return;
    }
    for index in 0..(DIAGNOSTIC_QUEUE_LINES * 2) {
        emit_diagnostic(&format!("diagnostic flood line {index}"));
    }
}

/// Installs the bounded stderr writer and the redacting subscriber.
///
/// The CLI calls this before any fallible server construction, so constructor
/// failures use the same non-blocking writer as the serving path instead of a
/// synchronous `eprintln!` that a stalled stderr pipe could block forever.
pub fn install_tool_server_diagnostics() {
    let _ = diagnostic_sink();
    install_redacting_tracing();
}

/// Writes one constructor failure through the guaranteed diagnostic slot.
pub fn write_construction_diagnostic(error: &ToolServerError) {
    emit_guaranteed_diagnostic(&error.to_string());
    flush_diagnostics(DIAGNOSTIC_FLUSH_BOUND);
}

/// Writes the exit sweep result, which is otherwise visible only in the exit
/// status. Uses the guaranteed slot so TRACE pressure cannot drop it.
pub fn write_exit_sweep_diagnostic(retained: usize) {
    emit_guaranteed_diagnostic(&format!(
        "rustscript-agent tools serve exit sweep: retained={retained}"
    ));
    flush_diagnostics(DIAGNOSTIC_FLUSH_BOUND);
}

/// Installs the tool server's stderr subscriber unless the embedding process
/// already installed one.
///
/// The `rmcp` target is disabled at every level. rmcp's service and transport
/// log full peer requests, notifications, and malformed lines at debug/info;
/// with no subscriber those events are inert, but an embedding subscriber that
/// enables them would otherwise copy peer payloads into its own logs. Payloads
/// are never logged by this server: the only enabled rmcp events are the
/// peer-free ones this crate itself emits.
pub fn install_redacting_tracing() {
    static INSTALL: std::sync::Once = std::sync::Once::new();
    INSTALL.call_once(|| {
        let default = if std::env::var_os("RUSTSCRIPT_AGENT_TOOLS_TRACE").is_some() {
            tracing::level_filters::LevelFilter::TRACE
        } else {
            tracing::level_filters::LevelFilter::WARN
        };
        let filter = tracing_subscriber::filter::Targets::new()
            .with_default(default)
            .with_target("rmcp", tracing::level_filters::LevelFilter::OFF);
        let layer = tracing_subscriber::fmt::layer()
            .with_writer(DiagnosticMakeWriter)
            .with_ansi(false)
            .with_filter(filter);
        use tracing_subscriber::Layer as _;
        use tracing_subscriber::layer::SubscriberExt as _;
        let subscriber = tracing_subscriber::registry().with(layer);
        let _ = tracing::subscriber::set_global_default(subscriber);
    });
}
