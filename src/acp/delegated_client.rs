//! Bounded ACP v1 stdio client for RSS delegation.
//!
//! This module owns one external harness process and exposes the delegation
//! phases separately: spawn, `initialize`, session setup (`session/new` or a
//! single advertised restore method), exactly one `session/prompt`, and close.
//! It deliberately has no combined "run task" API: the later durable scope must
//! receive and persist the session ID before it publishes a prompt.
//!
//! Process and wire ownership:
//! - the child is started from a trusted absolute program, an explicit argv and
//!   an admitted absolute working directory; no shell is involved;
//! - only `HOME`, `PATH`, `LANG`, `LC_ALL` and `TZ` are inherited from the
//!   gateway environment, never arbitrary credential variables;
//! - the child runs in its own process group. The supervisor signals that
//!   group only while the direct leader is still its unreaped child, verified
//!   with `waitid(WNOWAIT)`. It then reaps that exact child and confirms
//!   absence only when a non-delivering `kill(-pgid, 0)` reports `ESRCH` for
//!   the original group. A cached numeric group is never signalled after
//!   reaping, and a group that still exists keeps the supervisor's capacity.
//!   This proof assumes the ordinary POSIX contract that an owned group stays
//!   allocated while its unreaped leader is waitable and that orphaned
//!   descendants are normally reaped; a host whose syscall filtering breaks
//!   `waitid` or signal 0 is rejected at connect as unsupported;
//! - each inbound line is limited to 1 MiB. Every line is classified at the
//!   serial ingress boundary before it can enter the SDK's unbounded transport
//!   channel: only the response matching the currently outstanding request is
//!   forwarded, so at most one unconsumed frame can ever be queued. Notifications
//!   are validated and consumed inline, and peer requests are answered inline,
//!   so a long ready stream is not charged cumulatively. Forwarded frames are
//!   limited to 64 messages and 4 MiB actually unconsumed;
//! - only typed `agent_message_chunk` text is captured, capped at 32 KiB on a
//!   UTF-8 boundary with an explicit truncation bit.
//! - a setup request is interruptible by shutdown, so `close` does not wait for
//!   the run deadline while `initialize`, `session/new` or a restore reply is
//!   pending. The bounded stdio writer owns prompt publication: it discards a
//!   frame when shutdown, the deadline or caller withdrawal won before the
//!   first byte, writes at most one `session/cancel` after a complete frame
//!   that remains unanswered, and suppresses the SDK's deferred automatic
//!   `$/cancel_request` for that reserved prompt id. Protocol draining gets a
//!   small slice of the single absolute cleanup budget so process reaping keeps
//!   the remainder;
//! - the supervisor publishes typed final cleanup evidence through
//!   [`AcpCleanupObserver`] and only then releases its process slot. A caller
//!   can hold that observer across `close` or a drop, so a timed-out `close`
//!   never transfers unverified capacity to the next delegation.
//!
//! The SDK still owns JSON-RPC framing, IDs, request correlation and dispatch.
//! The client observes each inbound line before the SDK does, so it can bind the
//! text phase to the exact JSON-RPC ID reserved for its single prompt request.
//! A response with any other ID (including the same number encoded as a string)
//! is discarded and never reaches the SDK. That ordering is the phase boundary
//! used to discard `session/load` replay: replay notifications arrive before the
//! load response, while the collector only admits text after this client has
//! begun its single prompt.
//!
//! Demonstrated SDK limit: the v1 `ActiveSession` helpers combine setup and a
//! prompt-oriented read loop. This module uses raw typed requests instead so a
//! caller can persist the new ID between `session/new` and `session/prompt`.
//! `session/load` replay is only dropped safely when the harness follows the
//! ACP contract and completes replay before answering the load request.

use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::ExitStatus;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use agent_client_protocol::v1::schema::{
    CancelNotification, ContentBlock, Implementation, InitializeRequest, LoadSessionRequest,
    NewSessionRequest, PromptRequest, PromptResponse, RequestPermissionOutcome,
    RequestPermissionResponse, ResumeSessionRequest, SessionId, SessionNotification, SessionUpdate,
};
use agent_client_protocol::{
    Agent, Client, Error as SdkError, Lines, RawJsonRpcId, RawJsonRpcMessage, RawJsonRpcParams,
    schema::ProtocolVersion,
};
use futures_util::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, BufReader};
use futures_util::{Sink, Stream, sink, stream};
use serde_json::Value;
use tokio::io::{AsyncWriteExt, ReadBuf};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::{Instant, sleep, sleep_until, timeout, timeout_at};

/// Largest accepted ACP frame, measured before LF. The SDK sees only complete
/// lines at or below this size.
pub const MAX_FRAME_BYTES: usize = 1024 * 1024;
/// Maximum frames forwarded to the SDK but not yet consumed.
pub const MAX_TURN_NOTIFICATIONS: usize = 64;
/// Maximum bytes of forwarded-but-unconsumed frames.
pub const MAX_TURN_NOTIFICATION_BYTES: usize = 4 * 1024 * 1024;
/// Maximum text returned from one prompt.
pub const MAX_RESULT_TEXT_BYTES: usize = 32 * 1024;
/// Maximum delegated task accepted by [`DelegatedAcpClient::prompt`].
pub const MAX_TASK_BYTES: usize = 8 * 1024;
/// Separate absolute process-cleanup budget.
pub const CLEANUP_BUDGET: Duration = Duration::from_secs(5);
/// Small slice of [`CLEANUP_BUDGET`] spent draining accepted protocol output
/// after a shutdown request. The rest of the same absolute budget belongs to
/// process-group termination and reaping; the two never add up.
const PROTOCOL_DRAIN_BUDGET: Duration = Duration::from_millis(500);
/// Scheduling allowance on top of [`CLEANUP_BUDGET`] for [`DelegatedAcpClient::close`]
/// to observe the supervisor's completion. Draining the connection and reaping
/// the child group share the same absolute cleanup budget; this is not a second
/// drain budget.
const CLOSE_SCHEDULING_SLACK: Duration = Duration::from_millis(250);
const MAX_HARNESS_ARGUMENTS: usize = 32;
const MAX_HARNESS_ARGUMENT_BYTES: usize = 8 * 1024;

/// Stable diagnostic codes. No code contains peer text, stderr or argv.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcpDelegationError {
    InvalidLaunch,
    SpawnFailed,
    /// The host cannot prove the kernel-backed process-group cleanup contract
    /// (for example a syscall filter breaks `waitid` or signal 0). Delegation
    /// is refused before a child is started.
    CleanupUnsupported,
    DeadlineExceeded,
    NotInitialized,
    InvalidPhase,
    ProtocolVersion,
    InitializeFailed,
    SessionCreateFailed,
    RestoreUnsupported,
    RestoreFailed,
    SessionMismatch,
    PromptFailed,
    TaskInvalid,
    FrameTooLarge,
    NotificationFlood,
    HarnessExited,
    Cancelled,
    Closed,
}

impl AcpDelegationError {
    /// Fixed diagnostic code suitable for logs and result envelopes.
    pub const fn code(self) -> &'static str {
        match self {
            Self::InvalidLaunch => "acp_delegation_invalid_launch",
            Self::SpawnFailed => "acp_delegation_spawn_failed",
            Self::CleanupUnsupported => "acp_delegation_cleanup_unsupported",
            Self::DeadlineExceeded => "acp_delegation_deadline",
            Self::NotInitialized => "acp_delegation_not_initialized",
            Self::InvalidPhase => "acp_delegation_invalid_phase",
            Self::ProtocolVersion => "acp_delegation_protocol_version",
            Self::InitializeFailed => "acp_delegation_initialize_failed",
            Self::SessionCreateFailed => "acp_session_create_failed",
            Self::RestoreUnsupported => "acp_session_restore_unsupported",
            Self::RestoreFailed => "acp_session_restore_failed",
            Self::SessionMismatch => "acp_session_mismatch",
            Self::PromptFailed => "acp_delegation_prompt_failed",
            Self::TaskInvalid => "acp_delegation_task_invalid",
            Self::FrameTooLarge => "acp_delegation_frame_too_large",
            Self::NotificationFlood => "acp_delegation_notification_flood",
            Self::HarnessExited => "acp_harness_exited",
            Self::Cancelled => "acp_delegation_cancelled",
            Self::Closed => "acp_delegation_closed",
        }
    }
}

impl std::fmt::Display for AcpDelegationError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.code())
    }
}

impl std::error::Error for AcpDelegationError {}

/// Trusted local launch definition. The future configuration scope may build
/// this from its own validated table, but this type accepts no model input.
#[derive(Debug, Clone)]
pub struct AcpDelegationLaunch {
    command: PathBuf,
    arguments: Vec<OsString>,
    cwd: PathBuf,
}

impl AcpDelegationLaunch {
    /// Validate an absolute program, bounded argv and an admitted absolute cwd.
    pub fn new(
        command: impl Into<PathBuf>,
        arguments: Vec<OsString>,
        cwd: impl Into<PathBuf>,
    ) -> Result<Self, AcpDelegationError> {
        let command = command.into();
        let cwd = cwd.into();
        if !command.is_absolute() || !cwd.is_absolute() {
            return Err(AcpDelegationError::InvalidLaunch);
        }
        if arguments.len() > MAX_HARNESS_ARGUMENTS {
            return Err(AcpDelegationError::InvalidLaunch);
        }
        let bytes: usize = arguments
            .iter()
            .map(|argument| argument.as_encoded_bytes().len())
            .sum();
        if bytes > MAX_HARNESS_ARGUMENT_BYTES {
            return Err(AcpDelegationError::InvalidLaunch);
        }
        Ok(Self {
            command,
            arguments,
            cwd,
        })
    }

    pub fn command(&self) -> &Path {
        &self.command
    }

    pub fn arguments(&self) -> &[OsString] {
        &self.arguments
    }

    pub fn cwd(&self) -> &Path {
        &self.cwd
    }
}

/// Advertised restore capabilities from the initialize response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AcpAgentCapabilities {
    pub resume: bool,
    pub load: bool,
}

impl AcpAgentCapabilities {
    /// Resume is preferred whenever it is advertised. `session/load` is used
    /// only when it is the sole advertised restore method.
    pub fn restore_method(self) -> Option<AcpRestoreMethod> {
        if self.resume {
            Some(AcpRestoreMethod::Resume)
        } else if self.load {
            Some(AcpRestoreMethod::Load)
        } else {
            None
        }
    }
}

/// Which restore request this connection actually used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcpRestoreMethod {
    Resume,
    Load,
}

/// Closed stop-reason surface for the later host result envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcpStopReason {
    EndTurn,
    MaxTokens,
    MaxTurnRequests,
    Refusal,
    Cancelled,
    Other,
}

/// Text and stop reason from exactly one prompt turn.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcpPromptResult {
    pub text: String,
    pub truncated: bool,
    pub stop_reason: AcpStopReason,
}

impl AcpPromptResult {
    /// `completed` requires a successful stop reason and confirmed process
    /// cleanup. Any other stop reason, truncation alone, or unconfirmed cleanup
    /// is not a completed delegation.
    pub fn completed(&self, cleanup: &AcpCleanupReport) -> bool {
        self.stop_reason == AcpStopReason::EndTurn && cleanup.cleanup_confirmed
    }
}

/// Evidence from terminating the owned direct child and its process group.
#[derive(Debug, Clone)]
pub struct AcpCleanupReport {
    pub direct_child_reaped: bool,
    pub exit_status: Option<ExitStatus>,
    pub group_signal_sent: bool,
    /// A group `SIGKILL` was sent after the TERM grace while the leader still
    /// pinned the group identity.
    pub forced: bool,
    /// The owned process group was affirmatively proven absent after the direct
    /// leader was reaped: the kernel reported `ESRCH` for the original group on
    /// a non-delivering signal-0 query.
    pub group_clear: bool,
    pub cleanup_confirmed: bool,
}

/// Independent subscription to the owned supervisor's final cleanup evidence.
///
/// Clone one from [`DelegatedAcpClient::cleanup_observer`] before calling
/// `close` or dropping the client. The supervisor publishes this report only
/// after cleanup is proven, then releases its process slot and exits. The
/// observer resolves independently of the handle and is still delivered when
/// `close` returned unconfirmed or the client was dropped, so a service layer
/// can hand the caller an unconfirmed result and release its own capacity later
/// from this proof.
#[derive(Debug, Clone)]
pub struct AcpCleanupObserver {
    report: watch::Receiver<Option<AcpCleanupReport>>,
    active: Arc<AtomicUsize>,
}

impl AcpCleanupObserver {
    /// Latest published report, if the supervisor has finished cleanup.
    ///
    /// A `Some` value proves cleanup. It does not by itself prove the slot
    /// counter reached `0`; see [`Self::active`] and [`Self::wait_for_cleanup`].
    pub fn latest(&self) -> Option<AcpCleanupReport> {
        self.report.borrow().clone()
    }

    /// Process slots still charged to this supervisor: `1` until it has both
    /// published the confirmed report and released the slot, then `0`.
    pub fn active(&self) -> usize {
        self.active.load(Ordering::Acquire)
    }

    /// Wait until the supervisor has published final cleanup evidence, released
    /// its slot and exited.
    ///
    /// Returns `None` only if the supervisor ended without a report (a panic).
    /// Task exit is ordered after both publication and release, so a `Some`
    /// value here proves the slot is already released even though a report seen
    /// only through [`Self::latest`] may briefly precede that release.
    pub async fn wait_for_cleanup(mut self) -> Option<AcpCleanupReport> {
        // Wait for the channel to close instead of returning on the first
        // change: task exit is the fence that proves the slot was released.
        while self.report.changed().await.is_ok() {}
        self.report.borrow().clone()
    }
}

/// Handle to one supervised harness connection.
///
/// The hidden supervisor task owns the child. Dropping this handle requests
/// shutdown but never aborts that supervisor; [`Self::close`] waits for its
/// completion evidence.
pub struct DelegatedAcpClient {
    commands: Option<mpsc::Sender<ActorCommand>>,
    shutdown: watch::Sender<bool>,
    supervisor: Option<tokio::task::JoinHandle<SupervisorReport>>,
    proof: watch::Receiver<Option<AcpCleanupReport>>,
    pid: u32,
    deadline: Instant,
    active: Arc<AtomicUsize>,
    shared: Arc<Shared>,
    initialized: bool,
    session_id: Option<String>,
    prompted: bool,
    closed: bool,
}

/// Final launch veto observed immediately before the one process creation.
///
/// This is internal to the delegation policy and is deliberately not part of
/// the public connection API: `connect`/`spawn` keep their existing contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AcpLaunchVeto(&'static str);

impl AcpLaunchVeto {
    pub(crate) const fn new(code: &'static str) -> Self {
        Self(code)
    }

    /// Stable diagnostic code of the veto.
    pub(crate) const fn code(self) -> &'static str {
        self.0
    }
}

/// Why a guarded launch did not produce a client.
enum SpawnFailure {
    Error(AcpDelegationError),
    Veto(AcpLaunchVeto),
}

impl DelegatedAcpClient {
    /// Spawn a harness and start its supervised ACP connection.
    ///
    /// The launch itself is not an ACP operation and sends no request. The
    /// caller must invoke [`Self::initialize`] and then exactly one session
    /// setup method.
    pub async fn connect(
        launch: AcpDelegationLaunch,
        deadline: Instant,
    ) -> Result<Self, AcpDelegationError> {
        Self::connect_with_stdin(launch, deadline, |stdin| Box::new(stdin)).await
    }

    /// Create the process and its supervisor without awaiting anything.
    ///
    /// This is the delegation spawn commit seam: a caller that holds its
    /// arbitration locks can call it synchronously, then release them and run
    /// the asynchronous `initialize`/session/prompt handshake. `connect` keeps
    /// the ordinary async contract for every other caller.
    pub fn spawn(
        launch: AcpDelegationLaunch,
        deadline: Instant,
    ) -> Result<Self, AcpDelegationError> {
        match Self::spawn_with_stdin(launch, deadline, |stdin| Box::new(stdin), None) {
            Ok(client) => Ok(client),
            Err(SpawnFailure::Error(error)) => Err(error),
            // Without a precondition there is no veto path.
            Err(SpawnFailure::Veto(_)) => Err(AcpDelegationError::SpawnFailed),
        }
    }

    /// Create the process only when the caller's final precondition still
    /// holds at the true `Command::spawn` boundary.
    ///
    /// The predicate runs inside the launch after every preparation step and
    /// immediately before `spawn(2)`, so time spent in arbitration, storage
    /// waits, hooks and revalidation is covered. A refusal never creates a
    /// process.
    pub(crate) fn spawn_preconditioned(
        launch: AcpDelegationLaunch,
        deadline: Instant,
        precondition: impl FnOnce() -> Result<(), AcpLaunchVeto> + Send + 'static,
    ) -> Result<Self, AcpLaunchVeto> {
        match Self::spawn_with_stdin(
            launch,
            deadline,
            |stdin| Box::new(stdin),
            Some(Box::new(precondition)),
        ) {
            Ok(client) => Ok(client),
            Err(SpawnFailure::Veto(veto)) => Err(veto),
            Err(SpawnFailure::Error(error)) => Err(AcpLaunchVeto::new(error.code())),
        }
    }

    /// Connect with a caller-supplied write end in place of the child's stdin.
    ///
    /// Production always calls this with the plain `ChildStdin`. A unit test
    /// uses the same connection, actor and writer with a controllable sink so
    /// the SDK's real poll order can be exercised without changing production
    /// ordering.
    async fn connect_with_stdin(
        launch: AcpDelegationLaunch,
        deadline: Instant,
        wrap_stdin: impl FnOnce(ChildStdin) -> StdinWriter,
    ) -> Result<Self, AcpDelegationError> {
        match Self::spawn_with_stdin(launch, deadline, wrap_stdin, None) {
            Ok(client) => Ok(client),
            Err(SpawnFailure::Error(error)) => Err(error),
            Err(SpawnFailure::Veto(_)) => Err(AcpDelegationError::SpawnFailed),
        }
    }

    fn spawn_with_stdin(
        launch: AcpDelegationLaunch,
        deadline: Instant,
        wrap_stdin: impl FnOnce(ChildStdin) -> StdinWriter,
        precondition: Option<Box<dyn FnOnce() -> Result<(), AcpLaunchVeto> + Send>>,
    ) -> Result<Self, SpawnFailure> {
        if Instant::now() >= deadline {
            return Err(SpawnFailure::Error(AcpDelegationError::DeadlineExceeded));
        }
        // Refuse a host whose syscall filtering makes the kernel-backed group
        // proof untrustworthy. `waitid` on a non-child must report ECHILD and a
        // zero signal to ourselves must be permitted; anything else is treated
        // as unsupported rather than guessing about cleanup.
        if !kernel_cleanup_supported() {
            return Err(SpawnFailure::Error(AcpDelegationError::CleanupUnsupported));
        }
        let mut child = match OwnedChild::spawn(&launch, precondition) {
            Ok(child) => child,
            Err(ChildSpawnError::Io) => {
                return Err(SpawnFailure::Error(AcpDelegationError::SpawnFailed));
            }
            Err(ChildSpawnError::Veto(veto)) => return Err(SpawnFailure::Veto(veto)),
        };
        let pid = child.pid();
        let (stdin, stdout) = child
            .take_pipes()
            .map_err(|_| SpawnFailure::Error(AcpDelegationError::SpawnFailed))?;

        let (command_tx, command_rx) = mpsc::channel(1);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let shared = Arc::new(Shared::new(shutdown_tx.subscribe(), deadline));
        let wire = Arc::new(Wire::new(wrap_stdin(stdin), shared.clone()));
        let transport = bounded_lines(stdout, wire.clone(), shared.clone());
        // No clone of the wire may outlive the connection inside the supervisor
        // task: an outer `Arc<Wire>` held by the task would keep the child's
        // stdin open and defeat the natural-EOF path. The actor closure gets
        // one clone; the supervisor keeps one only to close the write end.
        let actor_wire = wire.clone();
        let supervisor_wire = wire.clone();
        drop(wire);
        let shared_for_client = shared.clone();
        let (proof_tx, proof_rx) = watch::channel(None);
        let active = Arc::new(AtomicUsize::new(1));
        let supervisor_active = active.clone();
        let cwd = launch.cwd().to_owned();
        let mut supervisor_shutdown = shutdown_tx.subscribe();

        let mut supervisor_child = child;
        let supervisor = tokio::spawn(async move {
            let mut connection = Box::pin(
                Client
                    .v1()
                    .name("rustscript-agent-delegation")
                    .connect_with(transport, {
                        let shared = shared.clone();
                        let wire = actor_wire;
                        async move |connection| {
                            run_actor(
                                connection,
                                command_rx,
                                shared,
                                wire,
                                cwd,
                                deadline,
                                shutdown_rx,
                            )
                            .await
                        }
                    }),
            );
            // One absolute cleanup budget is anchored at the first observed
            // stop: external shutdown, the original run deadline, the actor's
            // cleanup-start notification, or connection completion. The
            // supervisor therefore does not depend on the actor being polled
            // first, and it can start cleanup even when the SDK connection is
            // stuck finishing a physical writer drain after the actor returned.
            let cleanup_anchor = shared.cleanup_anchor.notified();
            tokio::pin!(cleanup_anchor);
            let mut connection_done = false;
            let cleanup_start = tokio::select! {
                _result = &mut connection => {
                    connection_done = true;
                    shared.mark_cleanup_start()
                }
                _ = supervisor_shutdown.changed() => shared.mark_cleanup_start(),
                _ = sleep_until(deadline) => shared.mark_cleanup_start(),
                _ = &mut cleanup_anchor => shared.mark_cleanup_start(),
            };
            let cleanup_deadline = shared.cleanup_deadline();
            debug_assert_eq!(cleanup_start + CLEANUP_BUDGET, cleanup_deadline);
            // Every path into cleanup gets the same bounded drain slice of the
            // one anchored budget. A connection that cannot finish its own
            // physical drain is discarded when that slice expires.
            let drain_deadline = (cleanup_start + PROTOCOL_DRAIN_BUDGET).min(cleanup_deadline);
            if !connection_done {
                let _ = timeout_at(drain_deadline, &mut connection).await;
            }
            drop(connection);
            // Discarding the connection released the writer; take and drop our
            // write end immediately so a benign harness observes EOF and can
            // exit before any group signal. The take is bounded by the same
            // drain slice so an unfinished writer cannot hold it open.
            let _ = timeout_at(drain_deadline, supervisor_wire.close_stdin()).await;
            let mut report = supervisor_child.terminate(cleanup_deadline).await;
            // Capacity stays owned until cleanup is proven. The retry loop keeps
            // the unreaped leader as the group identity anchor, so a cached PID
            // is never signalled after reaping.
            while !report.cleanup_confirmed {
                sleep(Duration::from_millis(250)).await;
                report = supervisor_child
                    .terminate(Instant::now() + Duration::from_secs(1))
                    .await;
            }
            #[cfg(target_os = "linux")]
            if let Some(forwarding) = shared.read_forwarding.get() {
                report.cleanup_confirmed &= forwarding.join_through(cleanup_deadline).await;
            }
            // Publish the proof, then release the slot before the task exits.
            // `wait_for_cleanup` fences on task exit, so a returned report is
            // ordered after both steps; `latest()` may observe the report just
            // before the counter drops.
            let _ = proof_tx.send(Some(report.clone()));
            supervisor_active.store(0, Ordering::Release);
            SupervisorReport { cleanup: report }
        });

        Ok(Self {
            commands: Some(command_tx),
            shutdown: shutdown_tx,
            supervisor: Some(supervisor),
            proof: proof_rx,
            pid,
            deadline,
            active,
            shared: shared_for_client,
            initialized: false,
            session_id: None,
            prompted: false,
            closed: false,
        })
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn deadline(&self) -> Instant {
        self.deadline
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn install_read_tools(
        &mut self,
        tools: crate::service::acp_session_pins::DelegatedReadTools,
        workspace_live: Arc<dyn Fn() -> bool + Send + Sync>,
    ) -> io::Result<()> {
        let shared = Arc::downgrade(&self.shared);
        let live = Arc::new(move || {
            shared
                .upgrade()
                .is_some_and(|shared| shared.tool_prompt_live())
                && workspace_live()
        });
        let forwarding = super::read_forwarding::ReadForwarding::start(self.pid, tools, live)?;
        self.shared
            .read_forwarding
            .set(forwarding)
            .map_err(|_| io::Error::other("ACP MCP already installed"))?;
        if self.shared.stop_tripped() || self.shared.cleanup_start().is_some() {
            self.shared.read_forwarding.get().unwrap().stop();
        }
        Ok(())
    }

    /// OS process ID of the direct harness child.
    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// `1` from launch until the supervisor has finished cleanup, then `0`.
    ///
    /// The counter is owned by the supervisor; use
    /// [`Self::cleanup_observer`] to track it after `close` or a drop.
    pub fn active_count(&self) -> usize {
        self.active.load(Ordering::Acquire)
    }

    /// Subscribe to the supervisor's final cleanup evidence.
    ///
    /// Clone this before `close` (or before dropping the client). The returned
    /// observer stays valid independently of this handle and is resolved only
    /// after the supervisor has proven cleanup and released its process slot.
    pub fn cleanup_observer(&self) -> AcpCleanupObserver {
        AcpCleanupObserver {
            report: self.proof.clone(),
            active: self.active.clone(),
        }
    }

    /// Request supervisor shutdown without consuming the handle.
    ///
    /// This is the same one-way signal [`Self::close`] and `Drop` send. It is
    /// exposed so a caller or a deterministic test can establish the
    /// pre-publication stop condition before issuing a prompt.
    #[doc(hidden)]
    pub fn request_shutdown(&self) {
        let _ = self.shutdown.send(true);
    }

    /// Diagnostic ingress counters: the peak number of frames forwarded to the
    /// SDK but not yet consumed, inline permission rejections, other inline
    /// request rejections and ignored session updates.
    #[doc(hidden)]
    pub fn ingress_diagnostics(&self) -> (usize, usize, usize, usize) {
        (
            self.shared.forwarded_peak(),
            self.shared.permissions.load(Ordering::Relaxed),
            self.shared.rejected_requests.load(Ordering::Relaxed),
            self.shared.ignored_updates.load(Ordering::Relaxed),
        )
    }

    /// Actual pipe-writer evidence for the one prompt: `"pending"`,
    /// `"discarded"`, `"written"`, `"partial"`, `"failed"`, or `None` when no
    /// prompt was armed. SDK publication alone is never reported as `"written"`.
    #[doc(hidden)]
    pub fn prompt_wire_state(&self) -> Option<&'static str> {
        self.shared.prompt_wire().map(|wire| match wire {
            PromptWire::Pending => "pending",
            PromptWire::Discarded => "discarded",
            PromptWire::Written => "written",
            PromptWire::Partial => "partial",
            PromptWire::Failed => "failed",
        })
    }

    /// Send `initialize`. No file-system or terminal client capability is
    /// advertised.
    pub async fn initialize(&mut self) -> Result<AcpAgentCapabilities, AcpDelegationError> {
        if self.initialized {
            return Err(AcpDelegationError::InvalidPhase);
        }
        let response = self
            .exchange(
                |reply| ActorCommand::Initialize { reply },
                AcpDelegationError::InitializeFailed,
            )
            .await?;
        self.initialized = true;
        Ok(response)
    }

    /// Create exactly one new session and return its peer-assigned ID.
    ///
    /// The caller owns durable persistence of this ID and the prompt send
    /// intent before calling [`Self::prompt`].
    pub async fn new_session(&mut self) -> Result<String, AcpDelegationError> {
        if !self.initialized {
            return Err(AcpDelegationError::NotInitialized);
        }
        if self.session_id.is_some() {
            return Err(AcpDelegationError::InvalidPhase);
        }
        let id = self
            .exchange(
                |reply| ActorCommand::NewSession { reply },
                AcpDelegationError::SessionCreateFailed,
            )
            .await?;
        self.session_id = Some(id.clone());
        Ok(id)
    }

    /// Restore the bound session using the advertised method, preferring
    /// `resume`. If neither method is advertised, no setup request is sent.
    pub async fn restore_session(
        &mut self,
        session_id: impl Into<String>,
    ) -> Result<AcpRestoreMethod, AcpDelegationError> {
        if !self.initialized {
            return Err(AcpDelegationError::NotInitialized);
        }
        if self.session_id.is_some() {
            return Err(AcpDelegationError::InvalidPhase);
        }
        let session_id = session_id.into();
        let method = self
            .exchange(
                |reply| ActorCommand::RestoreSession {
                    session_id: session_id.clone(),
                    reply,
                },
                AcpDelegationError::RestoreFailed,
            )
            .await?;
        self.session_id = Some(session_id);
        Ok(method)
    }

    /// Send the single prompt for this connection.
    ///
    /// The session ID must exactly match the ID returned by setup. No text from
    /// session setup or `session/load` replay is included in the result.
    pub async fn prompt(
        &mut self,
        session_id: &str,
        task: &str,
    ) -> Result<AcpPromptResult, AcpDelegationError> {
        if !self.initialized {
            return Err(AcpDelegationError::NotInitialized);
        }
        if task.is_empty() || task.len() > MAX_TASK_BYTES {
            return Err(AcpDelegationError::TaskInvalid);
        }
        if self.prompted {
            return Err(AcpDelegationError::InvalidPhase);
        }
        if self.session_id.as_deref() != Some(session_id) {
            return Err(AcpDelegationError::SessionMismatch);
        }
        self.prompted = true;
        // Arm the caller-side withdrawal before the command is enqueued. If
        // this future is dropped while the writer is parked, the signal is
        // recorded synchronously and the writer re-arbitrates under the same
        // lock before its first byte.
        let withdrawal = self.shared.withdrawal_guard();
        let outcome = self
            .exchange(
                |reply| ActorCommand::Prompt {
                    session_id: session_id.to_owned(),
                    task: task.to_owned(),
                    reply,
                },
                AcpDelegationError::PromptFailed,
            )
            .await;
        withdrawal.disarm();
        outcome
    }

    /// Request shutdown and wait for the owned supervisor's cleanup evidence.
    ///
    /// If the supervisor cannot prove cleanup within the shared absolute budget
    /// plus a scheduling allowance, the supervisor remains alive with its
    /// capacity until it completes; this call returns unconfirmed evidence.
    pub async fn close(self) -> AcpCleanupReport {
        self.close_with_wait(CLEANUP_BUDGET + CLOSE_SCHEDULING_SLACK)
            .await
    }

    /// Bound how long the close call waits for supervisor evidence.
    ///
    /// The supervisor keeps ownership when this wait expires and continues
    /// until cleanup is proven, so callers must use the observer for the final
    /// result. The default [`Self::close`] uses [`CLEANUP_BUDGET`] plus a
    /// scheduling allowance; this seam exists so a test can observe an
    /// unconfirmed bounded close without changing the production budget.
    #[doc(hidden)]
    pub async fn close_with_wait(mut self, wait: Duration) -> AcpCleanupReport {
        self.closed = true;
        let _ = self.shutdown.send(true);
        self.commands.take();
        let Some(supervisor) = self.supervisor.take() else {
            return AcpCleanupReport::unconfirmed();
        };
        match timeout(wait, supervisor).await {
            Ok(Ok(report)) => report.cleanup,
            Ok(Err(_)) | Err(_) => AcpCleanupReport::unconfirmed(),
        }
    }

    async fn exchange<T>(
        &self,
        build: impl FnOnce(oneshot::Sender<Result<T, AcpDelegationError>>) -> ActorCommand,
        fallback: AcpDelegationError,
    ) -> Result<T, AcpDelegationError> {
        let commands = self.commands.as_ref().ok_or(AcpDelegationError::Closed)?;
        let (reply_tx, reply_rx) = oneshot::channel();
        commands
            .send(build(reply_tx))
            .await
            .map_err(|_| AcpDelegationError::Closed)?;
        let outcome = match timeout_at(self.deadline + CLEANUP_BUDGET, reply_rx).await {
            Ok(Ok(result)) => result,
            Ok(Err(_)) => {
                if Instant::now() >= self.deadline {
                    Err(AcpDelegationError::DeadlineExceeded)
                } else {
                    Err(self.shared.fatal().unwrap_or(fallback))
                }
            }
            Err(_) => {
                let _ = self.shutdown.send(true);
                Err(AcpDelegationError::DeadlineExceeded)
            }
        };
        // Ingress quota for the matching response belongs to the actor branch
        // that consumes it, not to this caller wait: the wait can be abandoned
        // while the response still reaches the SDK.
        outcome
    }
}

impl Drop for DelegatedAcpClient {
    fn drop(&mut self) {
        if self.closed {
            return;
        }
        let _ = self.shutdown.send(true);
        self.commands.take();
        // The supervisor task owns the child and its cleanup. Dropping the
        // JoinHandle detaches it instead of cancelling it.
        self.supervisor.take();
    }
}

impl AcpCleanupReport {
    fn unconfirmed() -> Self {
        Self {
            direct_child_reaped: false,
            exit_status: None,
            group_signal_sent: false,
            forced: false,
            group_clear: false,
            cleanup_confirmed: false,
        }
    }
}

struct SupervisorReport {
    cleanup: AcpCleanupReport,
}

enum ActorCommand {
    Initialize {
        reply: oneshot::Sender<Result<AcpAgentCapabilities, AcpDelegationError>>,
    },
    NewSession {
        reply: oneshot::Sender<Result<String, AcpDelegationError>>,
    },
    RestoreSession {
        session_id: String,
        reply: oneshot::Sender<Result<AcpRestoreMethod, AcpDelegationError>>,
    },
    Prompt {
        session_id: String,
        task: String,
        reply: oneshot::Sender<Result<AcpPromptResult, AcpDelegationError>>,
    },
}

struct Actor {
    connection: agent_client_protocol::v1::ConnectionTo<Agent>,
    shared: Arc<Shared>,
    wire: Arc<Wire>,
    cwd: PathBuf,
    deadline: Instant,
    initialized: bool,
    capabilities: AcpAgentCapabilities,
    session_id: Option<String>,
    prompted: bool,
}

async fn run_actor(
    connection: agent_client_protocol::v1::ConnectionTo<Agent>,
    commands: mpsc::Receiver<ActorCommand>,
    shared: Arc<Shared>,
    wire: Arc<Wire>,
    cwd: PathBuf,
    deadline: Instant,
    shutdown: watch::Receiver<bool>,
) -> Result<(), SdkError> {
    let cleanup = shared.clone();
    let result =
        run_actor_commands(connection, commands, shared, wire, cwd, deadline, shutdown).await;
    // The SDK keeps the physical transport draining after this foreground task
    // returns, so its connection future is a late and unreliable termination
    // signal; the supervisor could otherwise wait for the run deadline. Publish
    // the single idempotent cleanup anchor at the one common exit of every
    // outcome: clean prompt completion, early setup error, caller withdrawal
    // and command EOF. Earlier stops still anchor first, at their own point.
    cleanup.mark_cleanup_start();
    result
}

async fn run_actor_commands(
    connection: agent_client_protocol::v1::ConnectionTo<Agent>,
    mut commands: mpsc::Receiver<ActorCommand>,
    shared: Arc<Shared>,
    wire: Arc<Wire>,
    cwd: PathBuf,
    deadline: Instant,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), SdkError> {
    let mut actor = Actor {
        connection,
        shared,
        wire,
        cwd,
        deadline,
        initialized: false,
        capabilities: AcpAgentCapabilities {
            resume: false,
            load: false,
        },
        session_id: None,
        prompted: false,
    };
    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                actor.shared.mark_cleanup_start();
                return Ok(());
            }
            _ = sleep_until(deadline) => {
                actor.shared.mark_cleanup_start();
                return Ok(());
            }
            command = commands.recv() => match command {
                Some(ActorCommand::Initialize { reply }) => {
                    if actor.initialized {
                        let _ = reply.send(Err(AcpDelegationError::InvalidPhase));
                        continue;
                    }
                    // A pending setup request must not pin shutdown until the
                    // run deadline. Dropping the request future asks the SDK to
                    // cancel it locally; the connection is being torn down.
                    let result = tokio::select! {
                        _ = shutdown.changed() => {
                            let _ = reply.send(Err(AcpDelegationError::Cancelled));
                            return Ok(());
                        }
                        result = actor.initialize() => result,
                    };
                    if result.is_ok() {
                        actor.initialized = true;
                    }
                    let _ = reply.send(result);
                }
                Some(ActorCommand::NewSession { reply }) => {
                    let result = tokio::select! {
                        _ = shutdown.changed() => {
                            let _ = reply.send(Err(AcpDelegationError::Cancelled));
                            return Ok(());
                        }
                        result = actor.new_session() => result,
                    };
                    let _ = reply.send(result);
                }
                Some(ActorCommand::RestoreSession { session_id, reply }) => {
                    let result = tokio::select! {
                        _ = shutdown.changed() => {
                            let _ = reply.send(Err(AcpDelegationError::Cancelled));
                            return Ok(());
                        }
                        result = actor.restore_session(session_id) => result,
                    };
                    let _ = reply.send(result);
                }
                Some(ActorCommand::Prompt {
                    session_id,
                    task,
                    reply,
                }) => {
                    let mut reply = reply;
                    let result = actor
                        .prompt(&session_id, &task, &mut shutdown, &mut reply)
                        .await;
                    let _ = reply.send(result);
                    // One prompt per connection. The supervisor now closes
                    // stdio and verifies process cleanup.
                    return Ok(());
                }
                None => return Ok(()),
            },
        }
    }
}

impl Actor {
    async fn initialize(&mut self) -> Result<AcpAgentCapabilities, AcpDelegationError> {
        let request = InitializeRequest::new(ProtocolVersion::V1).client_info(Implementation::new(
            "rustscript-agent",
            env!("CARGO_PKG_VERSION"),
        ));
        let prepared = self.connection.prepare_request(request);
        let request_id = prepared.raw_id().clone();
        self.shared.expect_response(request_id.clone());
        let outcome = timeout_at(self.deadline, prepared.block_task()).await;
        self.shared.clear_expected(&request_id);
        self.shared.release_forwarded(&request_id);
        let response = match outcome {
            Err(_) => return Err(AcpDelegationError::DeadlineExceeded),
            Ok(Ok(response)) => response,
            Ok(Err(error)) => return Err(self.initialize_failure(error)),
        };
        if response.protocol_version != ProtocolVersion::V1 {
            return Err(AcpDelegationError::ProtocolVersion);
        }
        let capabilities = AcpAgentCapabilities {
            resume: response
                .agent_capabilities
                .session_capabilities
                .resume
                .is_some(),
            load: response.agent_capabilities.load_session,
        };
        self.capabilities = capabilities;
        Ok(capabilities)
    }

    async fn new_session(&mut self) -> Result<String, AcpDelegationError> {
        if !self.initialized {
            return Err(AcpDelegationError::NotInitialized);
        }
        if self.session_id.is_some() {
            return Err(AcpDelegationError::InvalidPhase);
        }
        let request = NewSessionRequest::new(&self.cwd).mcp_servers(self.shared.mcp_servers());
        let prepared = self.connection.prepare_request(request);
        let request_id = prepared.raw_id().clone();
        self.shared.expect_response(request_id.clone());
        let outcome = timeout_at(self.deadline, prepared.block_task()).await;
        self.shared.clear_expected(&request_id);
        self.shared.release_forwarded(&request_id);
        let response = match outcome {
            Err(_) => return Err(AcpDelegationError::DeadlineExceeded),
            Ok(Ok(response)) => response,
            Ok(Err(_)) => return Err(self.failure(AcpDelegationError::SessionCreateFailed)),
        };
        let id = response.session_id.to_string();
        self.shared.set_session(&id);
        self.session_id = Some(id.clone());
        Ok(id)
    }

    async fn restore_session(
        &mut self,
        session_id: String,
    ) -> Result<AcpRestoreMethod, AcpDelegationError> {
        if !self.initialized {
            return Err(AcpDelegationError::NotInitialized);
        }
        if self.session_id.is_some() {
            return Err(AcpDelegationError::InvalidPhase);
        }
        let method = self
            .capabilities
            .restore_method()
            .ok_or(AcpDelegationError::RestoreUnsupported)?;
        let session = SessionId::from(session_id.clone());
        match method {
            AcpRestoreMethod::Resume => {
                let request = ResumeSessionRequest::new(session, &self.cwd)
                    .mcp_servers(self.shared.mcp_servers());
                let prepared = self.connection.prepare_request(request);
                let request_id = prepared.raw_id().clone();
                self.shared.expect_response(request_id.clone());
                let outcome = timeout_at(self.deadline, prepared.block_task()).await;
                self.shared.clear_expected(&request_id);
                self.shared.release_forwarded(&request_id);
                match outcome {
                    Err(_) => return Err(AcpDelegationError::DeadlineExceeded),
                    Ok(Ok(_)) => {}
                    Ok(Err(_)) => return Err(self.failure(AcpDelegationError::RestoreFailed)),
                }
            }
            AcpRestoreMethod::Load => {
                let request = LoadSessionRequest::new(session, &self.cwd)
                    .mcp_servers(self.shared.mcp_servers());
                let prepared = self.connection.prepare_request(request);
                let request_id = prepared.raw_id().clone();
                self.shared.expect_response(request_id.clone());
                let outcome = timeout_at(self.deadline, prepared.block_task()).await;
                self.shared.clear_expected(&request_id);
                self.shared.release_forwarded(&request_id);
                match outcome {
                    Err(_) => return Err(AcpDelegationError::DeadlineExceeded),
                    Ok(Ok(_)) => {}
                    Ok(Err(_)) => return Err(self.failure(AcpDelegationError::RestoreFailed)),
                }
            }
        }
        self.shared.set_session(&session_id);
        self.session_id = Some(session_id);
        Ok(method)
    }

    async fn prompt(
        &mut self,
        session_id: &str,
        task: &str,
        shutdown: &mut watch::Receiver<bool>,
        reply: &mut oneshot::Sender<Result<AcpPromptResult, AcpDelegationError>>,
    ) -> Result<AcpPromptResult, AcpDelegationError> {
        if !self.initialized {
            return Err(AcpDelegationError::NotInitialized);
        }
        if self.prompted {
            return Err(AcpDelegationError::InvalidPhase);
        }
        if self.session_id.as_deref() != Some(session_id) {
            return Err(AcpDelegationError::SessionMismatch);
        }
        self.prompted = true;

        // A stop already decided before arming is not a wire attempt at all.
        // This is only a fast path: the writer repeats the decision under the
        // arbitration lock immediately before its first byte, so a race here
        // cannot force an unwanted frame onto the pipe.
        let expired = Instant::now() >= self.deadline;
        let withdrawn = reply.is_closed();
        if expired || withdrawn || *shutdown.borrow() {
            return Err(if expired {
                AcpDelegationError::DeadlineExceeded
            } else {
                AcpDelegationError::Cancelled
            });
        }

        let request = PromptRequest::new(
            SessionId::from(session_id.to_owned()),
            vec![ContentBlock::from(task.to_owned())],
        );
        let prepared = self.connection.prepare_request(request);
        let request_id = prepared.raw_id().clone();
        // Arm the exact response ID and the writer record before the SDK can
        // enqueue the request. Only the pipe writer may transition the record
        // to a committed frame: SDK reservation, queue entry and a first
        // `Pending` poll prove nothing about the wire.
        self.shared.begin_prompt(session_id, request_id.clone());
        let mut response = Box::pin(prepared.block_task());

        enum Stopped {
            Shutdown,
            Withdrawn,
            Deadline,
            Failed,
        }

        // Caller withdrawal is a stop input, not a polled guess: the reply
        // channel closes the moment the caller drops the wait.
        let withdrawn = std::future::poll_fn(|cx| reply.poll_closed(cx));
        tokio::pin!(withdrawn);

        let outcome = tokio::select! {
            _ = shutdown.changed() => Err(Stopped::Shutdown),
            _ = &mut withdrawn => Err(Stopped::Withdrawn),
            result = timeout_at(self.deadline, &mut response) => {
                match result {
                    Err(_) => Err(Stopped::Deadline),
                    Ok(Ok(response)) => Ok(response),
                    Ok(Err(_)) => Err(Stopped::Failed),
                }
            }
        };

        match outcome {
            Ok(response) => {
                self.shared.release_forwarded(&request_id);
                Ok(self.finish_prompt_response(response))
            }
            Err(Stopped::Failed) => {
                // A publication, transport or peer error is not a caller
                // cancellation, so it never requests `session/cancel`. If the
                // writer never started, record that no byte was exposed.
                self.shared.abandon_unwritten_prompt(&request_id);
                self.shared.release_forwarded(&request_id);
                Err(self.failure(AcpDelegationError::PromptFailed))
            }
            Err(stop) => {
                // Anchor the single cleanup window at this first observed stop,
                // before any IO, and charge the cancel serialization to its
                // bounded drain slice. TERM and reap keep the rest of the
                // budget, so a stuck cancel write can never push them out.
                self.shared.mark_cleanup_start();
                let drain_deadline = self.shared.cancel_drain_deadline();
                match self.shared.request_prompt_cancel(&request_id) {
                    CancelAction::SendNow => {
                        if timeout_at(drain_deadline, self.wire.write_session_cancel(&request_id))
                            .await
                            .is_err()
                        {
                            // The cancel line could not be taken and flushed
                            // inside the drain slice. A partial line may now be
                            // on the wire: stop appending, settle the
                            // arbitration and let group cleanup proceed.
                            self.wire.poison();
                            self.shared.finish_cancel_write(&request_id);
                        }
                    }
                    CancelAction::Deferred => {
                        // Give the writer one bounded chance to finish its own
                        // transition inside the same drain slice. It either
                        // discards the frame before any byte or completes it and
                        // writes the single cancel.
                        let _ = timeout_at(
                            drain_deadline,
                            self.shared.wait_prompt_settled(&request_id),
                        )
                        .await;
                    }
                    CancelAction::None => {}
                }
                self.shared.release_forwarded(&request_id);
                Err(match stop {
                    Stopped::Deadline => AcpDelegationError::DeadlineExceeded,
                    _ => AcpDelegationError::Cancelled,
                })
            }
        }
    }

    fn finish_prompt_response(&self, response: PromptResponse) -> AcpPromptResult {
        let (text, truncated) = {
            // Close the prompt phase before sampling so a notification written
            // after the response cannot join this turn's result.
            self.shared.finish_prompt();
            self.shared.take_text()
        };
        AcpPromptResult {
            text,
            truncated,
            stop_reason: map_stop_reason(response.stop_reason),
        }
    }

    fn failure(&self, fallback: AcpDelegationError) -> AcpDelegationError {
        self.shared.fatal().unwrap_or(fallback)
    }

    /// The SDK reports a negotiated-version mismatch as an invalid request with
    /// a protocol-version explanation in its data. Surface that case with the
    /// dedicated code instead of a generic initialize failure.
    fn initialize_failure(&self, error: SdkError) -> AcpDelegationError {
        let version_mismatch = error
            .data
            .as_ref()
            .and_then(Value::as_str)
            .is_some_and(|data| data.contains("ACP protocol version"));
        if version_mismatch {
            AcpDelegationError::ProtocolVersion
        } else {
            self.failure(AcpDelegationError::InitializeFailed)
        }
    }
}

fn map_stop_reason(reason: agent_client_protocol::v1::schema::StopReason) -> AcpStopReason {
    use agent_client_protocol::v1::schema::StopReason;
    match reason {
        StopReason::EndTurn => AcpStopReason::EndTurn,
        StopReason::MaxTokens => AcpStopReason::MaxTokens,
        StopReason::MaxTurnRequests => AcpStopReason::MaxTurnRequests,
        StopReason::Refusal => AcpStopReason::Refusal,
        StopReason::Cancelled => AcpStopReason::Cancelled,
        _ => AcpStopReason::Other,
    }
}

const PHASE_SETUP: u8 = 0;
const PHASE_PROMPT: u8 = 1;
const PHASE_DONE: u8 = 2;

/// Actual pipe-writer evidence for the one prompt this connection may send.
///
/// SDK publication (`PreparedRequest::block_task`) only enqueues the frame; it
/// does not prove the bytes reached the child. These states distinguish a frame
/// the writer discarded before any byte from one it committed, and a partial or
/// zero-byte write from a delivered prompt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PromptWire {
    /// Armed, but the writer has not made its pre-write decision yet.
    Pending,
    /// Shutdown, the deadline or caller withdrawal won before any byte, so the
    /// writer dropped the frame without touching the pipe.
    Discarded,
    /// The complete request line, its delimiter and the flush were written.
    Written,
    /// Some bytes of the request line were written, but the framed line was
    /// not completed; the peer cannot have parsed a prompt.
    Partial,
    /// The writer failed before writing any byte of the request line.
    Failed,
}

/// Writer transition for the one prompt. A zero-byte `poll_write` or the first
/// `Poll::Pending` leaves the frame `Armed` and therefore revocable; `Writing`
/// is only entered once the kernel accepted at least one byte, and `Complete`
/// only once every byte of the line *and* its delimiter was accepted. The
/// first-byte decision and every transition happen under the arbitration lock,
/// in the same critical section as the `poll_write` that produced the byte
/// count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PromptState {
    /// Armed, no byte of the frame has been confirmed on the pipe.
    Armed,
    /// At least one byte was confirmed but the frame (delimiter included) is
    /// not complete. A stop now can only mark it possibly executed.
    Writing,
    Discarded,
    FailedNoBytes,
    Partial,
    Complete,
}

/// Settlement of the prompt request itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PromptOutcome {
    Outstanding,
    /// The serial ingress forwarded the matching response. This wins over any
    /// later cancellation.
    Answered,
    /// Exactly one intentional `session/cancel` owns this turn.
    CancelClaimed,
}

/// What the actor must do after recording a cancellation request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CancelAction {
    /// Nothing was or can be sent.
    None,
    /// The writer has not finished its own transition; it will discard the
    /// frame or write the single cancel when it completes.
    Deferred,
    /// The frame is complete and outstanding; write the single cancel now.
    SendNow,
}

struct PromptGate {
    id: RawJsonRpcId,
    session: String,
    state: PromptState,
    outcome: PromptOutcome,
    /// A stop observed by the actor before the writer settled the frame.
    cancel_requested: bool,
    /// Set once, by the single owner that serializes `session/cancel`.
    cancel_claimed: bool,
    /// Set after that owner's write attempt finished (including a failed one).
    cancel_done: bool,
}

impl PromptGate {
    fn new(session: &str, id: RawJsonRpcId) -> Self {
        Self {
            id,
            session: session.to_owned(),
            state: PromptState::Armed,
            outcome: PromptOutcome::Outstanding,
            cancel_requested: false,
            cancel_claimed: false,
            cancel_done: false,
        }
    }
}

/// Serialized ingress and prompt arbitration state.
///
/// `expected` is the single response ID the ingress may forward; `prompt` is
/// the one writer-owned prompt record. Both live under one mutex, so the
/// writer's first-byte decision, the matching-response claim and the
/// cancellation decision are one linearizable ordering rather than snapshots
/// spread across the SDK, actor and sink.
#[derive(Default)]
struct Ingress {
    expected: Option<RawJsonRpcId>,
    prompt: Option<PromptGate>,
    /// Waker of the pipe writer currently parked in `poll_write`. A stop
    /// recorded under this lock takes and wakes it, so an unfinished frame is
    /// re-arbitrated instead of waiting for pipe readiness or the deadline.
    writer_waker: Option<Waker>,
    /// Caller-side withdrawal, recorded synchronously under this lock when the
    /// caller's future is dropped. The writer re-reads it immediately before
    /// its first byte, so it never depends on the actor being polled first.
    withdrawn: bool,
}

/// Frames handed to the SDK but not yet consumed by it.
#[derive(Default)]
struct ForwardedBudget {
    messages: usize,
    bytes: usize,
    peak: usize,
    /// Request ID and wire size of each forwarded frame, released by the actor
    /// branch that owns the corresponding request once the SDK has consumed the
    /// response (or the connection ended).
    outstanding: Vec<(RawJsonRpcId, usize)>,
}

/// Monotonic stop inputs checked by the writer under the arbitration lock.
struct Stop {
    shutdown: watch::Receiver<bool>,
    deadline: Instant,
}

impl Stop {
    fn tripped(&self) -> bool {
        *self.shutdown.borrow() || Instant::now() >= self.deadline
    }
}

#[derive(Default)]
struct Shared {
    #[cfg(target_os = "linux")]
    read_forwarding: std::sync::OnceLock<super::read_forwarding::ReadForwarding>,
    phase: AtomicU8,
    ingress: Mutex<Ingress>,
    session: Mutex<Option<String>>,
    text: Mutex<String>,
    truncated: AtomicBool,
    forwarded: Mutex<ForwardedBudget>,
    fatal: Mutex<Option<AcpDelegationError>>,
    permissions: AtomicUsize,
    rejected_requests: AtomicUsize,
    ignored_updates: AtomicUsize,
    /// `None` in unit tests that do not model a live connection.
    stop: Option<Stop>,
    /// First instant a stop was observed. Protocol drain, cancel serialization,
    /// group termination and reaping all share one absolute budget anchored
    /// here, so later IO cannot extend the cleanup window.
    cleanup_start: Mutex<Option<Instant>>,
    /// Fires once when [`Shared::mark_cleanup_start`] stores the first anchor.
    /// The supervisor watches this independently of the actor and the
    /// connection future, so an actor-side stop still starts cleanup when the
    /// SDK cannot finish its physical drain.
    cleanup_anchor: tokio::sync::Notify,
    /// Wakes an actor waiting for the writer's terminal transition.
    settled: tokio::sync::Notify,
}

impl Shared {
    fn new(shutdown: watch::Receiver<bool>, deadline: Instant) -> Self {
        Self {
            stop: Some(Stop { shutdown, deadline }),
            ..Self::default()
        }
    }

    fn mcp_servers(&self) -> Vec<agent_client_protocol::v1::schema::McpServer> {
        #[cfg(target_os = "linux")]
        if let Some(binding) = self.read_forwarding.get() {
            return vec![binding.declaration()];
        }
        Vec::new()
    }

    #[cfg(target_os = "linux")]
    fn tool_prompt_live(&self) -> bool {
        if self.phase.load(Ordering::Acquire) != PHASE_PROMPT || self.stop_tripped() {
            return false;
        }
        let ingress = self.ingress.lock().unwrap();
        !ingress.withdrawn
            && ingress.prompt.as_ref().is_some_and(|prompt| {
                prompt.state == PromptState::Complete
                    && prompt.outcome == PromptOutcome::Outstanding
                    && !prompt.cancel_requested
            })
    }

    fn set_session(&self, session_id: &str) {
        *self.session.lock().unwrap() = Some(session_id.to_owned());
        self.phase.store(PHASE_SETUP, Ordering::Release);
    }

    fn begin_prompt(&self, session_id: &str, request_id: RawJsonRpcId) {
        self.text.lock().unwrap().clear();
        self.truncated.store(false, Ordering::Release);
        *self.session.lock().unwrap() = Some(session_id.to_owned());
        let mut ingress = self.ingress.lock().unwrap();
        // Arm the exact response ID and the writer record before the request
        // can be published, so neither the ingress nor the pipe writer can
        // observe this prompt without the arbitration record in place.
        ingress.expected = Some(request_id.clone());
        ingress.prompt = Some(PromptGate::new(session_id, request_id));
        self.phase.store(PHASE_PROMPT, Ordering::Release);
    }

    fn expect_response(&self, request_id: RawJsonRpcId) {
        self.ingress.lock().unwrap().expected = Some(request_id);
    }

    fn clear_expected(&self, request_id: &RawJsonRpcId) {
        let mut ingress = self.ingress.lock().unwrap();
        if ingress.expected.as_ref() == Some(request_id) {
            ingress.expected = None;
        }
    }

    fn stop_tripped(&self) -> bool {
        self.stop.as_ref().is_some_and(Stop::tripped)
    }

    /// Arm the caller-side withdrawal signal before the prompt command is
    /// handed to the actor. Dropping the guard is the same event as the
    /// caller's future being dropped, and records the decision synchronously
    /// so a parked writer cannot publish a first byte merely because the actor
    /// was not polled yet.
    fn withdrawal_guard(self: &Arc<Self>) -> CallerWithdrawal {
        CallerWithdrawal {
            shared: self.clone(),
            armed: true,
        }
    }

    /// Record caller withdrawal under the arbitration lock and wake a parked
    /// writer. Mirrors [`Self::request_prompt_cancel`], but originates from the
    /// caller's drop instead of a later actor poll.
    fn withdraw(&self) {
        let waker = {
            let mut ingress = self.ingress.lock().unwrap();
            ingress.withdrawn = true;
            ingress.writer_waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    /// True once the caller's wait was dropped. Checked under the same ingress
    /// lock as the first-byte decision.
    #[cfg(test)]
    fn withdrawn(&self) -> bool {
        self.ingress.lock().unwrap().withdrawn
    }

    /// Anchor the single absolute cleanup budget at the first observed stop.
    /// Repeated calls (shutdown, run deadline, prompt failure, supervisor)
    /// return the same instant, so IO cannot extend the window.
    fn mark_cleanup_start(&self) -> Instant {
        #[cfg(target_os = "linux")]
        if let Some(binding) = self.read_forwarding.get() {
            binding.stop();
        }
        let start = {
            let mut start = self.cleanup_start.lock().unwrap();
            *start.get_or_insert_with(Instant::now)
        };
        // Publish the anchor to a supervisor that is still waiting on the SDK
        // connection. A stored permit covers the race where the anchor lands
        // before the supervisor's `notified` future is first polled.
        self.cleanup_anchor.notify_one();
        start
    }

    fn cleanup_start(&self) -> Option<Instant> {
        *self.cleanup_start.lock().unwrap()
    }

    /// Bounded slice of the cleanup budget for serializing a `session/cancel`
    /// line and for taking the stdin lock. Never longer than the existing
    /// protocol-drain slice.
    fn cancel_drain_deadline(&self) -> Instant {
        self.cleanup_start()
            .map(|start| (start + PROTOCOL_DRAIN_BUDGET).min(start + CLEANUP_BUDGET))
            .unwrap_or_else(|| Instant::now() + PROTOCOL_DRAIN_BUDGET)
    }

    /// The single absolute cleanup deadline anchored at the first stop.
    fn cleanup_deadline(&self) -> Instant {
        self.cleanup_start()
            .map(|start| start + CLEANUP_BUDGET)
            .unwrap_or_else(|| Instant::now() + CLEANUP_BUDGET)
    }

    /// Record a fully written frame. Returns `true` when this transition claimed
    /// the single `session/cancel` for a still-outstanding prompt.
    fn complete_prompt_write(&self, request_id: &RawJsonRpcId) -> bool {
        let mut ingress = self.ingress.lock().unwrap();
        let stop = self.stop.as_ref().is_some_and(Stop::tripped);
        let Some(prompt) = ingress.prompt.as_mut() else {
            return false;
        };
        if prompt.id != *request_id {
            return false;
        }
        prompt.state = PromptState::Complete;
        if prompt.outcome == PromptOutcome::Outstanding && (prompt.cancel_requested || stop) {
            prompt.outcome = PromptOutcome::CancelClaimed;
            return true;
        }
        false
    }

    /// Called when the SDK request future failed before the writer was observed.
    /// A frame the writer already started is left to its own transition.
    fn abandon_unwritten_prompt(&self, request_id: &RawJsonRpcId) {
        let mut ingress = self.ingress.lock().unwrap();
        if let Some(prompt) = ingress.prompt.as_mut()
            && prompt.id == *request_id
            && prompt.state == PromptState::Armed
        {
            prompt.state = PromptState::Discarded;
            ingress.expected = None;
        }
    }

    /// Record an actor-observed stop. The writer, not this call, decides whether
    /// any byte was exposed; a parked writer is woken so it re-arbitrates under
    /// the same lock before its next byte.
    fn request_prompt_cancel(&self, request_id: &RawJsonRpcId) -> CancelAction {
        let mut ingress = self.ingress.lock().unwrap();
        let action = match ingress.prompt.as_mut() {
            Some(prompt) if prompt.id == *request_id => match prompt.state {
                PromptState::Armed | PromptState::Writing => {
                    if prompt.outcome != PromptOutcome::Outstanding {
                        CancelAction::None
                    } else {
                        prompt.cancel_requested = true;
                        CancelAction::Deferred
                    }
                }
                PromptState::Complete => match prompt.outcome {
                    PromptOutcome::Outstanding => {
                        prompt.outcome = PromptOutcome::CancelClaimed;
                        CancelAction::SendNow
                    }
                    // The writer's completion transition already claimed the
                    // cancel and is about to write it under the stdin lock.
                    // Wait for that bounded transition instead of returning
                    // early and risking a dropped connection before the line
                    // is flushed.
                    PromptOutcome::CancelClaimed if !prompt.cancel_done => CancelAction::Deferred,
                    PromptOutcome::Answered | PromptOutcome::CancelClaimed => CancelAction::None,
                },
                PromptState::Discarded | PromptState::FailedNoBytes | PromptState::Partial => {
                    CancelAction::None
                }
            },
            _ => CancelAction::None,
        };
        let waker = if matches!(action, CancelAction::Deferred) {
            ingress.writer_waker.take()
        } else {
            None
        };
        drop(ingress);
        if let Some(waker) = waker {
            waker.wake();
        }
        action
    }

    /// Claim the single right to serialize `session/cancel`, returning the
    /// prompt session exactly once.
    fn begin_cancel_write(&self, request_id: &RawJsonRpcId) -> Option<String> {
        let mut ingress = self.ingress.lock().unwrap();
        let prompt = ingress.prompt.as_mut()?;
        if prompt.id != *request_id
            || prompt.outcome != PromptOutcome::CancelClaimed
            || prompt.cancel_claimed
        {
            return None;
        }
        prompt.cancel_claimed = true;
        Some(prompt.session.clone())
    }

    /// Mark the single cancel write attempt finished, even when the pipe write
    /// failed, and wake a waiter that was fenced on that attempt.
    fn finish_cancel_write(&self, request_id: &RawJsonRpcId) {
        let mut ingress = self.ingress.lock().unwrap();
        if let Some(prompt) = ingress.prompt.as_mut()
            && prompt.id == *request_id
        {
            prompt.cancel_done = true;
        }
        drop(ingress);
        self.settle_prompt();
    }

    fn settle_prompt(&self) {
        self.settled.notify_waiters();
    }

    async fn wait_prompt_settled(&self, request_id: &RawJsonRpcId) {
        loop {
            let notified = self.settled.notified();
            {
                let ingress = self.ingress.lock().unwrap();
                let settled = match ingress.prompt.as_ref() {
                    Some(prompt) if prompt.id == *request_id => {
                        let terminal = matches!(
                            prompt.state,
                            PromptState::Discarded
                                | PromptState::FailedNoBytes
                                | PromptState::Partial
                                | PromptState::Complete
                        );
                        // A writer-owned cancel is not settled until its line
                        // has actually been written (or answered before then).
                        terminal
                            && (prompt.outcome != PromptOutcome::CancelClaimed
                                || prompt.cancel_done)
                    }
                    _ => true,
                };
                if settled {
                    return;
                }
            }
            notified.await;
        }
    }

    /// True while `id` is the reserved prompt request, so the wire can suppress
    /// the SDK's deferred automatic `$/cancel_request` for it.
    fn is_reserved_prompt_id(&self, request_id: &RawJsonRpcId) -> bool {
        self.ingress
            .lock()
            .unwrap()
            .prompt
            .as_ref()
            .is_some_and(|prompt| prompt.id == *request_id)
    }

    fn prompt_wire(&self) -> Option<PromptWire> {
        self.ingress
            .lock()
            .unwrap()
            .prompt
            .as_ref()
            .map(|prompt| match prompt.state {
                PromptState::Armed | PromptState::Writing => PromptWire::Pending,
                PromptState::Discarded => PromptWire::Discarded,
                PromptState::FailedNoBytes => PromptWire::Failed,
                PromptState::Partial => PromptWire::Partial,
                PromptState::Complete => PromptWire::Written,
            })
    }

    fn finish_prompt(&self) {
        self.phase.store(PHASE_DONE, Ordering::Release);
        #[cfg(target_os = "linux")]
        if let Some(binding) = self.read_forwarding.get() {
            binding.stop();
        }
    }

    fn take_text(&self) -> (String, bool) {
        (
            self.text.lock().unwrap().clone(),
            self.truncated.load(Ordering::Acquire),
        )
    }

    fn fatal(&self) -> Option<AcpDelegationError> {
        *self.fatal.lock().unwrap()
    }

    fn set_fatal(&self, error: AcpDelegationError) {
        let mut fatal = self.fatal.lock().unwrap();
        if fatal.is_none() {
            *fatal = Some(error);
        }
    }

    /// Charge a frame that is about to enter the SDK transport. The charge is
    /// released by [`Self::release_forwarded`] in the actor branch that consumes
    /// the response for `request_id`.
    fn admit_forward(&self, request_id: &RawJsonRpcId, bytes: usize) -> Result<(), io::Error> {
        let mut forwarded = self.forwarded.lock().unwrap();
        if forwarded.messages + 1 > MAX_TURN_NOTIFICATIONS
            || forwarded.bytes.saturating_add(bytes) > MAX_TURN_NOTIFICATION_BYTES
        {
            drop(forwarded);
            self.set_fatal(AcpDelegationError::NotificationFlood);
            return Err(io::Error::other("acp ingress quota exceeded"));
        }
        forwarded.messages += 1;
        forwarded.bytes += bytes;
        forwarded.outstanding.push((request_id.clone(), bytes));
        forwarded.peak = forwarded.peak.max(forwarded.messages);
        Ok(())
    }

    /// Release the quota charged for exactly `request_id`, if it is still
    /// outstanding. Called from the actor branch after the SDK has consumed the
    /// response, so abandoning the caller's wait cannot leak the slot.
    fn release_forwarded(&self, request_id: &RawJsonRpcId) {
        let mut forwarded = self.forwarded.lock().unwrap();
        let Some(index) = forwarded
            .outstanding
            .iter()
            .position(|(id, _)| id == request_id)
        else {
            return;
        };
        let (_, bytes) = forwarded.outstanding.remove(index);
        forwarded.messages -= 1;
        forwarded.bytes -= bytes;
    }

    fn forwarded_peak(&self) -> usize {
        self.forwarded.lock().unwrap().peak
    }

    /// Validate one `session/update` with the locked SDK schema and append only
    /// matching `agent_message_chunk` text for the current prompt session.
    fn ingest_update(&self, params: Option<&RawJsonRpcParams>) {
        let Some(RawJsonRpcParams::Object(params)) = params else {
            self.ignored_updates.fetch_add(1, Ordering::Relaxed);
            return;
        };
        if self.phase.load(Ordering::Acquire) != PHASE_PROMPT {
            return;
        }
        let Ok(notification) =
            serde_json::from_value::<SessionNotification>(Value::Object(params.clone()))
        else {
            self.ignored_updates.fetch_add(1, Ordering::Relaxed);
            return;
        };
        let session_matches = {
            let session = self.session.lock().unwrap();
            session.as_deref() == Some(notification.session_id.0.as_ref())
        };
        if !session_matches {
            self.ignored_updates.fetch_add(1, Ordering::Relaxed);
            return;
        }
        if let SessionUpdate::AgentMessageChunk(chunk) = notification.update
            && let ContentBlock::Text(content) = chunk.content
        {
            self.append_text(&content.text);
        }
    }

    /// Answer a peer request inline so it never enters the SDK dispatch queue.
    async fn reject_request(
        &self,
        wire: &Wire,
        request_id: &RawJsonRpcId,
        method: &str,
    ) -> Result<(), io::Error> {
        let response = if method == "session/request_permission" {
            self.permissions.fetch_add(1, Ordering::Relaxed);
            let result = serde_json::to_value(RequestPermissionResponse::new(
                RequestPermissionOutcome::Cancelled,
            ))
            .map_err(io::Error::other)?;
            RawJsonRpcMessage::response(request_id.clone(), Ok(result))
        } else {
            self.rejected_requests.fetch_add(1, Ordering::Relaxed);
            RawJsonRpcMessage::response(
                request_id.clone(),
                Err(agent_client_protocol::Error::method_not_found()),
            )
        };
        let line = serde_json::to_string(&response).map_err(io::Error::other)?;
        wire.write_line(&line).await
    }

    /// Serial ingress gate. Returns `true` only for the response matching the
    /// outstanding request; every other frame is fully handled or discarded
    /// here and never reaches the SDK's unbounded transport channel.
    async fn classify(&self, line: &str, wire: &Wire) -> Result<bool, io::Error> {
        let Ok(message) = serde_json::from_str::<RawJsonRpcMessage>(line) else {
            return Ok(false);
        };
        match message {
            RawJsonRpcMessage::Response(response) => {
                if !self.take_expected(response.id()) {
                    return Ok(false);
                }
                // Seal before the SDK dispatches the response, so text written
                // after it can never join this turn.
                if self.phase.load(Ordering::Acquire) == PHASE_PROMPT {
                    self.finish_prompt();
                }
                self.admit_forward(response.id(), line.len())?;
                Ok(true)
            }
            RawJsonRpcMessage::Request(request) => {
                self.reject_request(wire, &request.id, request.method.as_ref())
                    .await?;
                Ok(false)
            }
            RawJsonRpcMessage::Notification(notification) => {
                if notification.method.as_ref() == "session/update" {
                    self.ingest_update(notification.params.as_ref());
                }
                Ok(false)
            }
        }
    }

    /// Claim the expected response ID. Only the first response with exactly
    /// this typed ID (string and number forms differ) is forwarded. Claiming
    /// the prompt response also settles the cancel arbitration under the same
    /// lock, so a matching response can never be followed by a late cancel.
    ///
    /// A response for the prompt is accepted only once the writer has proven a
    /// complete frame (line *and* delimiter accepted by the kernel). A partial
    /// or merely in-progress frame is never promoted to `Complete`: an honest
    /// peer cannot have answered it, so the response is dropped.
    fn take_expected(&self, request_id: &RawJsonRpcId) -> bool {
        let mut ingress = self.ingress.lock().unwrap();
        if ingress.expected.as_ref() != Some(request_id) {
            return false;
        }
        let mut accept = true;
        if let Some(prompt) = ingress.prompt.as_mut()
            && prompt.id == *request_id
        {
            match prompt.state {
                PromptState::Complete => {
                    if prompt.outcome == PromptOutcome::Outstanding {
                        prompt.outcome = PromptOutcome::Answered;
                    }
                    prompt.cancel_requested = false;
                }
                PromptState::Armed
                | PromptState::Writing
                | PromptState::Discarded
                | PromptState::FailedNoBytes
                | PromptState::Partial => accept = false,
            }
        }
        if accept {
            ingress.expected = None;
        }
        accept
    }

    fn append_text(&self, text: &str) {
        if self.truncated.load(Ordering::Acquire) {
            return;
        }
        let mut output = self.text.lock().unwrap();
        let remaining = MAX_RESULT_TEXT_BYTES.saturating_sub(output.len());
        if text.len() <= remaining {
            output.push_str(text);
            return;
        }
        let mut end = remaining.min(text.len());
        while end > 0 && !text.is_char_boundary(end) {
            end -= 1;
        }
        output.push_str(&text[..end]);
        self.truncated.store(true, Ordering::Release);
    }
}

/// Caller-side RAII withdrawal signal for the single prompt.
///
/// Armed before the prompt command enters the actor channel and dropped
/// together with the caller's future. Disarming is used only after the
/// exchange completed, so a finished prompt cannot later look withdrawn.
struct CallerWithdrawal {
    shared: Arc<Shared>,
    armed: bool,
}

impl CallerWithdrawal {
    fn disarm(mut self) {
        self.armed = false;
    }
}

impl Drop for CallerWithdrawal {
    fn drop(&mut self) {
        if self.armed {
            self.shared.withdraw();
        }
    }
}

/// The exclusive write end. Production always holds the child's `ChildStdin`;
/// the boxed form lets a deterministic test substitute a controllable sink
/// while the same writer, arbitration and ordering code runs unchanged.
type StdinWriter = Box<dyn tokio::io::AsyncWrite + Unpin + Send>;

/// Serialized writer shared by the SDK outgoing sink and ingress rejections.
///
/// Whole lines are written under one lock so protocol responses authored at the
/// ingress boundary never interleave with SDK frames. This writer is also the
/// only authority on prompt publication: it decides under the arbitration lock
/// immediately before the first byte, records the actual frame outcome, writes
/// the single intentional `session/cancel`, and suppresses the SDK's deferred
/// automatic `$/cancel_request` for the reserved prompt id.
struct Wire {
    /// Exclusive write end of the child's stdin. Held as an `Option` so the
    /// supervisor can take and drop it after discarding the connection, which
    /// closes the pipe and gives a benign harness its natural EOF before any
    /// group signal.
    stdin: tokio::sync::Mutex<Option<StdinWriter>>,
    shared: Arc<Shared>,
    /// A partially delivered prompt line poisons the connection: no follow-on
    /// line, including a cancellation, may be appended to the truncated line.
    poisoned: AtomicBool,
}

impl Wire {
    fn new(stdin: StdinWriter, shared: Arc<Shared>) -> Self {
        Self {
            stdin: tokio::sync::Mutex::new(Some(stdin)),
            shared,
            poisoned: AtomicBool::new(false),
        }
    }

    /// Take and drop the write end so the harness observes EOF. The caller
    /// bounds this so a writer that never yields cannot pin the close.
    async fn close_stdin(&self) -> bool {
        let mut stdin = self.stdin.lock().await;
        stdin.take().is_some()
    }

    fn poison(&self) {
        self.poisoned.store(true, Ordering::Release);
    }

    async fn write_line(&self, line: &str) -> io::Result<()> {
        if self.poisoned.load(Ordering::Acquire) {
            return Ok(());
        }
        let frame = OutgoingFrame::parse(line);
        if let OutgoingFrame::SdkCancelRequest(id) = &frame
            && self.shared.is_reserved_prompt_id(id)
        {
            // The client owns cancellation of its prompt: it writes at most one
            // intentional `session/cancel` and never lets the SDK's deferred
            // drop-time `$/cancel_request` reach this prompt.
            return Ok(());
        }
        let mut stdin = self.stdin.lock().await;
        if self.poisoned.load(Ordering::Acquire) {
            return Ok(());
        }
        let Some(stdin) = stdin.as_mut() else {
            return Ok(());
        };
        match frame {
            OutgoingFrame::Prompt(id) => {
                let (result, wire) = write_prompt_frame(stdin, line, &id, &self.shared).await;
                match wire {
                    PromptWire::Written => {
                        if self.shared.complete_prompt_write(&id) {
                            let _ = self.write_cancel_locked(stdin, &id).await;
                        }
                    }
                    PromptWire::Partial => {
                        // Some bytes of the line may have reached the peer. Do
                        // not append anything into the incomplete line; the
                        // supervisor's cleanup terminates the process.
                        self.poison();
                    }
                    PromptWire::Failed | PromptWire::Pending | PromptWire::Discarded => {}
                }
                self.shared.settle_prompt();
                result
            }
            _ => write_plain_line(stdin, line).await,
        }
    }

    /// Write the single intentional `session/cancel` when the actor's
    /// `CancelAction::SendNow` claimed it.
    async fn write_session_cancel(&self, request_id: &RawJsonRpcId) -> io::Result<()> {
        if self.poisoned.load(Ordering::Acquire) {
            self.shared.finish_cancel_write(request_id);
            return Ok(());
        }
        let Some(session) = self.shared.begin_cancel_write(request_id) else {
            return Ok(());
        };
        let mut stdin = self.stdin.lock().await;
        let result = match stdin.as_mut() {
            Some(stdin) if !self.poisoned.load(Ordering::Acquire) => {
                write_cancel_line(stdin, &session).await
            }
            _ => Ok(()),
        };
        drop(stdin);
        self.shared.finish_cancel_write(request_id);
        result
    }

    /// Write the deferred cancel owned by the writer's completion transition,
    /// while the stdin lock and therefore the prompt's wire order are held.
    async fn write_cancel_locked<W>(
        &self,
        stdin: &mut W,
        request_id: &RawJsonRpcId,
    ) -> io::Result<()>
    where
        W: tokio::io::AsyncWrite + Unpin,
    {
        let Some(session) = self.shared.begin_cancel_write(request_id) else {
            return Ok(());
        };
        let result = write_cancel_line(stdin, &session).await;
        self.shared.finish_cancel_write(request_id);
        result
    }
}

enum OutgoingFrame {
    Prompt(RawJsonRpcId),
    /// The SDK's deferred automatic cancellation of one outgoing request.
    SdkCancelRequest(RawJsonRpcId),
    Other,
}

impl OutgoingFrame {
    fn parse(line: &str) -> Self {
        if !line.contains("session/prompt") && !line.contains("$/cancel_request") {
            return Self::Other;
        }
        let Ok(message) = serde_json::from_str::<RawJsonRpcMessage>(line) else {
            return Self::Other;
        };
        match message {
            RawJsonRpcMessage::Request(request) if request.method.as_ref() == "session/prompt" => {
                Self::Prompt(request.id)
            }
            RawJsonRpcMessage::Notification(notification)
                if notification.method.as_ref() == "$/cancel_request" =>
            {
                let Some(RawJsonRpcParams::Object(params)) = notification.params else {
                    return Self::Other;
                };
                let Some(value) = params.get("requestId") else {
                    return Self::Other;
                };
                match serde_json::from_value::<RawJsonRpcId>(value.clone()) {
                    Ok(id) => Self::SdkCancelRequest(id),
                    Err(_) => Self::Other,
                }
            }
            _ => Self::Other,
        }
    }
}

async fn write_plain_line<W>(stdin: &mut W, line: &str) -> io::Result<()>
where
    W: tokio::io::AsyncWrite + Unpin,
{
    stdin.write_all(line.as_bytes()).await?;
    stdin.write_all(b"\n").await?;
    stdin.flush().await
}

/// Write one whole prompt frame under the arbitration lock.
///
/// Every poll re-validates the recorded stop (shutdown, absolute deadline and
/// the caller withdrawal the actor folded into `cancel_requested`) under the
/// same lock that guards the state transition, immediately before one
/// non-blocking `poll_write`. The frame is only `Complete` once the kernel
/// accepted every byte including the delimiter; a `Pending` write or a
/// zero-byte return with no confirmed byte leaves the frame `Armed` and fully
/// revocable. A stop after a positive byte marks the frame `Partial`: the
/// connection is never appended to and no cancel notification is emitted.
async fn write_prompt_frame<W>(
    stdin: &mut W,
    line: &str,
    request_id: &RawJsonRpcId,
    shared: &Shared,
) -> (io::Result<()>, PromptWire)
where
    W: tokio::io::AsyncWrite + Unpin,
{
    let mut frame = Vec::with_capacity(line.len() + 1);
    frame.extend_from_slice(line.as_bytes());
    frame.push(b'\n');
    let total = frame.len();
    let mut written = 0usize;

    std::future::poll_fn(|cx| {
        let mut ingress = shared.ingress.lock().unwrap();
        // Read the recorded stop and the caller withdrawal only after taking
        // the arbitration lock, so neither can land between the check and the
        // first-byte decision.
        let stop = shared.stop_tripped();
        let withdrawn = ingress.withdrawn;
        // Read the arbitration record under the lock, then drop the borrow
        // before mutating disjoint fields so the state update and the byte
        // write can share this critical section.
        let (known, state, cancel_requested) = match ingress.prompt.as_ref() {
            Some(prompt) if prompt.id == *request_id => {
                (true, prompt.state, prompt.cancel_requested)
            }
            _ => (false, PromptState::Armed, false),
        };
        if !known || (written == 0 && state != PromptState::Armed) {
            ingress.writer_waker = None;
            return Poll::Ready((Ok(()), PromptWire::Discarded));
        }
        // A stop recorded under this lock loses to an already-complete frame
        // (which owes one cancel) but wins over any revocable or partial one.
        if cancel_requested || withdrawn || stop {
            if written == 0 {
                if let Some(prompt) = ingress.prompt.as_mut() {
                    prompt.state = PromptState::Discarded;
                }
                ingress.expected = None;
                ingress.writer_waker = None;
                return Poll::Ready((Ok(()), PromptWire::Discarded));
            }
            if written < total {
                if let Some(prompt) = ingress.prompt.as_mut() {
                    prompt.state = PromptState::Partial;
                }
                ingress.expected = None;
                ingress.writer_waker = None;
                return Poll::Ready((
                    Err(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "prompt frame aborted after a partial write",
                    )),
                    PromptWire::Partial,
                ));
            }
            // The delimiter is already on the pipe: fall through and report the
            // complete frame so the single cancel can be claimed.
        }
        // Park the writer here so a stop recorded by the actor wakes this poll
        // even while the pipe itself is not writable.
        ingress.writer_waker = Some(cx.waker().clone());
        if written < total {
            match Pin::new(&mut *stdin).poll_write(cx, &frame[written..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(0)) => {
                    let wire = if written == 0 {
                        PromptWire::Failed
                    } else {
                        PromptWire::Partial
                    };
                    if let Some(prompt) = ingress.prompt.as_mut() {
                        prompt.state = if written == 0 {
                            PromptState::FailedNoBytes
                        } else {
                            PromptState::Partial
                        };
                    }
                    ingress.expected = None;
                    ingress.writer_waker = None;
                    return Poll::Ready((Err(io::Error::from(io::ErrorKind::WriteZero)), wire));
                }
                Poll::Ready(Ok(count)) => {
                    written += count;
                    if written < total {
                        if let Some(prompt) = ingress.prompt.as_mut() {
                            prompt.state = PromptState::Writing;
                        }
                        // Make progress now instead of waiting for pipe
                        // readiness; the next poll re-validates the stop first.
                        cx.waker().wake_by_ref();
                        return Poll::Pending;
                    }
                    // The kernel accepted the delimiter: complete-frame
                    // evidence. Only this positive return promotes the record.
                    if let Some(prompt) = ingress.prompt.as_mut() {
                        prompt.state = PromptState::Complete;
                    }
                }
                Poll::Ready(Err(error)) => {
                    let wire = if written == 0 {
                        PromptWire::Failed
                    } else {
                        PromptWire::Partial
                    };
                    if let Some(prompt) = ingress.prompt.as_mut() {
                        prompt.state = if written == 0 {
                            PromptState::FailedNoBytes
                        } else {
                            PromptState::Partial
                        };
                    }
                    ingress.expected = None;
                    ingress.writer_waker = None;
                    return Poll::Ready((Err(error), wire));
                }
            }
        }
        match Pin::new(&mut *stdin).poll_flush(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(())) => {
                ingress.writer_waker = None;
                Poll::Ready((Ok(()), PromptWire::Written))
            }
            Poll::Ready(Err(error)) => {
                ingress.writer_waker = None;
                Poll::Ready((Err(error), PromptWire::Written))
            }
        }
    })
    .await
}

fn session_cancel_frame(session: &str) -> io::Result<String> {
    let params = serde_json::to_value(CancelNotification::new(SessionId::from(session.to_owned())))
        .map_err(io::Error::other)?;
    let message = RawJsonRpcMessage::notification("session/cancel".to_owned(), params)
        .map_err(io::Error::other)?;
    serde_json::to_string(&message).map_err(io::Error::other)
}

async fn write_cancel_line<W>(stdin: &mut W, session: &str) -> io::Result<()>
where
    W: tokio::io::AsyncWrite + Unpin,
{
    let frame = session_cancel_frame(session)?;
    write_plain_line(stdin, &frame).await
}

fn bounded_lines(
    stdout: ChildStdout,
    wire: Arc<Wire>,
    shared: Arc<Shared>,
) -> Lines<
    impl Sink<String, Error = io::Error> + Send + 'static,
    impl Stream<Item = io::Result<String>> + Send + 'static,
> {
    let incoming_wire = wire.clone();
    let incoming = stream::try_unfold(BufReader::new(ChildIo(stdout)), move |mut reader| {
        let shared = shared.clone();
        let wire = incoming_wire.clone();
        async move {
            loop {
                let mut line = Vec::new();
                loop {
                    let chunk = reader.fill_buf().await?;
                    if chunk.is_empty() {
                        if line.is_empty() {
                            return Ok(None);
                        }
                        break;
                    }
                    let lf = chunk.iter().position(|byte| *byte == b'\n');
                    let take = lf.unwrap_or(chunk.len());
                    if line.len() + take > MAX_FRAME_BYTES {
                        shared.set_fatal(AcpDelegationError::FrameTooLarge);
                        return Err(io::Error::other("acp frame exceeds limit"));
                    }
                    line.extend_from_slice(&chunk[..take]);
                    reader.consume_unpin(take + usize::from(lf.is_some()));
                    if lf.is_some() {
                        if line.last() == Some(&b'\r') {
                            line.pop();
                        }
                        break;
                    }
                }
                let line = String::from_utf8_lossy(&line).into_owned();
                if line.trim().is_empty() {
                    continue;
                }
                if shared.classify(&line, &wire).await? {
                    return Ok(Some((line, reader)));
                }
                // Fully consumed inline; continue without yielding.
            }
        }
    });
    let outgoing = sink::unfold(wire, |wire: Arc<Wire>, line: String| async move {
        wire.write_line(&line).await?;
        Ok::<_, io::Error>(wire)
    });
    Lines::new(outgoing, incoming)
}

/// `Lines` uses futures I/O; the owned child uses Tokio I/O.
struct ChildIo<T>(T);

impl<T: tokio::io::AsyncRead + Unpin> AsyncRead for ChildIo<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let mut buffer = ReadBuf::new(bytes);
        std::task::ready!(Pin::new(&mut self.0).poll_read(cx, &mut buffer))?;
        Poll::Ready(Ok(buffer.filled().len()))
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

struct OwnedChild {
    child: Child,
    pid: u32,
    reaped: bool,
    exit_status: Option<ExitStatus>,
    /// Sticky for the whole cleanup episode: a later retry after the reap must
    /// still report that the group was signalled before the anchor was lost.
    group_signal_sent: bool,
    forced: bool,
}

/// One non-reaping observation of the direct child.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LeaderObservation {
    Running,
    /// Exited but still our unreaped child; the pid and group stay pinned.
    Exited,
    /// `waitid` reports ECHILD: this pid is not our unreaped child.
    Gone,
    /// The syscall failed for a reason other than ECHILD.
    Unknown,
}

/// Kernel answer to a non-delivering signal-0 query for the original group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GroupPresence {
    /// `ESRCH`: no process group with the original number remains.
    Absent,
    /// The group still exists, or the number was reused by a new group.
    Present,
    /// The query proved neither state (for example `EPERM`).
    Unconfirmed,
}

#[cfg(unix)]
fn observe_leader(pid: u32) -> LeaderObservation {
    let Ok(raw) = libc::pid_t::try_from(pid) else {
        return LeaderObservation::Unknown;
    };
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    // SAFETY: `info` is a valid out-pointer. WNOHANG|WNOWAIT neither blocks nor
    // releases the child, so an exited leader stays as our unreaped zombie and
    // keeps the pid and process-group identity pinned.
    let result = unsafe {
        libc::waitid(
            libc::P_PID,
            raw as libc::id_t,
            &mut info,
            libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
        )
    };
    if result == 0 {
        // SAFETY: the kernel filled `info` for this exited child.
        return if unsafe { info.si_pid() } == 0 {
            LeaderObservation::Running
        } else {
            LeaderObservation::Exited
        };
    }
    match std::io::Error::last_os_error().raw_os_error() {
        Some(libc::ECHILD) => LeaderObservation::Gone,
        _ => LeaderObservation::Unknown,
    }
}

#[cfg(not(unix))]
fn observe_leader(_pid: u32) -> LeaderObservation {
    LeaderObservation::Unknown
}

#[cfg(unix)]
fn classify_group_query(result: libc::c_int, errno: Option<i32>) -> GroupPresence {
    if result == 0 {
        GroupPresence::Present
    } else if errno == Some(libc::ESRCH) {
        GroupPresence::Absent
    } else {
        GroupPresence::Unconfirmed
    }
}

/// Non-delivering group-presence query.
///
/// Only `ESRCH` proves absence. A zero result means some member, or a group that
/// reused the number, still exists; `EPERM` or any other errno is unknown. This
/// runs only after the exact direct child has been affirmatively reaped and it
/// never delivers a signal to the cached group number.
#[cfg(unix)]
fn group_presence(pgid: u32) -> GroupPresence {
    let Ok(raw) = libc::pid_t::try_from(pgid) else {
        return GroupPresence::Unconfirmed;
    };
    // SAFETY: signal 0 only performs an existence/permission check.
    let result = unsafe { libc::kill(-raw, 0) };
    let errno = if result == 0 {
        None
    } else {
        std::io::Error::last_os_error().raw_os_error()
    };
    classify_group_query(result, errno)
}

#[cfg(not(unix))]
fn group_presence(_pgid: u32) -> GroupPresence {
    GroupPresence::Unconfirmed
}

#[cfg(unix)]
fn classify_wait_probe(result: libc::c_int, errno: Option<i32>) -> bool {
    result != 0 && errno == Some(libc::ECHILD)
}

/// Preflight for the kernel-backed cleanup proof.
///
/// `waitid` on a pid that is not our child must report `ECHILD` (not `ENOSYS`
/// or a seccomp `EPERM`), and signal 0 to ourselves must be permitted. A host
/// that fails either check has untrustworthy syscall semantics for this
/// contract and is rejected before any child exists.
#[cfg(unix)]
fn kernel_cleanup_supported() -> bool {
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    let result = unsafe {
        libc::waitid(
            libc::P_PID,
            std::process::id() as libc::id_t,
            &mut info,
            libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
        )
    };
    let errno = if result == 0 {
        None
    } else {
        std::io::Error::last_os_error().raw_os_error()
    };
    if !classify_wait_probe(result, errno) {
        return false;
    }
    // SAFETY: signal 0 performs an existence/permission check only.
    unsafe { libc::kill(std::process::id() as libc::pid_t, 0) == 0 }
}

#[cfg(not(unix))]
fn kernel_cleanup_supported() -> bool {
    false
}

/// One creation attempt that either produced an owned child, hit an OS error,
/// or was vetoed by the caller's final launch precondition.
enum ChildSpawnError {
    Io,
    Veto(AcpLaunchVeto),
}

impl OwnedChild {
    fn spawn(
        launch: &AcpDelegationLaunch,
        precondition: Option<Box<dyn FnOnce() -> Result<(), AcpLaunchVeto> + Send>>,
    ) -> Result<Self, ChildSpawnError> {
        let mut command = Command::new(launch.command());
        command
            .args(launch.arguments())
            .current_dir(launch.cwd())
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true);
        command.env_clear();
        for key in ["HOME", "PATH", "LANG", "LC_ALL", "TZ"] {
            if let Some(value) = std::env::var_os(key) {
                command.env(key, value);
            }
        }
        if std::env::var_os("PATH").is_none() {
            command.env("PATH", "/usr/local/bin:/usr/bin:/bin");
        }
        #[cfg(unix)]
        command.process_group(0);
        // The caller's last synchronous observation happens here: after every
        // preparation step and immediately before the one process creation.
        if let Some(precondition) = precondition {
            precondition().map_err(ChildSpawnError::Veto)?;
        }
        let child = command.spawn().map_err(|_| ChildSpawnError::Io)?;
        let pid = child.id().ok_or(ChildSpawnError::Io)?;
        Ok(Self {
            child,
            pid,
            reaped: false,
            exit_status: None,
            group_signal_sent: false,
            forced: false,
        })
    }

    fn pid(&self) -> u32 {
        self.pid
    }

    fn take_pipes(&mut self) -> io::Result<(ChildStdin, ChildStdout)> {
        let stdin = self
            .child
            .stdin
            .take()
            .ok_or_else(|| io::Error::other("harness stdin unavailable"))?;
        let stdout = self
            .child
            .stdout
            .take()
            .ok_or_else(|| io::Error::other("harness stdout unavailable"))?;
        Ok((stdin, stdout))
    }

    /// Terminate the owned process group while the direct leader still pins its
    /// identity, then reap that exact child and prove the original group absent.
    ///
    /// Every group signal is delivered before the reap. While the leader is our
    /// unreaped child its pid names the group we created; after reaping the
    /// kernel may reuse the number, so this method never signals the cached
    /// group again. Absence is confirmed only by `ESRCH` on a non-delivering
    /// signal-0 query taken after the affirmative exact reap. A lagging member,
    /// an unconfirmed query or a failed reap keeps cleanup unconfirmed, so the
    /// supervisor retains its capacity and retries instead of claiming success.
    async fn terminate(&mut self, deadline: Instant) -> AcpCleanupReport {
        if !self.reaped {
            // Give a harness that closed stdio a short window to exit on its
            // own. The leader stays unreaped throughout.
            let natural_deadline = (Instant::now() + Duration::from_millis(300)).min(deadline);
            loop {
                match observe_leader(self.pid) {
                    LeaderObservation::Exited => break,
                    LeaderObservation::Running => {
                        if Instant::now() >= natural_deadline {
                            break;
                        }
                        sleep(Duration::from_millis(10)).await;
                    }
                    LeaderObservation::Gone | LeaderObservation::Unknown => {
                        return AcpCleanupReport {
                            direct_child_reaped: false,
                            exit_status: self.exit_status,
                            group_signal_sent: self.group_signal_sent,
                            forced: self.forced,
                            group_clear: false,
                            cleanup_confirmed: false,
                        };
                    }
                }
            }

            // Escalate only while the exact child is still pinned. TERM gets a
            // full grace: while the leader is a waitable zombie the kernel
            // retains the group, so signal 0 cannot distinguish a lingering
            // member from the zombie itself. Waiting the grace is therefore the
            // only way not to force-kill a member that is already exiting.
            if matches!(
                observe_leader(self.pid),
                LeaderObservation::Running | LeaderObservation::Exited
            ) {
                self.group_signal_sent |= signal_group(self.pid, libc::SIGTERM);
                let term_deadline = (Instant::now() + Duration::from_secs(1)).min(deadline);
                loop {
                    match observe_leader(self.pid) {
                        LeaderObservation::Gone | LeaderObservation::Unknown => break,
                        LeaderObservation::Running | LeaderObservation::Exited => {
                            if Instant::now() >= term_deadline {
                                break;
                            }
                            sleep(Duration::from_millis(10)).await;
                        }
                    }
                }
            }

            // A member that ignored TERM can only be reached while the leader
            // is still unreaped. After the reap the numeric group is never
            // signalled again; a lagging member therefore keeps the supervisor
            // occupied instead of being mistaken for absent.
            if matches!(
                observe_leader(self.pid),
                LeaderObservation::Running | LeaderObservation::Exited
            ) {
                self.forced = true;
                self.group_signal_sent |= signal_group(self.pid, libc::SIGKILL);
            }

            let reap_deadline = deadline;
            loop {
                match self.child.try_wait() {
                    Ok(Some(status)) => {
                        self.reaped = true;
                        self.exit_status = Some(status);
                        break;
                    }
                    Ok(None) => {
                        if Instant::now() >= reap_deadline {
                            break;
                        }
                        sleep(Duration::from_millis(5)).await;
                    }
                    Err(_) => break,
                }
            }
        }

        // Only an affirmative exact reap can anchor the negative proof: while a
        // zombie existed the kernel retained the group, so ESRCH after the reap
        // means the original group really is empty.
        let group_clear = self.reaped && group_presence(self.pid) == GroupPresence::Absent;
        AcpCleanupReport {
            direct_child_reaped: self.reaped,
            exit_status: self.exit_status,
            group_signal_sent: self.group_signal_sent,
            forced: self.forced,
            group_clear,
            cleanup_confirmed: self.reaped && group_clear,
        }
    }
}

impl Drop for OwnedChild {
    fn drop(&mut self) {
        if self.reaped {
            return;
        }
        // Cancellation cannot await. The leader is still unreaped here, so the
        // cached pid still names the group this client created; this is the
        // last safe point to signal it. After a reap, Drop never signals.
        if matches!(
            observe_leader(self.pid),
            LeaderObservation::Running | LeaderObservation::Exited
        ) {
            signal_group(self.pid, libc::SIGKILL);
        }
        let _ = self.child.start_kill();
    }
}

#[cfg(unix)]
fn signal_group(pid: u32, signal: libc::c_int) -> bool {
    let Ok(raw) = libc::pid_t::try_from(pid) else {
        return false;
    };
    // SAFETY: caller only invokes this while the leader is still our unreaped
    // child, so the negative pid still names the group created for it. Signal 0
    // is used separately after reaping and never delivers anything.
    unsafe { libc::kill(-raw, signal) == 0 }
}

#[cfg(not(unix))]
fn signal_group(_pid: u32, _signal: libc::c_int) -> bool {
    false
}

/// Kernel-backed group-presence proof and prompt-arbitration unit tests.
///
/// These are pure state/byte checks plus one benign owned `/bin/sh` fixture that
/// records the kernel contract the cleanup proof depends on. No gateway service,
/// network or real account is involved.
#[cfg(all(test, unix))]
mod cleanup_proof_tests {
    use super::{GroupPresence, classify_group_query, classify_wait_probe};
    use std::io;
    use std::time::{Duration, Instant};

    #[test]
    fn group_query_is_absent_only_on_esrch() {
        assert_eq!(classify_group_query(0, None), GroupPresence::Present);
        assert_eq!(
            classify_group_query(-1, Some(libc::ESRCH)),
            GroupPresence::Absent
        );
        assert_eq!(
            classify_group_query(-1, Some(libc::EPERM)),
            GroupPresence::Unconfirmed
        );
        assert_eq!(
            classify_group_query(-1, Some(libc::EINVAL)),
            GroupPresence::Unconfirmed
        );
        assert_eq!(classify_group_query(-1, None), GroupPresence::Unconfirmed);
    }

    #[test]
    fn wait_probe_requires_echild() {
        assert!(classify_wait_probe(-1, Some(libc::ECHILD)));
        assert!(!classify_wait_probe(-1, Some(libc::ENOSYS)));
        assert!(!classify_wait_probe(-1, Some(libc::EPERM)));
        assert!(!classify_wait_probe(-1, None));
        assert!(!classify_wait_probe(0, None));
    }

    /// The cleanup proof relies on this kernel contract: an owned single-member
    /// group remains while its exited leader is still waitable with WNOWAIT, and
    /// only the exact reap frees the group number, after which signal 0 reports
    /// ESRCH. This records the operating assumption on the host running the
    /// suite; it does not by itself qualify production cleanup.
    #[test]
    fn kernel_retains_owned_group_until_exact_reap() {
        use std::os::unix::process::CommandExt;
        use std::process::Command;

        let mut child = Command::new("/bin/sh")
            .arg("-c")
            .arg("exit 0")
            .process_group(0)
            .spawn()
            .expect("spawn benign owned fixture");
        let pid = child.id();
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
            let result = unsafe {
                libc::waitid(
                    libc::P_PID,
                    pid as libc::id_t,
                    &mut info,
                    libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
                )
            };
            assert_eq!(result, 0, "waitid(WNOWAIT) succeeds for our child");
            // SAFETY: the kernel filled `info` for this exited child.
            if unsafe { info.si_pid() } != 0 {
                break;
            }
            assert!(Instant::now() < deadline, "benign fixture did not exit");
            std::thread::sleep(Duration::from_millis(10));
        }

        // Presence here only means the kernel still retains the owned group
        // because its zombie leader is waitable; it is not evidence of a live
        // member.
        let present = unsafe { libc::kill(-(pid as libc::pid_t), 0) };
        assert_eq!(
            present, 0,
            "the kernel retains the owned group while the leader is waitable"
        );

        let status = child.wait().expect("exact direct reap");
        assert!(status.success());

        let absent = unsafe { libc::kill(-(pid as libc::pid_t), 0) };
        assert_eq!(absent, -1);
        assert_eq!(
            io::Error::last_os_error().raw_os_error(),
            Some(libc::ESRCH),
            "after the exact reap the original group is gone"
        );
    }
}

#[cfg(test)]
mod prompt_arbitration_tests {
    use super::test_writer::{FAIL, GateState, GateWriter, PENDING, WRITE};
    use super::{
        CLEANUP_BUDGET, CancelAction, PROTOCOL_DRAIN_BUDGET, PromptWire, Shared, write_prompt_frame,
    };
    use agent_client_protocol::RawJsonRpcId;
    use std::future::Future;
    use std::task::Context;
    use std::time::Duration;

    const PROMPT_LINE: &str = concat!(
        "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"session/prompt\",",
        "\"params\":{\"sessionId\":\"fixture-session\",\"prompt\":[]}}"
    );

    fn prompt_id() -> RawJsonRpcId {
        RawJsonRpcId::Number(7)
    }

    fn noop_context() -> Context<'static> {
        Context::from_waker(futures_util::task::noop_waker_ref())
    }

    #[test]
    fn stop_before_first_byte_discards_without_any_cancel() {
        let shared = Shared::default();
        let id = prompt_id();
        shared.begin_prompt("fixture-session", id.clone());
        assert!(
            !shared.take_expected(&id),
            "an Armed prompt has no reply yet"
        );
        assert_eq!(
            shared.request_prompt_cancel(&id),
            CancelAction::Deferred,
            "the actor records the stop before the writer runs"
        );
    }

    #[tokio::test]
    async fn complete_frame_yields_exactly_one_cancel() {
        let (_shutdown, shutdown_rx) = tokio::sync::watch::channel(false);
        let shared = Shared::new(
            shutdown_rx,
            tokio::time::Instant::now() + Duration::from_secs(30),
        );
        let id = prompt_id();
        shared.begin_prompt("fixture-session", id.clone());
        let state = GateState::new(WRITE, usize::MAX);
        let mut writer = GateWriter::new(state.clone());
        let (result, wire) = write_prompt_frame(&mut writer, PROMPT_LINE, &id, &shared).await;
        assert!(result.is_ok());
        assert_eq!(wire, PromptWire::Written);
        assert_eq!(shared.prompt_wire(), Some(PromptWire::Written));

        // Trip the recorded stop after the complete frame but before the
        // writer's completion transition: the frame then owes one cancel.
        _shutdown.send(true).expect("trip recorded stop");
        assert!(
            shared.complete_prompt_write(&id),
            "a complete frame with a pending stop owes one cancel"
        );
        assert_eq!(
            shared.request_prompt_cancel(&id),
            CancelAction::Deferred,
            "the writer owns the cancel until its line is written"
        );
        assert_eq!(
            shared.begin_cancel_write(&id).as_deref(),
            Some("fixture-session")
        );
        assert_eq!(
            shared.begin_cancel_write(&id),
            None,
            "the intentional cancel is written at most once"
        );
        shared.finish_cancel_write(&id);
        assert_eq!(shared.request_prompt_cancel(&id), CancelAction::None);
    }

    #[tokio::test]
    async fn complete_frame_then_cancel_claims_one_send_now() {
        let shared = Shared::default();
        let id = prompt_id();
        shared.begin_prompt("fixture-session", id.clone());
        let state = GateState::new(WRITE, usize::MAX);
        let mut writer = GateWriter::new(state);
        let (result, wire) = write_prompt_frame(&mut writer, PROMPT_LINE, &id, &shared).await;
        assert!(result.is_ok());
        assert_eq!(wire, PromptWire::Written);
        assert!(!shared.complete_prompt_write(&id));
        assert_eq!(shared.request_prompt_cancel(&id), CancelAction::SendNow);
        assert_eq!(
            shared.request_prompt_cancel(&id),
            CancelAction::Deferred,
            "once claimed, the pending line is the writer's to finish"
        );
        assert!(shared.begin_cancel_write(&id).is_some());
        assert_eq!(shared.begin_cancel_write(&id), None);
        shared.finish_cancel_write(&id);
        assert_eq!(shared.request_prompt_cancel(&id), CancelAction::None);
    }

    #[tokio::test]
    async fn matching_response_wins_over_later_cancel() {
        let shared = Shared::default();
        let id = prompt_id();
        shared.begin_prompt("fixture-session", id.clone());
        let state = GateState::new(WRITE, usize::MAX);
        let mut writer = GateWriter::new(state);
        let (result, wire) = write_prompt_frame(&mut writer, PROMPT_LINE, &id, &shared).await;
        assert!(result.is_ok());
        assert_eq!(wire, PromptWire::Written);
        assert!(
            shared.take_expected(&id),
            "the ingress claims the response only after a complete frame"
        );
        assert!(shared.is_reserved_prompt_id(&id));
        assert_eq!(
            shared.request_prompt_cancel(&id),
            CancelAction::None,
            "a claimed response forbids a late session/cancel"
        );
        assert_eq!(shared.begin_cancel_write(&id), None);
        assert_eq!(shared.prompt_wire(), Some(PromptWire::Written));
    }

    #[test]
    fn sdk_failure_before_the_writer_discards_the_armed_prompt() {
        let shared = Shared::default();
        let id = prompt_id();
        shared.begin_prompt("fixture-session", id.clone());
        shared.abandon_unwritten_prompt(&id);
        assert_eq!(shared.prompt_wire(), Some(PromptWire::Discarded));
        assert_eq!(shared.request_prompt_cancel(&id), CancelAction::None);
    }

    /// Boundary 1: a park on the first poll confirms no byte, so a stop that
    /// lands while the pipe is not writable must leave the frame revocable and
    /// produce zero bytes and zero cancels on the next poll.
    #[test]
    fn parked_before_first_byte_rediscards_stop_with_zero_writes_and_no_cancel() {
        let shared = Shared::default();
        let id = prompt_id();
        shared.begin_prompt("fixture-session", id.clone());
        let state = GateState::new(PENDING, usize::MAX);
        let mut writer = GateWriter::new(state.clone());
        let mut pump = Box::pin(write_prompt_frame(&mut writer, PROMPT_LINE, &id, &shared));
        let mut cx = noop_context();

        // First poll parks on the pipe without accepting a byte.
        assert!(pump.as_mut().poll(&mut cx).is_pending());
        assert_eq!(state.calls(), 1, "one non-blocking probe, no delivery");
        assert!(state.bytes().is_empty(), "a Pending write confirms no byte");
        assert_eq!(shared.prompt_wire(), Some(PromptWire::Pending));

        // Stop recorded while parked, then the pipe becomes writable: the
        // re-poll must re-arbitrate before the first byte and write nothing.
        state.set_mode(WRITE);
        assert_eq!(shared.request_prompt_cancel(&id), CancelAction::Deferred);
        let outcome = pump.as_mut().poll(&mut cx);
        assert!(outcome.is_ready(), "the parked writer is woken and settles");
        drop(pump);

        assert!(
            state.bytes().is_empty(),
            "zero bytes: the stop won before the first positive return"
        );
        assert_eq!(
            state.calls(),
            1,
            "the stop poll re-arbitrates instead of writing again"
        );
        assert_eq!(shared.prompt_wire(), Some(PromptWire::Discarded));
        assert_eq!(shared.request_prompt_cancel(&id), CancelAction::None);
        assert_eq!(shared.begin_cancel_write(&id), None);
        assert!(!shared.take_expected(&id));
    }

    /// Boundary 1 with a real positive return: a stop after a partial frame may
    /// only mark the prompt possibly executed. It must not append the rest of
    /// the frame or emit a cancel notification.
    #[test]
    fn partial_frame_stop_marks_possible_execution_and_never_appends() {
        let shared = Shared::default();
        let id = prompt_id();
        shared.begin_prompt("fixture-session", id.clone());
        let state = GateState::new(WRITE, 10);
        let mut writer = GateWriter::new(state.clone());
        let mut pump = Box::pin(write_prompt_frame(&mut writer, PROMPT_LINE, &id, &shared));
        let mut cx = noop_context();

        assert!(pump.as_mut().poll(&mut cx).is_pending());
        assert_eq!(state.calls(), 1);
        let prefix = state.bytes();
        assert_eq!(
            prefix.len(),
            10,
            "only the accepted prefix reaches the wire"
        );
        assert_eq!(prefix.as_slice(), &PROMPT_LINE.as_bytes()[..10]);
        assert_eq!(shared.prompt_wire(), Some(PromptWire::Pending));

        assert_eq!(
            shared.request_prompt_cancel(&id),
            CancelAction::Deferred,
            "a positive prefix is not yet a complete frame"
        );
        assert!(
            pump.as_mut().poll(&mut cx).is_ready(),
            "the stop settles the parked writer"
        );
        drop(pump);

        assert_eq!(
            state.bytes(),
            prefix,
            "no byte is appended to the half frame"
        );
        assert_eq!(state.calls(), 1, "no further write is attempted");
        assert_eq!(shared.prompt_wire(), Some(PromptWire::Partial));
        assert_eq!(shared.request_prompt_cancel(&id), CancelAction::None);
        assert_eq!(shared.begin_cancel_write(&id), None);
        assert!(
            !shared.take_expected(&id),
            "a partial frame can never claim the response"
        );
    }

    /// Boundary 3: the write-side Pending path with a deadline-only stop. The
    /// re-poll discards without bytes, and the cleanup window is anchored at
    /// the first stop so the cancel drain and TERM keep separate slices.
    #[test]
    fn deadline_only_park_discards_and_keeps_one_cleanup_deadline() {
        let (_shutdown, shutdown_rx) = tokio::sync::watch::channel(false);
        let shared = Shared::new(
            shutdown_rx,
            tokio::time::Instant::now() + Duration::from_millis(40),
        );
        let id = prompt_id();
        shared.begin_prompt("fixture-session", id.clone());
        let state = GateState::new(PENDING, usize::MAX);
        let mut writer = GateWriter::new(state.clone());
        let mut pump = Box::pin(write_prompt_frame(&mut writer, PROMPT_LINE, &id, &shared));
        let mut cx = noop_context();
        assert!(pump.as_mut().poll(&mut cx).is_pending());
        assert_eq!(state.calls(), 1);

        // The absolute run deadline trips; the actor anchors cleanup there.
        std::thread::sleep(Duration::from_millis(60));
        let started = shared.mark_cleanup_start();
        assert_eq!(
            shared.mark_cleanup_start(),
            started,
            "a later stop cannot extend the cleanup window"
        );
        assert_eq!(
            shared.cancel_drain_deadline(),
            started + PROTOCOL_DRAIN_BUDGET
        );
        assert_eq!(shared.cleanup_deadline(), started + CLEANUP_BUDGET);
        assert!(
            PROTOCOL_DRAIN_BUDGET <= Duration::from_millis(500),
            "cancel IO stays inside the existing drain slice"
        );

        assert!(
            pump.as_mut().poll(&mut cx).is_ready(),
            "the deadline wakes and settles the parked writer"
        );
        drop(pump);
        assert!(
            state.bytes().is_empty(),
            "a deadline-only stop sends nothing"
        );
        assert_eq!(state.calls(), 1);
        assert_eq!(shared.prompt_wire(), Some(PromptWire::Discarded));
        assert_eq!(shared.request_prompt_cancel(&id), CancelAction::None);
        assert_eq!(shared.begin_cancel_write(&id), None);
    }

    /// Boundary 1: a zero-byte return never counts as a delivery.
    #[tokio::test]
    async fn zero_byte_write_sends_nothing() {
        let shared = Shared::default();
        let id = prompt_id();
        shared.begin_prompt("fixture-session", id.clone());
        let state = GateState::new(FAIL, usize::MAX);
        let mut writer = GateWriter::new(state.clone());
        let (result, wire) = write_prompt_frame(&mut writer, PROMPT_LINE, &id, &shared).await;
        assert!(result.is_err());
        assert_eq!(wire, PromptWire::Failed);
        assert!(state.bytes().is_empty());
        assert_eq!(shared.prompt_wire(), Some(PromptWire::Failed));
        assert_eq!(shared.request_prompt_cancel(&id), CancelAction::None);
        assert_eq!(shared.begin_cancel_write(&id), None);
    }
}

/// Controllable non-blocking sink used by the writer tests.
///
/// `PENDING` mimics a full pipe and confirms no byte; `WRITE` accepts up to a
/// byte limit in order and then parks; `FAIL` returns a broken pipe. Call
/// counters and the accepted byte prefix are shared so a test can inspect them
/// while the future still borrows the writer.
#[cfg(test)]
mod test_writer {
    use std::io;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::task::{Context, Poll};

    pub const PENDING: u8 = 0;
    pub const WRITE: u8 = 1;
    pub const FAIL: u8 = 2;

    pub struct GateState {
        mode: AtomicU8,
        allow: AtomicUsize,
        written: Mutex<Vec<u8>>,
        calls: AtomicUsize,
    }

    impl GateState {
        pub fn new(mode: u8, allow: usize) -> Arc<Self> {
            Arc::new(Self {
                mode: AtomicU8::new(mode),
                allow: AtomicUsize::new(allow),
                written: Mutex::new(Vec::new()),
                calls: AtomicUsize::new(0),
            })
        }

        pub fn set_mode(&self, mode: u8) {
            self.mode.store(mode, Ordering::Release);
        }

        pub fn calls(&self) -> usize {
            self.calls.load(Ordering::Acquire)
        }

        pub fn bytes(&self) -> Vec<u8> {
            self.written.lock().unwrap().clone()
        }
    }

    pub struct GateWriter {
        state: Arc<GateState>,
    }

    impl GateWriter {
        pub fn new(state: Arc<GateState>) -> Self {
            Self { state }
        }
    }

    impl tokio::io::AsyncWrite for GateWriter {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.state.calls.fetch_add(1, Ordering::AcqRel);
            match self.state.mode.load(Ordering::Acquire) {
                PENDING => Poll::Pending,
                FAIL => Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe))),
                _ => {
                    let mut written = self.state.written.lock().unwrap();
                    let remaining = self
                        .state
                        .allow
                        .load(Ordering::Acquire)
                        .saturating_sub(written.len());
                    if remaining == 0 {
                        return Poll::Pending;
                    }
                    let take = remaining.min(buf.len());
                    written.extend_from_slice(&buf[..take]);
                    Poll::Ready(Ok(take))
                }
            }
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }
}

#[cfg(test)]
mod writer_outcome_tests {
    use super::test_writer::{FAIL, GateState, GateWriter, WRITE};
    use super::{
        CancelAction, OutgoingFrame, PromptWire, Shared, session_cancel_frame, write_prompt_frame,
    };
    use agent_client_protocol::RawJsonRpcId;
    use std::future::Future;
    use std::task::Context;

    const LINE: &str = r#"{"jsonrpc":"2.0","id":7,"method":"session/prompt","params":{}}"#;

    fn armed_shared() -> (Shared, RawJsonRpcId) {
        let shared = Shared::default();
        let id = RawJsonRpcId::Number(7);
        shared.begin_prompt("fixture-session", id.clone());
        (shared, id)
    }

    #[tokio::test]
    async fn complete_line_is_reported_written() {
        let (shared, id) = armed_shared();
        let state = GateState::new(WRITE, usize::MAX);
        let mut writer = GateWriter::new(state.clone());
        let (result, wire) = write_prompt_frame(&mut writer, LINE, &id, &shared).await;
        assert!(result.is_ok());
        assert_eq!(wire, PromptWire::Written);
        let bytes = state.bytes();
        assert_eq!(bytes.as_slice(), format!("{LINE}\n").as_bytes());
        let text = String::from_utf8(bytes).expect("utf8 frame");
        assert_eq!(
            text.matches("\"method\":\"session/prompt\"").count(),
            1,
            "exactly one request is on the wire"
        );
        assert_eq!(text.matches('\n').count(), 1, "one delimiter, at the end");
        assert!(text.ends_with('\n'));
    }

    #[tokio::test]
    async fn failure_before_any_byte_is_not_a_delivery() {
        let (shared, id) = armed_shared();
        let state = GateState::new(FAIL, usize::MAX);
        let mut writer = GateWriter::new(state.clone());
        let (result, wire) = write_prompt_frame(&mut writer, LINE, &id, &shared).await;
        assert!(result.is_err());
        assert_eq!(wire, PromptWire::Failed);
        assert!(state.bytes().is_empty());
        assert_eq!(shared.prompt_wire(), Some(PromptWire::Failed));
    }

    #[tokio::test]
    async fn truncated_line_is_reported_partial() {
        let (shared, id) = armed_shared();
        let state = GateState::new(WRITE, 5);
        let mut writer = GateWriter::new(state.clone());
        let mut pump = Box::pin(write_prompt_frame(&mut writer, LINE, &id, &shared));
        let mut cx = Context::from_waker(futures_util::task::noop_waker_ref());
        assert!(pump.as_mut().poll(&mut cx).is_pending());
        assert_eq!(state.bytes().as_slice(), &LINE.as_bytes()[..5]);
        assert_eq!(shared.request_prompt_cancel(&id), CancelAction::Deferred);
        assert!(pump.as_mut().poll(&mut cx).is_ready());
        drop(pump);
        assert_eq!(shared.prompt_wire(), Some(PromptWire::Partial));
        assert_eq!(state.bytes().as_slice(), &LINE.as_bytes()[..5]);
    }

    #[test]
    fn session_cancel_frame_is_the_intended_notification() {
        let frame = session_cancel_frame("fixture-session").expect("cancel frame");
        let value: serde_json::Value = serde_json::from_str(&frame).expect("json");
        assert_eq!(value["jsonrpc"], "2.0");
        assert_eq!(value["method"], "session/cancel");
        assert_eq!(value["params"]["sessionId"], "fixture-session");
    }

    #[test]
    fn sdk_cancel_request_is_recognized_for_the_exact_prompt_id() {
        let line = serde_json::to_string(
            &agent_client_protocol::RawJsonRpcMessage::notification(
                "$/cancel_request".to_owned(),
                serde_json::json!({ "requestId": 7 }),
            )
            .expect("notification"),
        )
        .expect("json");
        match OutgoingFrame::parse(&line) {
            OutgoingFrame::SdkCancelRequest(id) => {
                assert_eq!(id, RawJsonRpcId::Number(7));
            }
            _ => panic!("the SDK cancellation must be recognized at the wire"),
        }
    }

    // Keep the deterministic block form referenced so the helper is exercised
    // in a single-poll writer too.
    #[tokio::test]
    async fn single_poll_complete_frame_is_written() {
        let (shared, id) = armed_shared();
        let state = GateState::new(WRITE, usize::MAX);
        let mut writer = GateWriter::new(state.clone());
        let (result, wire) = write_prompt_frame(&mut writer, LINE, &id, &shared).await;
        assert!(result.is_ok());
        assert_eq!(wire, PromptWire::Written);
    }
}

/// Reproduces the reviewed ordering over the real ACP SDK: the outgoing sink
/// parks the prompt frame before its first byte, the caller's `prompt` future
/// is dropped, and the next poll of the connection reaches the transport
/// writer before the actor. The transport becomes writable in that same step,
/// so a writer that only learns about withdrawal from a later actor poll would
/// publish the frame.
#[cfg(test)]
mod sdk_caller_withdrawal_tests {
    use super::{Client, DelegatedAcpClient, Lines, PromptWire, SdkError, Shared, Wire, run_actor};
    use futures_util::{Stream, sink, stream};
    use std::collections::VecDeque;
    use std::future::Future;
    use std::io;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::task::{Context, Poll, Waker};
    use std::time::Duration;
    use tokio::sync::{mpsc, watch};
    use tokio::time::Instant;

    #[derive(Default)]
    struct Loopback {
        inbound: Mutex<VecDeque<String>>,
        inbound_waker: Mutex<Option<Waker>>,
        wire_bytes: Mutex<Vec<u8>>,
        prompt_polls: AtomicUsize,
        prompt_writable: AtomicBool,
    }

    impl Loopback {
        fn record(&self, bytes: &[u8]) {
            self.wire_bytes.lock().unwrap().extend_from_slice(bytes);
        }

        fn respond(&self, method: &str, request: &serde_json::Value) {
            let id = request
                .get("id")
                .cloned()
                .unwrap_or(serde_json::Value::Null);
            let response = match method {
                "initialize" => serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "protocolVersion": 1,
                        "agentCapabilities": {
                            "loadSession": true,
                            "sessionCapabilities": { "resume": {} },
                            "promptCapabilities": {
                                "image": false,
                                "audio": false,
                                "embeddedContext": false
                            }
                        },
                        "agentInfo": { "name": "loopback-agent", "version": "0.1.0" }
                    }
                }),
                "session/new" => serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": { "sessionId": "loopback-session" }
                }),
                _ => return,
            };
            self.inbound.lock().unwrap().push_back(response.to_string());
            if let Some(waker) = self.inbound_waker.lock().unwrap().take() {
                waker.wake();
            }
        }

        fn prompt_polls(&self) -> usize {
            self.prompt_polls.load(Ordering::Acquire)
        }

        fn release_prompt(&self) {
            self.prompt_writable.store(true, Ordering::Release);
        }

        fn wire_text(&self) -> String {
            String::from_utf8_lossy(&self.wire_bytes.lock().unwrap()).into_owned()
        }
    }

    struct LoopbackSink {
        peer: Arc<Loopback>,
    }

    impl tokio::io::AsyncWrite for LoopbackSink {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let request = if buf.first() == Some(&b'{') {
                serde_json::from_slice::<serde_json::Value>(buf).ok()
            } else {
                None
            };
            if let Some(request) = request {
                match request.get("method").and_then(serde_json::Value::as_str) {
                    Some("session/prompt") => {
                        self.peer.prompt_polls.fetch_add(1, Ordering::AcqRel);
                        if !self.peer.prompt_writable.load(Ordering::Acquire) {
                            // The pipe is not writable: no byte is accepted.
                            return Poll::Pending;
                        }
                    }
                    Some(method) => {
                        self.peer.record(buf);
                        self.peer.respond(method, &request);
                        return Poll::Ready(Ok(buf.len()));
                    }
                    None => {}
                }
            }
            self.peer.record(buf);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    fn inbound_stream(peer: Arc<Loopback>) -> impl Stream<Item = io::Result<String>> {
        stream::poll_fn(move |cx| {
            let mut queue = peer.inbound.lock().unwrap();
            if let Some(line) = queue.pop_front() {
                Poll::Ready(Some(Ok(line)))
            } else {
                *peer.inbound_waker.lock().unwrap() = Some(cx.waker().clone());
                Poll::Pending
            }
        })
    }

    fn drive<T>(
        request: &mut Pin<Box<impl Future<Output = T>>>,
        connection: &mut Pin<Box<impl Future<Output = Result<(), SdkError>>>>,
    ) -> T {
        let waker = futures_util::task::noop_waker();
        let mut cx = Context::from_waker(&waker);
        for _ in 0..100_000 {
            if let Poll::Ready(value) = request.as_mut().poll(&mut cx) {
                return value;
            }
            if let Poll::Ready(result) = connection.as_mut().poll(&mut cx) {
                panic!("connection ended while a request was pending: {result:?}");
            }
        }
        panic!("request did not settle");
    }

    #[tokio::test]
    async fn caller_drop_before_first_byte_wins_over_the_sdk_transport_poll() {
        let peer = Arc::new(Loopback::default());
        let deadline = Instant::now() + Duration::from_secs(30);
        let (command_tx, command_rx) = mpsc::channel(1);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let shared = Arc::new(Shared::new(shutdown_tx.subscribe(), deadline));
        let wire = Arc::new(Wire::new(
            Box::new(LoopbackSink { peer: peer.clone() }),
            shared.clone(),
        ));
        let outgoing = sink::unfold(wire.clone(), |wire: Arc<Wire>, line: String| async move {
            wire.write_line(&line).await?;
            Ok::<_, io::Error>(wire)
        });
        let transport = Lines::new(outgoing, inbound_stream(peer.clone()));
        let cwd = std::env::temp_dir();
        let mut connection = Box::pin(Client.v1().name("withdrawal-loopback").connect_with(
            transport,
            {
                let shared = shared.clone();
                let wire = wire.clone();
                async move |connection| {
                    run_actor(
                        connection,
                        command_rx,
                        shared,
                        wire,
                        cwd,
                        deadline,
                        shutdown_rx,
                    )
                    .await
                }
            },
        ));
        let (proof_tx, proof_rx) = watch::channel(None);
        let mut client = DelegatedAcpClient {
            commands: Some(command_tx),
            shutdown: shutdown_tx,
            supervisor: None,
            proof: proof_rx,
            pid: 0,
            deadline,
            active: Arc::new(AtomicUsize::new(0)),
            shared: shared.clone(),
            initialized: false,
            session_id: None,
            prompted: false,
            closed: false,
        };

        let capabilities =
            drive(&mut Box::pin(client.initialize()), &mut connection).expect("initialize");
        assert!(capabilities.resume);
        let session =
            drive(&mut Box::pin(client.new_session()), &mut connection).expect("session/new");
        assert_eq!(session, "loopback-session");

        let mut prompt = Box::pin(client.prompt(&session, "withdraw this turn"));
        let waker = futures_util::task::noop_waker();
        let mut cx = Context::from_waker(&waker);
        assert!(prompt.as_mut().poll(&mut cx).is_pending());
        for _ in 0..10_000 {
            if let Poll::Ready(result) = connection.as_mut().poll(&mut cx) {
                panic!("connection ended before the prompt frame parked: {result:?}");
            }
            if peer.prompt_polls() > 0 {
                break;
            }
        }
        assert_eq!(
            peer.prompt_polls(),
            1,
            "the first byte was probed exactly once and parked"
        );
        assert_eq!(shared.prompt_wire(), Some(PromptWire::Pending));
        assert!(!shared.withdrawn());

        // The caller drops its wait. The guard records withdrawal before the
        // actor is polled; the transport becomes writable in the next poll.
        drop(prompt);
        peer.release_prompt();

        let mut ended = false;
        for _ in 0..10_000 {
            if let Poll::Ready(result) = connection.as_mut().poll(&mut cx) {
                assert!(result.is_ok(), "clean connection end: {result:?}");
                ended = true;
                break;
            }
        }
        assert!(ended, "the connection settled after the withdrawal");

        let text = peer.wire_text();
        assert_eq!(
            peer.prompt_polls(),
            1,
            "the writer re-arbitrated before any second poll_write: {text:?}"
        );
        assert_eq!(
            shared.prompt_wire(),
            Some(PromptWire::Discarded),
            "a parked frame before its first byte is discarded"
        );
        assert!(
            shared.withdrawn(),
            "the caller's drop recorded the withdrawal"
        );
        assert!(
            !text.contains("session/prompt"),
            "zero prompt frames reached the wire: {text:?}"
        );
        assert!(
            !text.contains("session/cancel"),
            "zero intentional cancels reached the wire: {text:?}"
        );
        assert!(
            !text.contains("$/cancel_request"),
            "zero SDK cancellations reached the wire: {text:?}"
        );
        drop(proof_tx);
    }
}

/// The supervisor must start cleanup from the original run deadline even when
/// the SDK connection cannot finish its physical writer drain. No `close` and
/// no shutdown request is used: only the deadline expires.
#[cfg(test)]
mod supervisor_deadline_tests {
    use super::{
        AcpDelegationError, AcpDelegationLaunch, CLEANUP_BUDGET, CLOSE_SCHEDULING_SLACK,
        DelegatedAcpClient,
    };
    use std::ffi::OsString;
    use std::io;
    use std::pin::Pin;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context, Poll};
    use std::time::Duration;
    use tokio::time::{Instant, timeout};

    #[derive(Default)]
    struct ParkState {
        polls: AtomicUsize,
    }

    struct ParkedSink {
        state: Arc<ParkState>,
    }

    impl tokio::io::AsyncWrite for ParkedSink {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.state.polls.fetch_add(1, Ordering::AcqRel);
            // The physical drain never completes.
            Poll::Pending
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[cfg(unix)]
    fn pid_alive(pid: u32) -> bool {
        let Ok(raw) = libc::pid_t::try_from(pid) else {
            return false;
        };
        // SAFETY: signal 0 only probes existence.
        unsafe { libc::kill(raw, 0) == 0 }
    }

    #[tokio::test]
    async fn run_deadline_starts_cleanup_while_the_sdk_drain_is_stuck() {
        let state = Arc::new(ParkState::default());
        let deadline = Instant::now() + Duration::from_millis(400);
        let launch = AcpDelegationLaunch::new(
            "/bin/sh",
            vec![OsString::from("-c"), OsString::from("exec sleep 60")],
            std::env::temp_dir(),
        )
        .expect("valid inert launch");
        let mut client = DelegatedAcpClient::connect_with_stdin(launch, deadline, {
            let state = state.clone();
            move |_stdin| Box::new(ParkedSink { state })
        })
        .await
        .expect("connect");
        let pid = client.pid();
        let observer = client.cleanup_observer();

        let result = timeout(Duration::from_secs(5), client.initialize())
            .await
            .expect("initialize is bounded by the run deadline");
        assert!(
            matches!(
                result,
                Err(AcpDelegationError::DeadlineExceeded) | Err(AcpDelegationError::Closed)
            ),
            "only the run deadline stops initialize: {result:?}"
        );
        assert!(
            state.polls.load(Ordering::Acquire) >= 1,
            "the request reached the inert sink and parked there"
        );

        // Deliberately no close and no request_shutdown.
        let report = timeout(
            CLEANUP_BUDGET + CLOSE_SCHEDULING_SLACK + Duration::from_secs(2),
            observer.clone().wait_for_cleanup(),
        )
        .await
        .expect("supervisor must not wait for the stuck connection drain")
        .expect("supervisor published final cleanup evidence");
        assert!(report.cleanup_confirmed, "{report:?}");
        assert_eq!(observer.active(), 0, "the process slot follows the proof");
        assert!(!pid_alive(pid), "the direct child was reaped");
    }
}

/// End-to-end supervisor path for the actor-exit boundary.
///
/// The ACP SDK separates the foreground closure from the physical transport:
/// after the closure returns it keeps draining until the owned transport
/// finishes. `connect_with`'s future therefore is not a signal that the actor
/// ended. This test performs a normal handshake over the real SDK with a real
/// child harness, withdraws the prompt before it is armed, and never calls
/// `close` or requests shutdown. It requires confirmed cleanup, an exact reap
/// and an empty post-handshake wire well before the far run deadline; the
/// anchor itself is isolated from the connection in the companion test.
#[cfg(test)]
mod sdk_actor_exit_cleanup_tests {
    use super::{
        AcpDelegationLaunch, CLEANUP_BUDGET, CLOSE_SCHEDULING_SLACK, Client, DelegatedAcpClient,
        Lines, SdkError, Shared, Wire, run_actor,
    };
    use futures_util::Sink;
    use std::ffi::OsString;
    use std::fs;
    use std::future::Future;
    use std::io;
    use std::path::PathBuf;
    use std::pin::Pin;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::task::{Context, Poll};
    use std::time::Duration;
    use tokio::io::AsyncWrite;
    use tokio::process::ChildStdout;
    use tokio::time::{Instant, timeout};

    static NEXT_TEST: AtomicUsize = AtomicUsize::new(0);

    /// Compile the deterministic harness the integration tests use, so this
    /// regression also performs a real stdio handshake with a real child.
    mod fixture_build {
        include!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/acp/delegation_build.rs"
        ));
    }

    fn assigned_tmp_root() -> PathBuf {
        std::env::var_os("RUSTSCRIPT_AGENT_TEST_TMP")
            .or_else(|| std::env::var_os("RUSTSCRIPT_AGENT_TEST_TMPDIR"))
            .or_else(|| std::env::var_os("TMPDIR"))
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir)
    }

    struct TestRoot {
        path: PathBuf,
    }

    impl TestRoot {
        fn new(label: &str) -> Self {
            let sequence = NEXT_TEST.fetch_add(1, Ordering::Relaxed);
            let path = assigned_tmp_root().join(format!(
                "acp-actor-exit-{label}-{}-{sequence}",
                std::process::id(),
            ));
            fs::create_dir_all(&path).expect("create isolated actor-exit test root");
            fs::create_dir_all(path.join("work")).expect("create harness cwd");
            Self { path }
        }
    }

    impl Drop for TestRoot {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    /// Private write seam: forwards the handshake bytes to the child, then,
    /// once the test arms it, records every post-handshake byte and parks
    /// `flush`/`shutdown`. The parked physical finish keeps the SDK connection
    /// future alive after the foreground closure returns, which is exactly the
    /// condition the supervisor must not depend on.
    struct GateStdin {
        inner: tokio::process::ChildStdin,
        armed: Arc<AtomicBool>,
        post_handshake_bytes: Arc<AtomicUsize>,
    }

    impl AsyncWrite for GateStdin {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let poll = Pin::new(&mut self.inner).poll_write(cx, buf);
            if let Poll::Ready(Ok(written)) = poll
                && self.armed.load(Ordering::Acquire)
            {
                self.post_handshake_bytes
                    .fetch_add(written, Ordering::AcqRel);
            }
            poll
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            if self.armed.load(Ordering::Acquire) {
                return Poll::Pending;
            }
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            if self.armed.load(Ordering::Acquire) {
                return Poll::Pending;
            }
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    #[cfg(unix)]
    fn pid_alive(pid: u32) -> bool {
        let Ok(raw) = libc::pid_t::try_from(pid) else {
            return false;
        };
        // SAFETY: signal 0 only probes existence.
        unsafe { libc::kill(raw, 0) == 0 }
    }

    #[tokio::test]
    async fn actor_exit_starts_cleanup_without_close_or_shutdown() {
        let root = TestRoot::new("withdraw-before-arm");
        let binary = root.path.join("delegation_agent");
        fixture_build::compile_delegation_agent(&binary);
        let events = root.path.join("events.jsonl");
        let launch = AcpDelegationLaunch::new(
            binary,
            vec![
                OsString::from("--events"),
                events.clone().into_os_string(),
                OsString::from("--mode"),
                OsString::from("normal"),
            ],
            root.path.join("work"),
        )
        .expect("valid fixture launch");

        // A far deadline isolates the actor's notification from the timer
        // fallback: only the notification can end cleanup inside the bound.
        let deadline = Instant::now() + Duration::from_secs(30);
        let armed = Arc::new(AtomicBool::new(false));
        let post_handshake_bytes = Arc::new(AtomicUsize::new(0));
        let mut client = DelegatedAcpClient::connect_with_stdin(launch, deadline, {
            let armed = armed.clone();
            let post_handshake_bytes = post_handshake_bytes.clone();
            move |stdin| {
                Box::new(GateStdin {
                    inner: stdin,
                    armed,
                    post_handshake_bytes,
                })
            }
        })
        .await
        .expect("connect");
        let pid = client.pid();
        let observer = client.cleanup_observer();

        // Normal handshake: both requests are answered by the real fixture.
        client.initialize().await.expect("initialize");
        let session = client.new_session().await.expect("session/new");

        // Stop counting the handshake at this point: any later byte would be a
        // prompt or cancel and a writer-initiated finish must not complete
        // silently. The child keeps stdin and stdout open.
        armed.store(true, Ordering::Release);

        // The prompt command is enqueued, then the caller drops the wait
        // before the actor can arm the frame. The actor's reply channel is
        // already closed when it takes the fast path.
        let mut prompt = Box::pin(client.prompt(&session, "withdraw before arm"));
        let waker = futures_util::task::noop_waker();
        let mut cx = Context::from_waker(&waker);
        assert!(
            prompt.as_mut().poll(&mut cx).is_pending(),
            "the prompt waits for a reply the actor can no longer deliver"
        );
        drop(prompt);

        // Deliberately no `close`, no `request_shutdown` and no shutdown send.
        let report = timeout(
            CLEANUP_BUDGET + CLOSE_SCHEDULING_SLACK + Duration::from_secs(2),
            observer.clone().wait_for_cleanup(),
        )
        .await
        .expect("cleanup completed well before the far run deadline")
        .expect("supervisor published final cleanup evidence");

        let started = client
            .shared
            .cleanup_start()
            .expect("cleanup anchor was published");
        assert!(
            deadline.saturating_duration_since(started) > Duration::from_secs(20),
            "the anchor came from the actor exit, not the run deadline: {started:?}"
        );
        assert!(report.cleanup_confirmed, "{report:?}");
        assert!(report.direct_child_reaped, "{report:?}");
        assert_eq!(observer.active(), 0, "the internal slot went back to zero");
        assert!(!pid_alive(pid), "the direct child was reaped");

        // The withdrawal won before arming: no prompt and no cancel ever
        // reached the wire, and the writer never armed the prompt record.
        assert_eq!(
            post_handshake_bytes.load(Ordering::Acquire),
            0,
            "no byte was written after the handshake"
        );
        assert_eq!(
            client.prompt_wire_state(),
            None,
            "the prompt was never armed on the wire"
        );
        let recorded = fs::read_to_string(&events).unwrap_or_default();
        assert_eq!(recorded.matches("\"initialize\"").count(), 1);
        assert_eq!(recorded.matches("\"session/new\"").count(), 1);
        assert!(
            !recorded.contains("\"session/prompt\""),
            "zero prompt frames reached the harness: {recorded}"
        );
        assert!(
            !recorded.contains("\"session/cancel\""),
            "zero intentional cancels reached the harness: {recorded}"
        );
        assert!(
            !recorded.contains("\"$/cancel_request\""),
            "zero SDK cancellations reached the harness: {recorded}"
        );

        // Keep the handle so no implicit Drop shutdown is sent.
        std::mem::forget(client);
    }

    /// A test-controlled hold at the transport boundary. The sink still writes
    /// through the production [`Wire`], but its close parks once the test arms
    /// it. The SDK's connection future therefore cannot resolve after the actor
    /// returns, which is the window the supervisor must never depend on.
    struct HeldCloseSink<S> {
        inner: Pin<Box<S>>,
        hold: Arc<AtomicBool>,
    }

    impl<S> Sink<String> for HeldCloseSink<S>
    where
        S: Sink<String, Error = io::Error>,
    {
        type Error = io::Error;

        fn poll_ready(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.inner.as_mut().poll_ready(cx)
        }

        fn start_send(mut self: Pin<&mut Self>, item: String) -> io::Result<()> {
            self.inner.as_mut().start_send(item)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.inner.as_mut().poll_flush(cx)
        }

        fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            if self.hold.load(Ordering::Acquire) {
                // The test drops the connection instead of waiting for a wake.
                return Poll::Pending;
            }
            self.inner.as_mut().poll_close(cx)
        }
    }

    /// Read the fixture's real stdout as newline-delimited frames. This minimal
    /// reader is the only piece not shared with production: the point of the
    /// regression is the actor/supervisor boundary, so the test holds the
    /// transport close directly instead of re-deriving the ingress classifier.
    fn child_lines(stdout: ChildStdout) -> impl futures_util::Stream<Item = io::Result<String>> {
        let reader = futures_util::io::BufReader::new(super::ChildIo(stdout));
        futures_util::stream::unfold(reader, |mut reader| async move {
            use futures_util::io::AsyncBufReadExt as _;
            loop {
                let mut line = String::new();
                match reader.read_line(&mut line).await {
                    Ok(0) => return None,
                    Ok(_) => {
                        let trimmed = line.trim_end_matches(['\r', '\n']);
                        if trimmed.is_empty() {
                            continue;
                        }
                        return Some((Ok(trimmed.to_owned()), reader));
                    }
                    Err(error) => return Some((Err(error), reader)),
                }
            }
        })
    }

    /// Poll two manually driven futures, letting the runtime's I/O reactor run
    /// between polls.
    async fn drive<T>(
        request: &mut Pin<Box<impl Future<Output = T>>>,
        connection: &mut Pin<Box<impl Future<Output = Result<(), SdkError>>>>,
    ) -> T {
        let bound = Instant::now() + Duration::from_secs(10);
        loop {
            let waker = futures_util::task::noop_waker();
            let mut cx = Context::from_waker(&waker);
            if let Poll::Ready(value) = request.as_mut().poll(&mut cx) {
                return value;
            }
            if let Poll::Ready(result) = connection.as_mut().poll(&mut cx) {
                panic!("connection ended while a request was pending: {result:?}");
            }
            assert!(Instant::now() < bound, "request did not settle");
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }

    /// The precise invariant: the actor's exit must publish the idempotent
    /// cleanup anchor even while the SDK connection is still pending. Without
    /// it the supervisor has no evidence of the actor's termination and can
    /// only fall back to the run deadline.
    #[tokio::test]
    async fn actor_exit_anchor_is_published_before_the_sdk_connection_resolves() {
        let root = TestRoot::new("anchor-before-connection");
        let binary = root.path.join("delegation_agent");
        fixture_build::compile_delegation_agent(&binary);
        let events = root.path.join("events.jsonl");
        let mut child = tokio::process::Command::new(&binary)
            .arg("--events")
            .arg(&events)
            .arg("--mode")
            .arg("normal")
            .current_dir(root.path.join("work"))
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .expect("spawn fixture");
        let stdin = child.stdin.take().expect("child stdin");
        let stdout = child.stdout.take().expect("child stdout");

        let deadline = Instant::now() + Duration::from_secs(30);
        let (command_tx, command_rx) = tokio::sync::mpsc::channel(1);
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let shared = Arc::new(Shared::new(shutdown_tx.subscribe(), deadline));
        let wire = Arc::new(Wire::new(Box::new(stdin), shared.clone()));
        let hold = Arc::new(AtomicBool::new(false));
        let outgoing =
            futures_util::sink::unfold(wire.clone(), |wire: Arc<Wire>, line: String| async move {
                wire.write_line(&line).await?;
                Ok::<_, io::Error>(wire)
            });
        let transport = Lines::new(
            HeldCloseSink {
                inner: Box::pin(outgoing),
                hold: hold.clone(),
            },
            child_lines(stdout),
        );
        let cwd = root.path.join("work");
        let mut connection = Box::pin(Client.v1().name("actor-exit-anchor").connect_with(
            transport,
            {
                let shared = shared.clone();
                let wire = wire.clone();
                async move |connection| {
                    run_actor(
                        connection,
                        command_rx,
                        shared,
                        wire,
                        cwd,
                        deadline,
                        shutdown_rx,
                    )
                    .await
                }
            },
        ));
        let (proof_tx, proof_rx) = tokio::sync::watch::channel(None);
        let mut client = DelegatedAcpClient {
            commands: Some(command_tx),
            shutdown: shutdown_tx,
            supervisor: None,
            proof: proof_rx,
            pid: child.id().unwrap_or(0),
            deadline,
            active: Arc::new(AtomicUsize::new(0)),
            shared: shared.clone(),
            initialized: false,
            session_id: None,
            prompted: false,
            closed: false,
        };
        drop(proof_tx);
        drop(wire);

        // Normal handshake against the real child.
        let capabilities = drive(&mut Box::pin(client.initialize()), &mut connection)
            .await
            .expect("initialize");
        assert!(capabilities.resume, "fixture advertises resume");
        let session = drive(&mut Box::pin(client.new_session()), &mut connection)
            .await
            .expect("session/new");

        // From here on the SDK transport cannot finish, so connection
        // completion can never stand in for the actor's termination.
        hold.store(true, Ordering::Release);

        let mut prompt = Box::pin(client.prompt(&session, "withdraw before arm"));
        let waker = futures_util::task::noop_waker();
        let mut cx = Context::from_waker(&waker);
        assert!(
            prompt.as_mut().poll(&mut cx).is_pending(),
            "the prompt waits for a reply the actor can no longer deliver"
        );
        drop(prompt);

        let bound = Instant::now() + Duration::from_secs(5);
        let mut observed_pending = false;
        while Instant::now() < bound {
            let mut cx = Context::from_waker(&waker);
            match connection.as_mut().poll(&mut cx) {
                Poll::Ready(result) => {
                    panic!("the held transport close must keep the connection pending: {result:?}")
                }
                Poll::Pending => observed_pending = true,
            }
            if shared.cleanup_start().is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        assert!(observed_pending, "the connection was observed pending");
        assert!(
            shared.cleanup_start().is_some(),
            "the actor's exit must publish the cleanup anchor before the SDK connection resolves"
        );
        assert_eq!(
            client.prompt_wire_state(),
            None,
            "the withdrawn prompt was never armed on the wire"
        );
        let recorded = fs::read_to_string(&events).unwrap_or_default();
        assert!(
            !recorded.contains("\"session/prompt\"") && !recorded.contains("\"session/cancel\""),
            "zero prompt or cancel frames reached the harness: {recorded}"
        );

        // Keep the raw harness alive until the assertions are done, then let
        // the runtime close the pipes and reap the child.
        std::mem::forget(client);
        drop(connection);
        let _ = timeout(Duration::from_secs(2), child.wait()).await;
    }
}
