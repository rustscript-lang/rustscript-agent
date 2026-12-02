//! Standalone RSS tool executor for the provider-free MCP tool server.
//!
//! The executor compiles the existing bundled `rss/tools/dispatch_entry.rss`
//! closed bundle once, freezes the admitted six-tool registry identity once,
//! and binds the same capability lifecycle, filesystem, process, and artifact
//! primitives used by the gateway run path. It validates every tool name,
//! profile admission, argument schema, and call identity before RSS dispatch,
//! then returns only the canonical [`ToolResult`] carried by the existing
//! dispatch envelope.
//!
//! This module deliberately does not depend on `AgentService`, provider
//! adapters, auth configuration, the provider loop, or `rss/agent/main.rss`.
//! The tool dispatch program never imports a provider call; the executor's
//! frozen runners are constructed provider-disabled, so a reachable
//! `agent::provider_call` returns a typed `provider_disabled` envelope instead
//! of instantiating the RSS provider adapter or loading credentials. A
//! server-scoped executor has no durable effect journal, so it never claims
//! cross-restart replay: duplicate call IDs within one executor lifetime are
//! rejected instead.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, TryLockError};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use uuid::Uuid;

use super::ToolProfile;
use crate::capabilities::vm_io::{
    ConfinedFsLimits, ConfinedFsRoot, MAX_COMPONENT_BYTES, MAX_ENUM_ENTRIES, MAX_READ_BYTES,
    MAX_WRITE_BYTES,
};
use crate::capabilities::{
    ApprovalGate, ArtifactCapability, ArtifactLimits, CallCancellationSource,
    CallCancellationState, CallReceipt, CallTerminalDecision, CallTerminalRequest,
    CapabilityLifecycle, CapabilityOwner, CapabilityRisk, DurableStarted, DurableToolLifecycle,
    FilesystemCapability, FilesystemLimits, LifecycleClock, LifecycleError, LifecycleLimits,
    PrepareMetadata, ProcessCapability, ProcessCleanupProof, ProcessLimits, ProcessTableLimits,
    PublishedTokenPolicy, SystemClock, UuidIssuer, positive_duration_ms,
};
use crate::config::{
    DEFAULT_TOOL_OUTPUT_BYTES, FileToolConfig, MAX_TOOL_OUTPUT_BYTES, ProcessToolConfig,
};
use crate::domain::{json_to_vm_value, vm_value_to_json};
use crate::registry::ToolRegistrySnapshot;
#[cfg(any(test, feature = "workspace-io-fault"))]
use crate::runtime::CommitObserver;
use crate::runtime::{
    AgentConfig, AgentHostBridges, AgentRunner, RunCancellation, RunDeliveryError, RunEventSink,
    rss_runner::ProviderMode,
};
use crate::tool_result::ToolResult;
use rustscript_vm::Value as VmValue;

/// Maximum UTF-8 bytes accepted for an explicit MCP call identity.
pub const MAX_CALL_ID_BYTES: usize = 128;

/// Minimum output cap that can carry a minimal committed effect receipt.
///
/// Measured canonical success receipts at the minimal shape are: `write_file`
/// 166 bytes, `patch` 257 bytes, foreground `terminal` 360 bytes (status,
/// exit, cursor and EOF fields), background `terminal` 164 bytes.
///
/// The compact RSS terminal receipt keeps the outcome, error code/message
/// (48/96 JSON-encoded bytes), terminal status/exit/signal, and one canonical
/// 36-byte artifact ID. Including escaping, that shape is at most 346 bytes.
/// 512 admits both this fallback and the measured success receipts. Smaller
/// coding caps are rejected before a tool can publish.
pub const MIN_EFFECT_TOOL_OUTPUT_BYTES: usize = 512;

/// Minimum output cap for the read-only profile.
///
/// Measured canonical read receipts are 106 bytes for a short file and 200
/// bytes for the compact large-output artifact summary. 256 bytes is the
/// smallest power-of-two bound that admits both without forcing a truncation
/// of the short-result path. This profile cannot dispatch process tools.
pub const MIN_READ_ONLY_TOOL_OUTPUT_BYTES: usize = 256;

/// Default executor lifetime. A server-scoped process is intentionally
/// bounded; it never outlives this deadline.
pub const DEFAULT_SERVER_LIFETIME: Duration = Duration::from_secs(60 * 60);

/// Hard upper bound for one executor lifetime, matching the process-tool
/// timeout ceiling that every admitted execute tool must respect.
pub const MAX_EXECUTOR_LIFETIME: Duration = crate::config::MAX_PROCESS_TOOL_TIMEOUT;

/// Hard bound on retained call identities and admitted calls per executor.
pub const MAX_EXECUTOR_TOOL_CALLS: u64 = crate::config::RunLimits::MAX_TOOL_CALLS;

/// Hard bound on cancellation intents recorded for call identities that have
/// not reached admission yet. Reaching it closes admission instead of
/// forgetting an intent, so a cancelled call can never execute later.
const MAX_PRE_ADMISSION_CANCELLATIONS: usize = MAX_EXECUTOR_TOOL_CALLS as usize;

/// Test-only observer invoked before a call reaches admission.
#[cfg(any(test, feature = "workspace-io-fault"))]
type PreAdmissionObserver = Arc<dyn Fn(&str) + Send + Sync>;

/// Test-only observer invoked while the admission lock is held, before the
/// cancellation intent and request-scoped source are consulted.
#[cfg(any(test, feature = "workspace-io-fault"))]
type AdmissionObserver = Arc<dyn Fn(&str) + Send + Sync>;

/// Request-scoped cancellation source observed atomically at admission.
///
/// The server binds this to the transport request token. `admit_call` checks it
/// under the admission lock, so a cancellation that races a queued worker is
/// linearized: either the intent/token is visible before the identity is
/// burned, or the admitted call is registered before the cancellation can take
/// the admission lock and is signalled through the call registry instead.
#[derive(Clone)]
pub struct AdmissionCancellation(Arc<dyn Fn() -> bool + Send + Sync>);

impl AdmissionCancellation {
    /// Wraps a request-scoped cancellation source.
    pub fn new(source: impl Fn() -> bool + Send + Sync + 'static) -> Self {
        Self(Arc::new(source))
    }

    /// True when the owning request has already been cancelled.
    pub fn is_cancelled(&self) -> bool {
        (self.0)()
    }
}

impl std::fmt::Debug for AdmissionCancellation {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AdmissionCancellation")
            .field("cancelled", &self.is_cancelled())
            .finish()
    }
}

/// Default bound for one tool dispatch.
pub const DEFAULT_CALL_TIMEOUT: Duration = Duration::from_secs(60 * 60);

/// Default number of tool calls admitted over one executor lifetime.
pub const DEFAULT_MAX_TOOL_CALLS: u64 = 10_000;

const MAX_ERROR_BYTES: usize = 512;
const MCP_PROFILE_LABEL: &str = "mcp";
const MCP_SESSION_DEFAULT: &str = "stdio";
const MCP_RUN_LABEL: &str = "tools";

/// Typed executor configuration. `workspace_root` is canonicalized and
/// validated before any capability is constructed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct McpToolExecutorConfig {
    pub workspace_root: PathBuf,
    /// Tool exposure profile. Defaults to the coding profile.
    pub profile: ToolProfile,
    /// Stable session label used for capability ownership. Defaults to
    /// `stdio`; an MCP server may set it to the transport session identity.
    pub session_id: String,
    /// Tool calls admitted over the whole executor lifetime.
    pub max_tool_calls: u64,
    /// Canonical model-visible output budget. Must be positive and within the
    /// existing project ceiling; capability budgets are aligned to this value.
    pub max_output_bytes: usize,
    /// Bound for one tool dispatch.
    pub call_timeout: Duration,
    /// Bound for the whole executor lifetime.
    pub server_lifetime: Duration,
    /// Maximum retained process records in the executor table.
    pub max_processes: usize,
    /// Maximum retained process records for this executor's owner.
    pub max_processes_per_owner: usize,
    /// One shared shutdown/drop cleanup deadline for owned children.
    pub process_cleanup_timeout: Duration,
    /// Linux-only: the packaged server may `std::process::exit`, so children
    /// are launched through the pre-exec gate that cannot run tool code before
    /// its pid is recorded. Test and in-process executors leave this off.
    pub exec_gate: bool,
    /// Test-only VM epoch check interval override.
    #[cfg(any(test, feature = "workspace-io-fault"))]
    #[doc(hidden)]
    pub epoch_check_interval_for_test: Option<u32>,
}

impl McpToolExecutorConfig {
    /// Returns the default coding profile rooted at `workspace_root`.
    pub fn new(workspace_root: impl Into<PathBuf>) -> Self {
        let workspace_root = workspace_root.into();
        let process_defaults = ProcessToolConfig::for_workspace(workspace_root.clone());
        Self {
            workspace_root,
            profile: ToolProfile::Coding,
            session_id: MCP_SESSION_DEFAULT.to_string(),
            max_tool_calls: DEFAULT_MAX_TOOL_CALLS,
            max_output_bytes: DEFAULT_TOOL_OUTPUT_BYTES,
            call_timeout: DEFAULT_CALL_TIMEOUT,
            server_lifetime: DEFAULT_SERVER_LIFETIME,
            max_processes: process_defaults.max_processes,
            max_processes_per_owner: process_defaults.max_processes_per_owner,
            process_cleanup_timeout: process_defaults.cleanup_timeout,
            exec_gate: false,
            #[cfg(any(test, feature = "workspace-io-fault"))]
            epoch_check_interval_for_test: None,
        }
    }

    pub fn with_profile(mut self, profile: ToolProfile) -> Self {
        self.profile = profile;
        self
    }

    pub fn with_session_id(mut self, session_id: impl Into<String>) -> Self {
        self.session_id = session_id.into();
        self
    }

    pub fn with_max_tool_calls(mut self, max_tool_calls: u64) -> Self {
        self.max_tool_calls = max_tool_calls;
        self
    }

    pub fn with_max_output_bytes(mut self, max_output_bytes: usize) -> Self {
        self.max_output_bytes = max_output_bytes;
        self
    }

    pub fn with_call_timeout(mut self, call_timeout: Duration) -> Self {
        self.call_timeout = call_timeout;
        self
    }

    pub fn with_server_lifetime(mut self, server_lifetime: Duration) -> Self {
        self.server_lifetime = server_lifetime;
        self
    }

    pub fn with_max_processes(mut self, max_processes: usize) -> Self {
        self.max_processes = max_processes;
        self
    }

    pub fn with_max_processes_per_owner(mut self, max_processes_per_owner: usize) -> Self {
        self.max_processes_per_owner = max_processes_per_owner;
        self
    }

    pub fn with_process_cleanup_timeout(mut self, process_cleanup_timeout: Duration) -> Self {
        self.process_cleanup_timeout = process_cleanup_timeout;
        self
    }

    /// Linux-only: launch children through the pre-exec gate.
    ///
    /// The packaged `tools serve` path enables this because its hard exit
    /// cannot join a worker parked between the OS spawn and the pid record.
    #[doc(hidden)]
    pub fn with_exec_gate(mut self) -> Self {
        self.exec_gate = true;
        self
    }

    /// Test-only: make VM cancellation observation deterministic.
    #[doc(hidden)]
    #[cfg(any(test, feature = "workspace-io-fault"))]
    pub fn with_epoch_check_interval_for_test(mut self, interval: u32) -> Self {
        self.epoch_check_interval_for_test = Some(interval);
        self
    }
}

/// Typed construction and execution failure of the standalone executor.
///
/// Tool-level failures are not errors here: they are returned as canonical
/// [`ToolResult`] values with `ok == false` and the existing error code.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum McpToolExecutorError {
    /// Configuration or workspace validation failed before any effect.
    InvalidConfig { message: String },
    /// The bundled registry could not be admitted.
    RegistryUnavailable { message: String },
    /// The bundled dispatch entry could not be compiled.
    DispatchUnavailable { message: String },
    /// A capability primitive could not be constructed.
    CapabilityUnavailable { code: String, message: String },
    /// The executor was shut down.
    Closed,
    /// The tool name is not part of the admitted registry.
    UnknownTool { name: String },
    /// The tool exists but the selected profile does not admit it.
    DisabledTool { name: String, risk_class: String },
    /// Arguments do not match the admitted descriptor schema.
    InvalidArguments { message: String },
    /// An explicit call identity is empty, too long, or contains controls.
    InvalidCallId { message: String },
    /// The same call identity was already used in this executor lifetime.
    DuplicateCallId { call_id: String },
    /// The call was cancelled before it reached admission. No prepare,
    /// dispatch, or effect can follow.
    Cancelled { call_id: String },
    /// The hard lifetime admission quota is exhausted.
    CallQuotaExhausted { limit: u64 },
    /// The executor lifetime deadline elapsed.
    LifetimeElapsed,
    /// The RSS dispatch failed before producing a canonical result.
    DispatchFailed { message: String },
    /// The dispatch envelope did not carry a valid canonical tool result.
    InvalidDispatchOutput { message: String },
    /// The host refused the guest commit because a publisher still owns the
    /// call. The call is retained with the native ledger disposition; the
    /// refusal bytes are never the caller's terminal result.
    Retained { call_id: String },
}

impl McpToolExecutorError {
    /// Stable machine-readable code for later MCP protocol error mapping.
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidConfig { .. } => "invalid_config",
            Self::RegistryUnavailable { .. } => "registry_unavailable",
            Self::DispatchUnavailable { .. } => "dispatch_unavailable",
            Self::CapabilityUnavailable { .. } => "capability_unavailable",
            Self::Closed => "executor_closed",
            Self::UnknownTool { .. } => "unknown_tool",
            Self::DisabledTool { .. } => "disabled_tool",
            Self::InvalidArguments { .. } => "invalid_arguments",
            Self::InvalidCallId { .. } => "invalid_call_id",
            Self::DuplicateCallId { .. } => "duplicate_call_id",
            Self::Cancelled { .. } => "cancelled",
            Self::CallQuotaExhausted { .. } => "call_quota_exhausted",
            Self::LifetimeElapsed => "lifetime_elapsed",
            Self::DispatchFailed { .. } => "dispatch_failed",
            Self::InvalidDispatchOutput { .. } => "invalid_dispatch_output",
            Self::Retained { .. } => "retained",
        }
    }
}

impl std::fmt::Display for McpToolExecutorError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidConfig { message } => {
                write!(formatter, "invalid executor configuration: {message}")
            }
            Self::RegistryUnavailable { message } => {
                write!(formatter, "tool registry is unavailable: {message}")
            }
            Self::DispatchUnavailable { message } => {
                write!(formatter, "tool dispatch is unavailable: {message}")
            }
            Self::CapabilityUnavailable { code, message } => {
                write!(formatter, "capability is unavailable ({code}): {message}")
            }
            Self::Closed => formatter.write_str("tool executor is closed"),
            Self::UnknownTool { name } => write!(formatter, "unknown tool: {name}"),
            Self::DisabledTool { name, risk_class } => {
                write!(
                    formatter,
                    "tool {name} ({risk_class}) is disabled by this profile"
                )
            }
            Self::InvalidArguments { message } => {
                write!(formatter, "invalid tool arguments: {message}")
            }
            Self::InvalidCallId { message } => write!(formatter, "invalid tool call id: {message}"),
            Self::DuplicateCallId { call_id } => {
                write!(formatter, "duplicate tool call id: {call_id}")
            }
            Self::Cancelled { call_id } => {
                write!(
                    formatter,
                    "tool call {call_id} was cancelled before admission"
                )
            }
            Self::CallQuotaExhausted { limit } => {
                write!(
                    formatter,
                    "tool call admission quota exhausted (limit {limit})"
                )
            }
            Self::LifetimeElapsed => formatter.write_str("tool executor lifetime elapsed"),
            Self::DispatchFailed { message } => {
                write!(formatter, "tool dispatch failed: {message}")
            }
            Self::InvalidDispatchOutput { message } => {
                write!(formatter, "tool dispatch output is invalid: {message}")
            }
            Self::Retained { call_id } => {
                write!(
                    formatter,
                    "tool call {call_id} is retained until its in-flight publisher settles"
                )
            }
        }
    }
}

impl std::error::Error for McpToolExecutorError {}

struct DiscardSink;

impl RunEventSink for DiscardSink {
    fn deliver(&mut self, _value: VmValue) -> Result<(), RunDeliveryError> {
        Ok(())
    }
}

/// In-memory, server-lifetime durable lifecycle.
///
/// The MCP tool process owns no effect journal and no cross-restart replay.
/// Each call still passes through the existing prepare/started/commit
/// validation; committed canonical results are retained in memory for the
/// lifetime of the executor so the owner can read the exact payload back after
/// the guest committed but before the VM returned.
#[derive(Default)]
struct InMemoryDurableLifecycle {
    committed: Mutex<HashMap<String, Value>>,
    /// Every acknowledged `commit_result`. Test diagnostic only: a call must
    /// write exactly one durable receipt even when several settlements race.
    commits: AtomicUsize,
    /// Every acknowledged `prepare_parent` (the durable prepare boundary).
    /// Test diagnostic only: a cancelled call must not reach prepare at all,
    /// which a commit counter cannot prove.
    prepares: AtomicUsize,
    /// Test-only one-shot commit rejection at the real durable boundary.
    #[cfg(any(test, feature = "workspace-io-fault"))]
    fail_next_commit: AtomicBool,
}

impl InMemoryDurableLifecycle {
    fn new() -> Self {
        Self::default()
    }

    fn commit_count(&self) -> usize {
        self.commits.load(Ordering::SeqCst)
    }

    fn prepare_count(&self) -> usize {
        self.prepares.load(Ordering::SeqCst)
    }

    #[cfg(any(test, feature = "workspace-io-fault"))]
    fn fail_next_commit(&self) {
        self.fail_next_commit.store(true, Ordering::SeqCst);
    }
}

impl DurableToolLifecycle for InMemoryDurableLifecycle {
    fn assert_active_run(&self, _run_id: &str) -> Result<(), LifecycleError> {
        Ok(())
    }

    fn prepare_parent(
        &self,
        _run_id: &str,
        _call_id: &str,
        _tool_name: &str,
    ) -> Result<(), LifecycleError> {
        self.prepares.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    fn replay_result(
        &self,
        _run_id: &str,
        call_id: &str,
        _tool_name: &str,
    ) -> Result<Option<Value>, LifecycleError> {
        Ok(self
            .committed
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(call_id)
            .cloned())
    }

    fn commit_started(&self, _record: &DurableStarted) -> Result<(), LifecycleError> {
        Ok(())
    }

    fn commit_result(&self, call_id: &str, result: &Value) -> Result<Value, LifecycleError> {
        #[cfg(any(test, feature = "workspace-io-fault"))]
        if self.fail_next_commit.swap(false, Ordering::SeqCst) {
            return Err(LifecycleError::ResultCommitFailed(
                "injected durable commit failure".to_string(),
            ));
        }
        self.commits.fetch_add(1, Ordering::SeqCst);
        self.committed
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(call_id.to_string(), result.clone());
        Ok(result.clone())
    }

    fn interrupt(&self, _call_id: &str) -> Result<(), LifecycleError> {
        Ok(())
    }
}

/// One admitted call's authoritative RSS control root.
struct CallState {
    cancellation: RunCancellation,
    /// The transport request's cancellation source, retained from admission.
    ///
    /// Retaining it makes the publication fence observe the request token
    /// itself: a cancellation that lands after admission's last check but
    /// before the handler receives its select branch is already visible to
    /// [`CallRegistry::call_state`], so no prepare or publication can slip
    /// through in that window.
    request_cancellation: Option<AdmissionCancellation>,
    /// Exact retry the guard retained when settlement could not close the
    /// call. Keeping the call registered (and this disposition with it) is
    /// what makes the executor shutdown retry the same token instead of
    /// orphaning it.
    retained_receipt: Mutex<Option<RetryDisposition>>,
}

/// Disposition the shutdown retry must present for one retained call.
#[derive(Clone)]
enum RetryDisposition {
    /// Reuse the exact receipt a retained decision returned.
    Receipt(Box<CallReceipt>),
    /// Settlement produced no decided receipt (it errored or retained before
    /// binding one); the retry re-derives the authoritative receipt.
    Derived,
}

/// Active admitted calls, keyed by the exact bounded call identity.
struct CallRegistry {
    entries: Mutex<HashMap<String, Arc<CallState>>>,
    /// The terminal transport latch, installed once by the server.
    ///
    /// The publication fence reads it directly, so a call that was admitted
    /// but is not (or not yet) cancel-requested still refuses to prepare once
    /// protocol input became terminal.
    gate: OnceLock<Arc<AtomicBool>>,
}

impl CallRegistry {
    fn new() -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
            gate: OnceLock::new(),
        }
    }

    /// Installs the terminal input latch read by the publication fence.
    fn set_gate(&self, gate: Arc<AtomicBool>) {
        let _ = self.gate.set(gate);
    }

    fn gate_latched(&self) -> bool {
        self.gate
            .get()
            .is_some_and(|gate| gate.load(Ordering::SeqCst))
    }

    /// A snapshot of every registered call, used by the overflow latch to
    /// cancel exactly the calls that were registered before it.
    fn snapshot(&self) -> Vec<(String, Arc<CallState>)> {
        self.entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .iter()
            .map(|(call_id, state)| (call_id.clone(), Arc::clone(state)))
            .collect()
    }

    fn insert(&self, call_id: String, state: Arc<CallState>) {
        self.entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(call_id, state);
    }

    fn remove(&self, call_id: &str) {
        self.entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(call_id);
    }

    /// Records the retry a retained settlement must present. Returns false
    /// when the call is no longer registered (another owner finished it).
    fn retain_settlement(&self, call_id: &str, retry: RetryDisposition) -> bool {
        let state = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(call_id)
            .cloned();
        match state {
            Some(state) => {
                *state
                    .retained_receipt
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(retry);
                true
            }
            None => false,
        }
    }

    /// Calls that still own a retained settlement retry.
    fn retained_settlements(&self) -> Vec<(String, RetryDisposition)> {
        let entries: Vec<(String, Arc<CallState>)> = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .iter()
            .map(|(call_id, state)| (call_id.clone(), Arc::clone(state)))
            .collect();
        entries
            .into_iter()
            .filter_map(|(call_id, state)| {
                state
                    .retained_receipt
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .clone()
                    .map(|retry| (call_id, retry))
            })
            .collect()
    }

    /// Registered calls, whether their guard is still running or their
    /// settlement was retained. Zero is required before a close may report
    /// clean.
    fn registered_count(&self) -> usize {
        self.entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len()
    }

    fn cancel(&self, call_id: &str) -> bool {
        let state = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(call_id)
            .cloned();
        match state {
            Some(state) => {
                state
                    .cancellation
                    .request(crate::CancellationReason::Requested);
                true
            }
            None => false,
        }
    }

    /// Whether the call's epoch watcher really advanced the VM epoch.
    #[cfg(any(test, feature = "workspace-io-fault"))]
    fn epoch_advanced(&self, call_id: &str) -> Option<bool> {
        self.entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(call_id)
            .map(|state| state.cancellation.epoch_advanced())
    }

    fn cancel_all(&self) {
        let states: Vec<Arc<CallState>> = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .values()
            .cloned()
            .collect();
        for state in states {
            state
                .cancellation
                .request(crate::CancellationReason::Requested);
        }
    }
}

impl CallCancellationSource for CallRegistry {
    fn call_state(&self, call_id: &str) -> CallCancellationState {
        // Terminal protocol input is a cancellation source of its own. It is
        // read here, at the publication fence, so a call whose cancellation
        // request has not reached the registry yet cannot prepare or publish
        // after the reader queue overflowed.
        if self.gate_latched() {
            return CallCancellationState::Cancelled;
        }
        let state = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(call_id)
            .cloned();
        match state {
            Some(state) if state.cancellation.requested().is_some() => {
                if state.cancellation.requested() == Some(crate::CancellationReason::Deadline) {
                    CallCancellationState::DeadlineElapsed
                } else {
                    CallCancellationState::Cancelled
                }
            }
            // The request token is a second, independent source. The handler
            // may not have reached `cancel_call` yet, so the publication fence
            // must read the token retained at admission directly.
            Some(state)
                if state
                    .request_cancellation
                    .as_ref()
                    .is_some_and(AdmissionCancellation::is_cancelled) =>
            {
                CallCancellationState::Cancelled
            }
            Some(state) if state.cancellation.deadline_passed() => {
                CallCancellationState::DeadlineElapsed
            }
            _ => CallCancellationState::Active,
        }
    }
}

/// Executor-wide shutdown flag consumed by the lifecycle cancellation check.
struct ExecutorShutdownFlag(AtomicBool);

impl crate::capabilities::CancellationFlag for ExecutorShutdownFlag {
    fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

#[derive(Default)]
struct AdmissionState {
    ids: HashSet<String>,
    admitted: u64,
    /// Identities burned by a cancellation instead of an admission. They are
    /// charged to the same lifetime quota as `admitted`, so sequential
    /// cancel-then-call cycles cannot grow `ids` past the advertised bound.
    retained_identities: u64,
    closed: bool,
    /// Cancellations recorded for call identities that have not reached
    /// admission. `admit_call` consumes the entry under this same lock and
    /// refuses before any prepare or effect, so a worker that starts after a
    /// cancelled handler observed cancellation cannot run the call.
    ///
    /// An accepted intent is never erased by a failed attempt: a later valid
    /// attempt with the same explicit identity must still be refused. It is
    /// only consumed by admission (or counted as burned when it refuses the
    /// call); reaching the ledger bound closes admission instead of dropping
    /// one.
    pre_admission_cancels: HashSet<String>,
}

struct AdmittedCall {
    call_id: String,
    state: Arc<CallState>,
}

/// Unregisters the call and settles its lifecycle token on every exit path,
/// including `?`/panic unwinding after admission.
///
/// Every path calls [`CapabilityLifecycle::settle_call_terminal`]: the guard
/// either reuses the terminal decision `execute_tool` already took, or takes
/// the one decision here when unwinding never reached it. A retained decision
/// keeps the call registered with the exact disposition the decision returned
/// so shutdown retries the same call instead of orphaning a token.
struct ActiveCallGuard<'a> {
    executor: &'a McpToolExecutor,
    call_id: String,
    receipt: Option<CallReceipt>,
    /// Set when `execute_tool` already took the call-wide terminal decision.
    settled: bool,
    retained: usize,
}

impl Drop for ActiveCallGuard<'_> {
    fn drop(&mut self) {
        if !self.settled {
            // The synthetic candidate is part of the decision request, so the
            // terminal function binds it to the ledger snapshot under the same
            // critical section that reads it. A publisher that finishes after
            // this decision can therefore only make the disposition stale,
            // never inherit freshly published ledger bytes.
            let fallback = json!(ToolResult::failure(
                "internal_error",
                "tool call ended without a canonical result",
            ));
            let settlement = match self.receipt.as_ref() {
                Some(receipt) => self
                    .executor
                    .lifecycle
                    .settle_call_terminal(&self.call_id, CallTerminalRequest::Prepared(receipt)),
                None => self
                    .executor
                    .lifecycle
                    .settle_call_terminal(&self.call_id, CallTerminalRequest::Synthetic(&fallback)),
            };
            match settlement {
                Ok(settlement) => {
                    self.retained = settlement.retained;
                    if let Some(receipt) = settlement.result {
                        self.receipt = Some(receipt);
                    }
                }
                Err(_) => {
                    // The decision owns the reopened token. Keep this call
                    // registered under an explicit retry disposition so
                    // shutdown retries it instead of dropping ownership.
                    self.retained = self.retained.max(1);
                }
            }
        }
        if self.retained == 0 {
            self.executor.calls.remove(&self.call_id);
            return;
        }
        let retry = match self.receipt.clone() {
            Some(receipt) => RetryDisposition::Receipt(Box::new(receipt)),
            None => RetryDisposition::Derived,
        };
        self.executor.calls.retain_settlement(&self.call_id, retry);
    }
}

fn shared_registry_snapshot() -> Result<&'static ToolRegistrySnapshot, String> {
    static SNAPSHOT: OnceLock<Result<ToolRegistrySnapshot, String>> = OnceLock::new();
    SNAPSHOT
        .get_or_init(|| {
            crate::runtime::rss_runner::bundled_tool_registry()
                .map(|registry| registry.snapshot())
                .map_err(|error| bounded(&error, MAX_ERROR_BYTES))
        })
        .as_ref()
        .map_err(Clone::clone)
}

fn shared_dispatch_runner() -> Result<&'static AgentRunner, String> {
    static RUNNER: OnceLock<Result<AgentRunner, String>> = OnceLock::new();
    RUNNER
        .get_or_init(|| {
            AgentRunner::from_bundled_provider_disabled(
                "rss/tools/dispatch_entry.rss",
                "run",
                AgentConfig::default(),
            )
            .map_err(|error| bounded(&error.to_string(), MAX_ERROR_BYTES))
        })
        .as_ref()
        .map_err(Clone::clone)
}

/// Acquires `mutex` without waiting beyond `cutoff`.
///
/// Poisoned guards are recovered: teardown state is authoritative even after a
/// panicking owner. `None` means the absolute cutoff elapsed first.
fn lock_until<'a, T>(mutex: &'a Mutex<T>, cutoff: Instant) -> Option<MutexGuard<'a, T>> {
    loop {
        match mutex.try_lock() {
            Ok(guard) => return Some(guard),
            Err(TryLockError::Poisoned(poisoned)) => return Some(poisoned.into_inner()),
            Err(TryLockError::WouldBlock) => {
                let now = Instant::now();
                if now >= cutoff {
                    return None;
                }
                std::thread::sleep(
                    Duration::from_millis(1).min(cutoff.saturating_duration_since(now)),
                );
            }
        }
    }
}

/// Executor-wide shutdown state shared with the lifetime watchdog. The
/// watchdog holds only a `Weak` reference, so it can never keep the executor
/// alive and dropping/shutting down can always stop and join it.
struct ShutdownCore {
    closed: AtomicBool,
    shutdown_flag: Arc<ExecutorShutdownFlag>,
    admission: Mutex<AdmissionState>,
    calls: Arc<CallRegistry>,
    processes: Option<Arc<ProcessCapability>>,
    /// The settlement owner retried by shutdown for retained calls.
    lifecycle: Arc<CapabilityLifecycle>,
    cleanup_timeout: Duration,
    cleanup_proof: Mutex<Option<ProcessCleanupProof>>,
    /// Serializes concurrent teardowns so every attempt observes one complete
    /// process-table proof instead of interleaving with another.
    teardown: Mutex<()>,
    /// Absolute teardown cutoff fixed by the first shutdown. Lock acquisition,
    /// every retry, the destructor, the reaper and the stdin writer all share
    /// this one instant instead of starting a fresh grace period.
    cutoff: Mutex<Option<Instant>>,
    /// Terminal transport latch, when this executor serves an MCP transport.
    ///
    /// Admission reads it under the admission lock: a worker that was queued
    /// before the protocol input became terminal is refused even if it starts
    /// before the watchdog's teardown closes admission. It is set once at
    /// assembly and never replaced.
    admission_gate: OnceLock<Arc<AtomicBool>>,
    /// Test-only seam immediately before a proof candidate takes the proof
    /// gate, so a test can pause a contender that already sampled ownership.
    #[cfg(any(test, feature = "workspace-io-fault"))]
    proof_observer: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
}

/// Outcome of the retained-settlement pass that runs inside a teardown.
struct RetainedSettlement {
    /// Calls that still own a token (running guard or retained receipt).
    remaining_calls: usize,
    /// A retained receipt's retry reached a durable owner conflict.
    failed: bool,
}

impl ShutdownCore {
    /// Runs one bounded teardown and returns its typed proof.
    ///
    /// The latest outcome is cached for diagnostics. Every attempt retries the
    /// settlement of a retained call under this teardown's ownership before the
    /// cleanup outcome is published, so a retained token is never orphaned.
    fn shutdown(&self) -> ProcessCleanupProof {
        self.closed.store(true, Ordering::SeqCst);
        self.shutdown_flag.0.store(true, Ordering::SeqCst);
        // The clock starts before the teardown mutex: waiting for a concurrent
        // owner is part of the same cleanup budget, and every retry (including
        // the destructor's) reuses the first absolute cutoff rather than
        // starting a fresh grace period.
        let cutoff = {
            let mut stored = self
                .cutoff
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            *stored.get_or_insert_with(|| {
                Instant::now()
                    .checked_add(self.cleanup_timeout)
                    .unwrap_or_else(Instant::now)
            })
        };
        // Hand one absolute cutoff to the process table and every retained
        // participant before the teardown mutex is acquired. A lock timeout, a
        // closing reaper, an interrupted stdin writer, a token settlement and a
        // spawn converted while closing all share this same deadline instead of
        // starting a fresh ordinary grace after the lock or after cancel_all.
        if let Some(processes) = &self.processes {
            processes.begin_shutdown_with(cutoff);
        }
        let Some(_teardown) = lock_until(&self.teardown, cutoff) else {
            let proof = ProcessCleanupProof::TimedOut {
                // A contender that could not acquire the teardown gate still
                // observes the ownership it leaves behind. Registered calls
                // include running guards and retained receipts; omitting them
                // would let this attempt publish a lower count than the owner
                // it failed to join.
                retained: self.retained_records() + self.calls.registered_count(),
            };
            // The returned value and the published proof are the same merged
            // decision. A contender that lost the gate to an owner which then
            // proved Clean must observe that Clean, not its own stale timeout.
            return self.record_proof(proof);
        };
        {
            let mut admission = self
                .admission
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            admission.closed = true;
            // A worker that has not reached admission will observe `closed`
            // before prepare; the recorded intents are no longer needed.
            admission.pre_admission_cancels.clear();
        }
        self.calls.cancel_all();
        let process_proof =
            self.processes
                .as_ref()
                .map_or(ProcessCleanupProof::Clean, |processes| {
                    if self
                        .cleanup_proof
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .as_ref()
                        .is_some_and(ProcessCleanupProof::is_clean)
                        && processes.table_len() == 0
                        && processes.active_stdin_workers() == 0
                    {
                        ProcessCleanupProof::Clean
                    } else {
                        processes.shutdown_all_within(cutoff)
                    }
                });
        let proof = self.finish_with_retained_settlements(process_proof);
        self.record_proof(proof)
    }

    /// Retries every retained settlement under this teardown's single owner,
    /// then combines the process proof with the settlement ownership that is
    /// still live. A call whose guard is still running also keeps the close
    /// non-clean: its token has not been settled yet.
    fn finish_with_retained_settlements(&self, proof: ProcessCleanupProof) -> ProcessCleanupProof {
        let settlement = self.retry_retained_settlements();
        let extra = settlement.remaining_calls;
        match proof {
            ProcessCleanupProof::Failed { retained, code } => ProcessCleanupProof::Failed {
                retained: retained.saturating_add(extra),
                code,
            },
            ProcessCleanupProof::TimedOut { retained } => ProcessCleanupProof::TimedOut {
                retained: retained.saturating_add(extra),
            },
            ProcessCleanupProof::Clean if settlement.failed => ProcessCleanupProof::Failed {
                retained: extra,
                code: "settlement_failed".to_string(),
            },
            ProcessCleanupProof::Clean if extra > 0 => {
                ProcessCleanupProof::TimedOut { retained: extra }
            }
            ProcessCleanupProof::Clean => ProcessCleanupProof::Clean,
        }
    }

    /// One bounded settlement retry for every call that retained a receipt,
    /// followed by the live registered count. A successful retry unregisters
    /// the call; a still-retained or conflicting settlement keeps it owned.
    fn retry_retained_settlements(&self) -> RetainedSettlement {
        let mut failed = false;
        for (call_id, retry) in self.calls.retained_settlements() {
            match self.settle_retained_call(&call_id, &retry) {
                Ok(true) => self.calls.remove(&call_id),
                Ok(false) => {}
                Err(_) => failed = true,
            }
        }
        RetainedSettlement {
            remaining_calls: self.calls.registered_count(),
            failed,
        }
    }

    /// The bounded terminal-disposition attempt for one retained call.
    ///
    /// A receipt disposition is retried first because it is the only payload
    /// the caller observed. If a publisher advanced the ledger past that
    /// snapshot, the same call-wide terminal function is asked once more with
    /// a live derivation. A call retained without a decided receipt is
    /// re-derived directly. A call whose publisher never produced an effect
    /// has nothing to derive: that second decision interrupts its open tokens
    /// so the retained call reaches an explicit indeterminate terminal state
    /// instead of being retried forever. Settlement is idempotent once a call
    /// committed, so no attempt can write a second durable result.
    fn settle_retained_call(
        &self,
        call_id: &str,
        retry: &RetryDisposition,
    ) -> Result<bool, LifecycleError> {
        if let RetryDisposition::Receipt(receipt) = retry {
            let retried = self
                .lifecycle
                .settle_call_terminal(call_id, CallTerminalRequest::Prepared(receipt))?;
            if retried.retained == 0 {
                return Ok(true);
            }
        }
        let fresh = self
            .lifecycle
            .settle_call_terminal(call_id, CallTerminalRequest::Derived)?;
        Ok(fresh.retained == 0)
    }

    /// Records the latest combined teardown outcome under the one proof gate.
    ///
    /// Teardown ownership can grow after an earlier clean pass (a call guard
    /// may still settle a token), and a contender that lost the teardown lock
    /// still observed registered calls. A `TimedOut` candidate's retained
    /// count is re-sampled here, under the proof gate itself, so a contender
    /// that paused between observation and publication cannot overwrite a
    /// proven `Clean` with a stale nonzero count. A proven `Clean` otherwise
    /// survives every pending observation.
    fn record_proof(&self, proof: ProcessCleanupProof) -> ProcessCleanupProof {
        #[cfg(any(test, feature = "workspace-io-fault"))]
        let observer = self
            .proof_observer
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        #[cfg(any(test, feature = "workspace-io-fault"))]
        if let Some(observer) = observer {
            observer();
        }
        let mut stored = self
            .cleanup_proof
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let proof = match proof {
            ProcessCleanupProof::TimedOut { .. } => ProcessCleanupProof::TimedOut {
                retained: self.retained_records() + self.calls.registered_count(),
            },
            other => other,
        };
        let merged = match stored.take() {
            None => proof,
            Some(previous) => merge_cleanup_proofs(previous, proof),
        };
        *stored = Some(merged.clone());
        merged
    }

    fn retained_records(&self) -> usize {
        self.processes
            .as_ref()
            .map_or(0, |p| p.table_len() + p.active_stdin_workers())
    }

    /// Last typed teardown outcome, if a teardown already ran.
    fn cleanup_outcome(&self) -> Option<ProcessCleanupProof> {
        self.cleanup_proof
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }
}

/// Conservative merge of two teardown proofs observed under different
/// ownership. Failure outranks every other result, retained counts combine by
/// maximum, and Clean survives unless the candidate observed retained work.
fn merge_cleanup_proofs(
    previous: ProcessCleanupProof,
    candidate: ProcessCleanupProof,
) -> ProcessCleanupProof {
    match (previous, candidate) {
        (
            ProcessCleanupProof::Failed { retained: a, code },
            ProcessCleanupProof::Failed { retained: b, .. },
        ) => ProcessCleanupProof::Failed {
            retained: a.max(b),
            code,
        },
        (ProcessCleanupProof::Failed { retained, code }, other) => ProcessCleanupProof::Failed {
            retained: retained.max(retained_of(&other)),
            code,
        },
        (other, ProcessCleanupProof::Failed { retained, code }) => ProcessCleanupProof::Failed {
            retained: retained_of(&other).max(retained),
            code,
        },
        (ProcessCleanupProof::Clean, ProcessCleanupProof::Clean) => ProcessCleanupProof::Clean,
        // A proven Clean is terminal: a later pending observation sampled its
        // retained state before it owned the proof gate and must not replace
        // evidence that the whole teardown already completed.
        (ProcessCleanupProof::Clean, ProcessCleanupProof::TimedOut { .. }) => {
            ProcessCleanupProof::Clean
        }
        (ProcessCleanupProof::TimedOut { .. }, ProcessCleanupProof::Clean) => {
            // A later owner proved the whole cleanup; that is stronger than
            // the earlier pending observation.
            ProcessCleanupProof::Clean
        }
        (
            ProcessCleanupProof::TimedOut { retained: a },
            ProcessCleanupProof::TimedOut { retained: b },
        ) => ProcessCleanupProof::TimedOut { retained: a.max(b) },
    }
}

fn retained_of(proof: &ProcessCleanupProof) -> usize {
    match proof {
        ProcessCleanupProof::Clean => 0,
        ProcessCleanupProof::TimedOut { retained }
        | ProcessCleanupProof::Failed { retained, .. } => *retained,
    }
}

/// One bounded lifetime watchdog. It owns no executor state: the worker holds
/// only a `Weak<ShutdownCore>` and a stop condvar, so the destructor or an
/// explicit shutdown can always stop and join it without leaking a thread.
struct IdleWatchdog {
    stop: Arc<(Mutex<bool>, std::sync::Condvar)>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl IdleWatchdog {
    fn spawn(core: std::sync::Weak<ShutdownCore>, lifetime: Duration) -> std::io::Result<Self> {
        let stop = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
        let signal = Arc::clone(&stop);
        let handle = std::thread::Builder::new()
            .name("mcp-executor-lifetime".to_string())
            .spawn(move || {
                let (lock, condvar) = &*signal;
                let deadline = Instant::now() + lifetime;
                let mut stopped = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
                while !*stopped {
                    let now = Instant::now();
                    if now >= deadline {
                        break;
                    }
                    let (guard, _) = condvar
                        .wait_timeout(stopped, deadline.saturating_duration_since(now))
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    stopped = guard;
                }
                let expired = !*stopped;
                drop(stopped);
                if expired && let Some(core) = core.upgrade() {
                    // This is the configured lifetime boundary itself: an idle
                    // executor with owned children cancels admissions and
                    // performs bounded process cleanup without any later call.
                    let _ = core.shutdown();
                }
            })?;
        Ok(Self {
            stop,
            handle: Some(handle),
        })
    }

    fn stop_and_join(&mut self) {
        let (lock, condvar) = &*self.stop;
        *lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = true;
        condvar.notify_all();
        let Some(handle) = self.handle.take() else {
            return;
        };
        if handle.thread().id() == std::thread::current().id() {
            // The watchdog itself reached the lifetime boundary; letting the
            // already-returning thread finish is harmless and avoids
            // self-join.
            drop(handle);
        } else {
            let _ = handle.join();
        }
    }
}

/// One executor rooted at a validated canonical workspace.
pub struct McpToolExecutor {
    workspace: PathBuf,
    profile: ToolProfile,
    registry: ToolRegistrySnapshot,
    runner: AgentRunner,
    host: AgentHostBridges,
    /// Test-only observation point after a successful durable `tool_commit`
    /// and before the guest receives the commit result.
    #[cfg(any(test, feature = "workspace-io-fault"))]
    commit_observer: Mutex<Option<CommitObserver>>,
    /// Test-only observation point at the very start of `execute_tool`,
    /// before admission. Lets a test hold a queued worker and cancel it while
    /// it has no call state yet.
    #[cfg(any(test, feature = "workspace-io-fault"))]
    pre_admission_observer: Mutex<Option<PreAdmissionObserver>>,
    /// Test-only observation point inside `admit_call` while the admission
    /// lock is held, before any cancellation source is consulted.
    #[cfg(any(test, feature = "workspace-io-fault"))]
    admission_observer: Mutex<Option<AdmissionObserver>>,
    dispatch_config: Value,
    owner: CapabilityOwner,
    lifecycle: Arc<CapabilityLifecycle>,
    /// Test-only handle to the executor's real durable boundary.
    #[cfg(any(test, feature = "workspace-io-fault"))]
    durable: Arc<InMemoryDurableLifecycle>,
    calls: Arc<CallRegistry>,
    clock: Arc<dyn LifecycleClock>,
    deadline_ms: u64,
    max_tool_calls: u64,
    call_timeout: Duration,
    /// Executor-scoped MCP call identity sequence. Sharing it here means two
    /// server wrappers over one executor cannot allocate the same identity.
    call_sequence: AtomicU64,
    #[cfg(any(test, feature = "workspace-io-fault"))]
    epoch_check_interval_for_test: Option<u32>,
    core: Arc<ShutdownCore>,
    watchdog: Mutex<Option<IdleWatchdog>>,
}

// This authority is minted by AgentService from a retained run, not MCP input.
pub(crate) struct DelegatedReadAuthority {
    pub(crate) grant: Arc<crate::auth::host::workspace::WorkspaceGrant>,
    pub(crate) owner: CapabilityOwner,
    pub(crate) registry: ToolRegistrySnapshot,
}

struct DelegatedReadGate;

impl ApprovalGate for DelegatedReadGate {
    fn authorize(&self, metadata: &PrepareMetadata) -> Result<CapabilityRisk, LifecycleError> {
        if metadata.risk_class == CapabilityRisk::Read
            && ToolProfile::ReadOnly.admits_name(&metadata.tool_name)
        {
            Ok(CapabilityRisk::Read)
        } else {
            Err(LifecycleError::ApprovalDenied {
                reason: "only delegated reads are allowed".into(),
            })
        }
    }
}

#[derive(Clone)]
pub(crate) struct DelegatedReadAdmission {
    pub(crate) live: Arc<dyn Fn() -> bool + Send + Sync>,
    pub(crate) parent: Arc<CapabilityLifecycle>,
}

impl McpToolExecutor {
    /// Validates the workspace and constructs the shared registry, dispatch
    /// program, lifecycle, and capability hosts for one server lifetime.
    pub fn new(config: McpToolExecutorConfig) -> Result<Self, McpToolExecutorError> {
        Self::build(config, None, None)
    }

    /// Test seam for the workspace-adoption race: `workspace_hook` runs after
    /// the filesystem capability adopted the authoritative retained root and
    /// before the process capability adopts the same root. Production callers
    /// use [`Self::new`] and never install a hook.
    pub fn new_with_workspace_hook(
        config: McpToolExecutorConfig,
        workspace_hook: Arc<dyn Fn() + Send + Sync>,
    ) -> Result<Self, McpToolExecutorError> {
        Self::build(config, Some(workspace_hook), None)
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn new_for_delegated_reads(
        config: McpToolExecutorConfig,
        authority: DelegatedReadAuthority,
    ) -> Result<Self, McpToolExecutorError> {
        debug_assert_eq!(config.profile, ToolProfile::ReadOnly);
        Self::build(config, None, Some(authority))
    }

    fn build(
        config: McpToolExecutorConfig,
        workspace_hook: Option<Arc<dyn Fn() + Send + Sync>>,
        delegated: Option<DelegatedReadAuthority>,
    ) -> Result<Self, McpToolExecutorError> {
        let workspace = match &delegated {
            Some(binding) => PathBuf::from(binding.grant.held().canonical_path()),
            None => validate_workspace(&config.workspace_root)?,
        };
        validate_config_numbers(&config)?;

        let registry = match &delegated {
            Some(binding) => binding.registry.clone(),
            None => shared_registry_snapshot()
                .map_err(|message| McpToolExecutorError::RegistryUnavailable { message })?
                .clone(),
        };
        let runner = shared_dispatch_runner()
            .map_err(|message| McpToolExecutorError::DispatchUnavailable { message })?
            .clone();

        let max_output_bytes = config.max_output_bytes.clamp(1, MAX_TOOL_OUTPUT_BYTES);
        let mut file_config = FileToolConfig::for_workspace(workspace.clone());
        file_config.apply_admitted_output_cap(max_output_bytes);
        file_config
            .validate()
            .map_err(|message| McpToolExecutorError::InvalidConfig {
                message: bounded(&message, MAX_ERROR_BYTES),
            })?;
        let mut process_config = ProcessToolConfig::for_workspace(workspace.clone());
        process_config.max_processes = config.max_processes;
        process_config.max_processes_per_owner = config.max_processes_per_owner;
        process_config.cleanup_timeout = config.process_cleanup_timeout;
        process_config.apply_admitted_output_cap(max_output_bytes);
        let process_config =
            process_config
                .validated()
                .map_err(|message| McpToolExecutorError::InvalidConfig {
                    message: bounded(&message, MAX_ERROR_BYTES),
                })?;

        let owner = match &delegated {
            Some(binding) => binding.owner.clone(),
            None => {
                CapabilityOwner::new(MCP_PROFILE_LABEL, config.session_id.clone(), MCP_RUN_LABEL)
                    .map_err(|message| McpToolExecutorError::InvalidConfig {
                        message: bounded(&message, MAX_ERROR_BYTES),
                    })?
            }
        };
        let clock: Arc<dyn LifecycleClock> = Arc::new(SystemClock);
        let calls = Arc::new(CallRegistry::new());
        let shutdown_flag = Arc::new(ExecutorShutdownFlag(AtomicBool::new(false)));
        let lifetime_ms = positive_duration_ms(config.server_lifetime);
        let deadline_ms = SystemClock.now_ms().saturating_add(lifetime_ms);
        let durable = Arc::new(InMemoryDurableLifecycle::new());
        let lifecycle = CapabilityLifecycle::builder()
            .owner(owner.clone())
            .registry_identity(registry.identity())
            .workspace(workspace.clone())
            .limits(LifecycleLimits {
                max_tool_calls: config.max_tool_calls,
                max_output_bytes,
                max_summary_bytes: 4096,
            })
            .deadline_ms(deadline_ms)
            .clock(Arc::clone(&clock))
            .tokens(Arc::new(UuidIssuer))
            .durable(Arc::clone(&durable) as Arc<dyn DurableToolLifecycle>)
            .approval(if delegated.is_some() {
                Arc::new(DelegatedReadGate) as Arc<dyn ApprovalGate>
            } else {
                Arc::new(crate::capabilities::AllowAllApproval)
            })
            .cancellation(
                Arc::clone(&shutdown_flag) as Arc<dyn crate::capabilities::CancellationFlag>
            )
            .call_cancellation(Arc::clone(&calls) as Arc<dyn CallCancellationSource>)
            // This executor settles every call through `ActiveCallGuard`; a
            // per-run host-state abort lease must never interrupt a published
            // effect before that guard commits its canonical receipt.
            .defer_lease_abort(true)
            // This executor settles published effects through the exact
            // receipt its `ActiveCallGuard` returns. Published-token retention
            // is MCP-only; the managed/agent-run default keeps base abort
            // semantics.
            .published_token_policy(PublishedTokenPolicy::RetainForSettlement)
            .build()
            .map_err(|error| McpToolExecutorError::CapabilityUnavailable {
                code: error.code().to_string(),
                message: bounded(&error.message(), MAX_ERROR_BYTES),
            })?;
        let lifecycle = Arc::new(lifecycle);

        // One authoritative retained workspace root for every capability. Both
        // filesystem and process adopt this descriptor; neither reopens the
        // workspace pathname, so a replacement between the two construction
        // steps cannot split their identities.
        let workspace_root = if delegated.is_some() {
            None
        } else {
            Some(Arc::new(
                ConfinedFsRoot::with_limits(
                    &workspace,
                    ConfinedFsLimits {
                        max_read_bytes: MAX_READ_BYTES,
                        max_write_bytes: file_config.max_write_bytes.min(MAX_WRITE_BYTES),
                        max_entries: MAX_ENUM_ENTRIES,
                        max_entry_name_bytes: MAX_COMPONENT_BYTES,
                        max_temp_attempts: 32,
                    },
                )
                .map_err(|error| McpToolExecutorError::CapabilityUnavailable {
                    code: "workspace_denied".to_string(),
                    message: bounded(&error.to_string(), MAX_ERROR_BYTES),
                })?,
            ))
        };
        let file_limits = FilesystemLimits {
            max_read_bytes: file_config.max_read_bytes,
            max_write_bytes: file_config.max_write_bytes,
            max_list_entries: file_config.max_search_files.max(1),
        };
        let filesystem = match &delegated {
            Some(binding) => FilesystemCapability::new_adopted(
                lifecycle.as_ref().clone(),
                owner.clone(),
                file_limits,
                Arc::clone(&binding.grant),
            ),
            None => FilesystemCapability::new_with_root(
                lifecycle.as_ref().clone(),
                owner.clone(),
                file_limits,
                workspace_root.as_ref().expect("standalone workspace"),
            ),
        }
        .map_err(|error| McpToolExecutorError::CapabilityUnavailable {
            code: error.code().to_string(),
            message: bounded(error.message(), MAX_ERROR_BYTES),
        })?;
        if let Some(hook) = &workspace_hook {
            hook();
        }
        let processes = if let Some(workspace_root) = &workspace_root {
            Some(Arc::new(
                ProcessCapability::new_with_table_limits_and_root(
                    lifecycle.as_ref().clone(),
                    owner.clone(),
                    ProcessLimits {
                        timeout_ms: u64::try_from(process_config.max_timeout.as_millis())
                            .unwrap_or(u64::MAX),
                        stdout_limit: process_config.max_stream_bytes,
                        stderr_limit: process_config.max_stream_bytes,
                        total_limit: process_config.max_stream_bytes,
                        stdin_limit: process_config.max_stdin_bytes,
                        log_limit: process_config.max_output_bytes.max(1),
                        close_after_initial: false,
                    },
                    ProcessTableLimits::new(
                        process_config.max_processes,
                        process_config.max_processes_per_owner,
                        process_config.cleanup_timeout,
                    )
                    .map_err(|error| {
                        McpToolExecutorError::CapabilityUnavailable {
                            code: error.code().to_string(),
                            message: bounded(error.message(), MAX_ERROR_BYTES),
                        }
                    })?,
                    workspace_root,
                )
                .map_err(|error| McpToolExecutorError::CapabilityUnavailable {
                    code: error.code().to_string(),
                    message: bounded(error.message(), MAX_ERROR_BYTES),
                })?,
            ))
        } else {
            None
        };
        if config.exec_gate
            && let Some(processes) = &processes
        {
            // The packaged `tools serve` process ends in `std::process::exit`,
            // so every process tool spawns through the pre-exec gate that
            // cannot run tool code before its pid is in the spawn registry.
            processes.enable_exec_gate();
        }
        let artifacts = ArtifactCapability::new(
            lifecycle.as_ref().clone(),
            owner.clone(),
            ArtifactLimits {
                max_object_bytes: file_config.artifact_store.max_object_bytes,
                max_total_bytes: file_config.artifact_store.max_total_bytes,
                max_objects: file_config.artifact_store.max_objects.max(1),
            },
        )
        .map_err(|error| McpToolExecutorError::CapabilityUnavailable {
            code: error.code().to_string(),
            message: bounded(error.message(), MAX_ERROR_BYTES),
        })?;

        let host = AgentHostBridges {
            lifecycle: Some(Arc::clone(&lifecycle)),
            capability_owner: Some(owner.clone()),
            filesystem: Some(Arc::new(filesystem)),
            // The delegated runner never receives a process host.
            processes: processes.clone(),
            artifacts: Some(Arc::new(artifacts)),
            ..AgentHostBridges::default()
        };
        let dispatch_config =
            build_dispatch_config(&workspace, &file_config, &process_config, max_output_bytes);
        let core = Arc::new(ShutdownCore {
            closed: AtomicBool::new(false),
            shutdown_flag,
            admission: Mutex::new(AdmissionState::default()),
            calls: Arc::clone(&calls),
            processes: processes.clone(),
            lifecycle: Arc::clone(&lifecycle),
            cleanup_timeout: config.process_cleanup_timeout,
            cleanup_proof: Mutex::new(None),
            teardown: Mutex::new(()),
            cutoff: Mutex::new(None),
            admission_gate: OnceLock::new(),
            #[cfg(any(test, feature = "workspace-io-fault"))]
            proof_observer: Mutex::new(None),
        });
        let watchdog = IdleWatchdog::spawn(Arc::downgrade(&core), config.server_lifetime).map_err(
            |error| McpToolExecutorError::InvalidConfig {
                message: bounded(
                    &format!("executor lifetime watchdog could not start: {error}"),
                    MAX_ERROR_BYTES,
                ),
            },
        )?;

        Ok(Self {
            workspace,
            profile: config.profile,
            registry,
            runner,
            host,
            #[cfg(any(test, feature = "workspace-io-fault"))]
            commit_observer: Mutex::new(None),
            #[cfg(any(test, feature = "workspace-io-fault"))]
            pre_admission_observer: Mutex::new(None),
            #[cfg(any(test, feature = "workspace-io-fault"))]
            admission_observer: Mutex::new(None),
            dispatch_config,
            owner,
            lifecycle,
            #[cfg(any(test, feature = "workspace-io-fault"))]
            durable,
            calls,
            clock,
            deadline_ms,
            max_tool_calls: config.max_tool_calls,
            call_timeout: config.call_timeout,
            call_sequence: AtomicU64::new(0),
            #[cfg(any(test, feature = "workspace-io-fault"))]
            epoch_check_interval_for_test: config.epoch_check_interval_for_test,
            core,
            watchdog: Mutex::new(Some(watchdog)),
        })
    }

    /// Canonical workspace root bound to every capability.
    pub fn workspace(&self) -> &Path {
        &self.workspace
    }

    /// Selected tool exposure profile.
    pub fn profile(&self) -> ToolProfile {
        self.profile
    }

    /// Deterministic admitted registry identity frozen at construction.
    pub fn registry_identity(&self) -> &str {
        self.registry.identity()
    }

    /// Frozen admitted registry snapshot.
    pub fn registry(&self) -> &ToolRegistrySnapshot {
        &self.registry
    }

    /// True after [`Self::shutdown`] or the first process-table teardown.
    pub fn is_closed(&self) -> bool {
        self.core.closed.load(Ordering::Acquire)
    }

    /// Installs the transport's terminal-input latch for this executor.
    ///
    /// The latch is supplied by the MCP server and set only on a terminal
    /// reader-queue overflow. Admission consults it under the admission lock,
    /// so a request queued before the overflow is refused even when its worker
    /// runs before the watchdog's teardown does. The first latch wins; later
    /// calls are ignored because every server view shares the same executor.
    /// The registry receives the same latch so the publication fence reads it.
    pub fn set_admission_gate(&self, gate: Arc<AtomicBool>) {
        self.calls.set_gate(Arc::clone(&gate));
        let _ = self.core.admission_gate.set(gate);
    }

    /// Whether the terminal transport latch has closed.
    ///
    /// Callers must hold the admission lock for this to be a linearizable
    /// check against registration.
    fn gate_latched(&self) -> bool {
        self.core
            .admission_gate
            .get()
            .is_some_and(|gate| gate.load(Ordering::SeqCst))
    }

    /// Requests cancellation of every admitted call without closing admission
    /// or the executor.
    ///
    /// The server calls this when protocol input becomes terminal: in-flight
    /// work stops at its next cancellation check and at the publication
    /// fence, while queued work is refused by the admission gate.
    ///
    /// The snapshot is taken under the admission lock, the same lock that
    /// registration holds across its final gate check. A call is therefore
    /// either registered before this snapshot (and is cancelled here) or
    /// observes the closed latch at registration (and is refused); there is no
    /// window in which a worker registers after the gate check and escapes
    /// both. The lifecycle is told too, so a call that has not prepared yet is
    /// recorded against its prepare fence.
    pub fn cancel_active_calls(&self) {
        let admission = self
            .core
            .admission
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        // Re-store the one-way latch under the same lock that registration
        // holds: a worker that already passed its gate read cannot register
        // unseen, and a worker that has not yet read it sees the closed latch.
        if let Some(gate) = self.core.admission_gate.get() {
            gate.store(true, Ordering::SeqCst);
        }
        let calls = self.calls.snapshot();
        for (call_id, state) in calls {
            state
                .cancellation
                .request(crate::CancellationReason::Requested);
            self.lifecycle.request_call_cancellation(&call_id);
        }
        drop(admission);
    }

    /// Provider access policy of the frozen dispatch runner.
    pub fn provider_mode(&self) -> ProviderMode {
        self.runner.provider_mode()
    }

    /// Calls admitted against the hard lifetime quota.
    pub fn admitted_call_count(&self) -> u64 {
        self.core
            .admission
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .admitted
    }

    /// Allocates the next executor-scoped MCP call identity.
    ///
    /// The sequence is shared by every server wrapper over this executor, so
    /// two `RustScriptToolServer::from_executor` instances cannot collide.
    pub fn next_call_id(&self) -> String {
        format!(
            "mcp-call-{}",
            self.call_sequence.fetch_add(1, Ordering::Relaxed)
        )
    }

    /// One shared teardown deadline for owned children.
    pub fn cleanup_timeout(&self) -> Duration {
        self.core.cleanup_timeout
    }

    /// Absolute teardown cutoff fixed by the first [`Self::shutdown`], if one
    /// already started. Callers can derive their own bounded waits from it.
    pub fn cleanup_cutoff(&self) -> Option<Instant> {
        *self
            .core
            .cutoff
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Call identities retained for duplicate detection.
    pub fn retained_call_id_count(&self) -> usize {
        self.core
            .admission
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .ids
            .len()
    }

    /// Test-only: cancellation intents that have not been consumed by
    /// admission yet.
    #[cfg(any(test, feature = "workspace-io-fault"))]
    #[doc(hidden)]
    pub fn pending_pre_admission_cancellations_for_test(&self) -> usize {
        self.core
            .admission
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .pre_admission_cancels
            .len()
    }

    /// Live process records currently retained by the shared process table.
    pub fn process_table_len(&self) -> usize {
        self.core
            .processes
            .as_ref()
            .map_or(0, |processes| processes.table_len())
    }

    /// Test-only: absolute cleanup cutoff visible to the process capability.
    #[cfg(any(test, feature = "workspace-io-fault"))]
    #[doc(hidden)]
    pub fn process_cleanup_cutoff_for_test(&self) -> Option<Instant> {
        self.processes_for_test().cleanup_cutoff_for_test()
    }

    /// Test-only: absolute teardown cutoff fixed by the first shutdown.
    #[cfg(any(test, feature = "workspace-io-fault"))]
    #[doc(hidden)]
    pub fn executor_cleanup_cutoff_for_test(&self) -> Option<Instant> {
        *self
            .core
            .cutoff
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Test-only: retained handles whose initial-stdin writer is still stalled.
    #[cfg(any(test, feature = "workspace-io-fault"))]
    #[doc(hidden)]
    pub fn pending_initial_stdin_writers_for_test(&self) -> usize {
        self.processes_for_test()
            .pending_initial_stdin_writers_for_test()
    }

    /// Open native execution tokens (settlement diagnostic).
    pub fn open_token_count(&self) -> usize {
        self.lifecycle.open_token_count()
    }

    /// Test-only: this executor is the MCP owner that retains published tokens
    /// for canonical settlement.
    #[cfg(any(test, feature = "workspace-io-fault"))]
    #[doc(hidden)]
    pub fn retains_published_tokens_for_test(&self) -> bool {
        self.lifecycle.retains_published_tokens()
    }

    /// Tokens settled by a canonical committed receipt (diagnostic).
    pub fn committed_token_count(&self) -> usize {
        self.lifecycle.committed_token_count()
    }

    /// Tokens interrupted without a committed receipt (diagnostic).
    pub fn interrupted_token_count(&self) -> usize {
        self.lifecycle.interrupted_token_count()
    }

    /// Cancels one call, durably.
    ///
    /// The lifecycle fence is updated first, so a cancellation that races an
    /// irreversible publication is linearized against it: a not-yet-published
    /// call is refused, while an already publishing/published call keeps its
    /// right to settle the receipt and only its later operations are stopped.
    ///
    /// The admission ledger then records the intent under the admission lock.
    /// If the call is still queued (or its blocking worker has not reached
    /// admission), the cancellation is stored rather than dropped, and
    /// [`Self::execute_tool`] refuses the call with
    /// [`McpToolExecutorError::Cancelled`] before prepare or any effect. That
    /// makes cancellation independent of the handler's bounded wait.
    ///
    /// The lifecycle gate is updated after the admission lock is released. It
    /// is call-scoped and never takes that lock, so it can wait at most for
    /// this call's own prepare boundary and can never block admission, another
    /// call's prepare or another call's cancellation behind durable I/O.
    pub fn cancel_call(&self, call_id: &str) -> bool {
        let mut admission = self
            .core
            .admission
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if admission.ids.contains(call_id) {
            // Already admitted in this lifetime. Record the cancellation in the
            // call registry while still holding the same admission lock that
            // registered the call, so admission and cancellation cannot
            // interleave: a prepare that observes the admitted call also
            // observes this cancellation before it can publish.
            let signalled = self.calls.cancel(call_id);
            drop(admission);
            // The lifecycle ledger is updated outside the admission lock: a
            // durable prepare of THIS call may be in flight, but no other call
            // waits on it and admission stays free.
            let fenced = self.lifecycle.request_call_cancellation(call_id);
            return signalled || fenced;
        }
        if admission.closed || self.core.closed.load(Ordering::SeqCst) {
            return false;
        }
        // An identity that cannot be admitted cannot be cancelled durably;
        // admission will reject it before any effect anyway.
        if validate_call_id(call_id).is_err() {
            return false;
        }
        if admission.pre_admission_cancels.len() >= MAX_PRE_ADMISSION_CANCELLATIONS {
            // Never forget an accepted cancellation: stop admitting new work
            // so no later worker can execute a call whose intent was dropped.
            admission.closed = true;
            self.core.closed.store(true, Ordering::SeqCst);
            self.core.shutdown_flag.0.store(true, Ordering::SeqCst);
            return false;
        }
        admission.pre_admission_cancels.insert(call_id.to_string());
        true
    }

    /// Test-only: whether the admitted call's epoch watcher acknowledged the
    /// VM epoch jump. Releasing a synchronous artifact gate before this is true
    /// races the watcher and can let the guest reach `tool_commit`.
    #[cfg(any(test, feature = "workspace-io-fault"))]
    #[doc(hidden)]
    pub fn call_epoch_advanced_for_test(&self, call_id: &str) -> Option<bool> {
        self.calls.epoch_advanced(call_id)
    }

    /// Stops admitting calls, cancels every in-flight call, and terminates
    /// every process owned by this executor under one cleanup deadline.
    ///
    /// Returns the typed cleanup proof for that teardown. A non-clean proof
    /// retains ownership of every record it could not prove, so a later call
    /// may retry; a clean proof short-circuits repeat calls.
    pub fn shutdown(&self) -> ProcessCleanupProof {
        let proof = self.core.shutdown();
        if let Some(mut watchdog) = self
            .watchdog
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
        {
            watchdog.stop_and_join();
        }
        proof
    }

    /// Last typed teardown outcome, if a teardown already ran.
    pub fn cleanup_outcome(&self) -> Option<ProcessCleanupProof> {
        self.core.cleanup_outcome()
    }

    /// Test-only: deterministically withhold the process cleanup proof.
    #[cfg(any(test, feature = "workspace-io-fault"))]
    #[doc(hidden)]
    pub fn withhold_process_cleanup_proof_for_test(&self) {
        self.processes_for_test().withhold_cleanup_proof_for_test();
    }

    /// Test-only: allow the process cleanup proof again for a retry.
    #[cfg(any(test, feature = "workspace-io-fault"))]
    #[doc(hidden)]
    pub fn allow_process_cleanup_proof_for_test(&self) {
        self.processes_for_test().allow_cleanup_proof_for_test();
    }

    /// Test-only: the shared filesystem capability owned by this executor.
    #[cfg(any(test, feature = "workspace-io-fault"))]
    #[doc(hidden)]
    pub fn filesystem_for_test(&self) -> &Arc<FilesystemCapability> {
        self.host
            .filesystem
            .as_ref()
            .expect("executor always installs a filesystem capability")
    }

    /// Test-only: the shared artifact capability owned by this executor.
    #[cfg(any(test, feature = "workspace-io-fault"))]
    #[doc(hidden)]
    pub fn artifacts_for_test(&self) -> &Arc<ArtifactCapability> {
        self.host
            .artifacts
            .as_ref()
            .expect("executor always installs an artifact capability")
    }

    /// Test-only: the lifecycle this executor settles every call through.
    #[cfg(any(test, feature = "workspace-io-fault"))]
    #[doc(hidden)]
    pub fn lifecycle_for_test(&self) -> &Arc<CapabilityLifecycle> {
        &self.lifecycle
    }

    /// Test-only: number of durable `commit_result` writes this executor's
    /// durable boundary acknowledged.
    #[cfg(any(test, feature = "workspace-io-fault"))]
    #[doc(hidden)]
    pub fn durable_commit_count_for_test(&self) -> usize {
        self.durable.commit_count()
    }

    /// Test-only: number of durable `prepare_parent` acknowledgements. A
    /// cancelled call must not reach this prepare boundary; the commit count
    /// alone cannot prove that.
    #[cfg(any(test, feature = "workspace-io-fault"))]
    #[doc(hidden)]
    pub fn durable_prepare_count_for_test(&self) -> usize {
        self.durable.prepare_count()
    }

    /// Test-only: run the same bounded retained-settlement retry teardown uses.
    #[cfg(any(test, feature = "workspace-io-fault"))]
    #[doc(hidden)]
    pub fn settle_retained_for_test(&self) {
        let _ = self.core.retry_retained_settlements();
    }

    /// Test-only: observe a successful durable commit before the guest resumes.
    #[cfg(any(test, feature = "workspace-io-fault"))]
    #[doc(hidden)]
    pub fn set_commit_observer_for_test(&self, observer: CommitObserver) {
        *self
            .commit_observer
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(observer);
    }

    /// Test-only: run `observer` at the start of `execute_tool`, before the
    /// call reaches admission. Production callers never install it.
    #[cfg(any(test, feature = "workspace-io-fault"))]
    #[doc(hidden)]
    pub fn set_pre_admission_observer_for_test(&self, observer: Arc<dyn Fn(&str) + Send + Sync>) {
        *self
            .pre_admission_observer
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(observer);
    }

    /// Test-only: run `observer` while `admit_call` holds the admission lock,
    /// before the pre-admission intent and the request-scoped cancellation
    /// source are consulted.
    #[cfg(any(test, feature = "workspace-io-fault"))]
    #[doc(hidden)]
    pub fn set_admission_observer_for_test(&self, observer: Arc<dyn Fn(&str) + Send + Sync>) {
        *self
            .admission_observer
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(observer);
    }

    /// Test-only: identities burned by a cancellation rather than admitted.
    #[cfg(any(test, feature = "workspace-io-fault"))]
    #[doc(hidden)]
    pub fn retained_identity_count_for_test(&self) -> u64 {
        self.core
            .admission
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .retained_identities
    }

    /// Test-only: read back the durable payload committed for `call_id`.
    ///
    /// This is the only accessor that reads the durable commit itself. An
    /// assertion made through it proves that the settlement path wrote the
    /// snapshot; a ledger-derived receipt cannot satisfy the readback.
    #[cfg(any(test, feature = "workspace-io-fault"))]
    #[doc(hidden)]
    pub fn durable_committed_receipt_for_test(&self, call_id: &str) -> Option<ToolResult> {
        let committed = self.lifecycle.committed_result(call_id).ok().flatten()?;
        serde_json::from_value(committed).ok()
    }

    /// Test-only: read back the settled receipt for `call_id`, preferring a
    /// durable guest commit and otherwise falling back to the native ledger.
    #[cfg(any(test, feature = "workspace-io-fault"))]
    #[doc(hidden)]
    pub fn committed_receipt_for_test(&self, call_id: &str) -> Option<ToolResult> {
        self.settlement_receipt(call_id)
            .ok()
            .flatten()
            .map(|receipt| receipt.result().clone())
    }

    /// Test-only: reject the next durable `commit_result` at the real
    /// `DurableToolLifecycle` boundary.
    #[cfg(any(test, feature = "workspace-io-fault"))]
    #[doc(hidden)]
    pub fn fail_next_durable_commit_for_test(&self) {
        self.durable.fail_next_commit();
    }

    /// Test-only: the shared process capability owned by this executor.
    #[cfg(any(test, feature = "workspace-io-fault"))]
    #[doc(hidden)]
    pub fn processes_for_test(&self) -> &Arc<ProcessCapability> {
        self.core
            .processes
            .as_ref()
            .expect("standalone test executor")
    }

    /// Test-only: the absolute cutoff that the interrupted stdin worker of
    /// `handle` actually used for its bounded close join.
    #[cfg(any(test, feature = "workspace-io-fault"))]
    #[doc(hidden)]
    pub fn stdin_worker_cutoff_for_test(&self, handle: &str) -> Option<Instant> {
        self.processes_for_test()
            .stdin_close_cutoff_for_test(handle)
    }

    /// Test-only: hold the teardown mutex to measure lock acquisition against
    /// the absolute cleanup budget.
    #[cfg(any(test, feature = "workspace-io-fault"))]
    #[doc(hidden)]
    pub fn hold_teardown_for_test(&self) -> MutexGuard<'_, ()> {
        self.core
            .teardown
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Executes one admitted tool through the existing bundled RSS dispatch.
    ///
    /// `call_id` is the MCP request identity when the transport exposes one.
    /// `None` generates a bounded unique id. The identity must be used at most
    /// once per executor lifetime.
    pub fn execute_tool(
        &self,
        call_id: Option<&str>,
        tool_name: &str,
        arguments: &Value,
    ) -> Result<ToolResult, McpToolExecutorError> {
        self.execute_tool_with_cancellation(call_id, tool_name, arguments, None)
    }

    /// Executes one tool while observing a request-scoped cancellation source
    /// at admission.
    ///
    /// The source is checked inside `admit_call` under the admission lock,
    /// both before and after the call is registered. A request cancelled while
    /// its blocking worker is queued can therefore never admit or prepare an
    /// effect, even when the cancellation reaches the source only after the
    /// first check.
    pub fn execute_tool_with_cancellation(
        &self,
        call_id: Option<&str>,
        tool_name: &str,
        arguments: &Value,
        request_cancellation: Option<AdmissionCancellation>,
    ) -> Result<ToolResult, McpToolExecutorError> {
        self.execute_bound_tool(call_id, tool_name, arguments, request_cancellation, None)
    }

    pub(crate) fn execute_bound_tool(
        &self,
        call_id: Option<&str>,
        tool_name: &str,
        arguments: &Value,
        request_cancellation: Option<AdmissionCancellation>,
        delegated: Option<&DelegatedReadAdmission>,
    ) -> Result<ToolResult, McpToolExecutorError> {
        if self.is_closed() {
            return Err(McpToolExecutorError::Closed);
        }
        #[cfg(any(test, feature = "workspace-io-fault"))]
        {
            let observer = self
                .pre_admission_observer
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .clone();
            if let Some(observer) = observer {
                observer(call_id.unwrap_or(""));
            }
        }
        let descriptor = match self.registry.descriptor(tool_name) {
            Some(descriptor) => descriptor,
            None => {
                return Err(McpToolExecutorError::UnknownTool {
                    name: diagnostic_text(tool_name, 128),
                });
            }
        };
        if !self.profile.admits_descriptor(descriptor) {
            return Err(McpToolExecutorError::DisabledTool {
                name: descriptor.name.clone(),
                risk_class: descriptor.risk_class.clone(),
            });
        }
        if !arguments.is_object() {
            return Err(McpToolExecutorError::InvalidArguments {
                message: "tool arguments must be a JSON object".to_string(),
            });
        }
        if let Err(message) = self.registry.validate_arguments(tool_name, arguments) {
            return Err(McpToolExecutorError::InvalidArguments { message });
        }

        let admitted = self.admit_call(call_id, request_cancellation.as_ref())?;
        let mut guard = ActiveCallGuard {
            executor: self,
            call_id: admitted.call_id.clone(),
            receipt: None,
            settled: false,
            retained: 0,
        };
        if let Some(delegated) = delegated {
            if !(delegated.live)() {
                return Err(McpToolExecutorError::Closed);
            }
            #[cfg(target_os = "linux")]
            delegated.parent.charge_delegated_read().map_err(|error| {
                McpToolExecutorError::CapabilityUnavailable {
                    code: error.code().to_string(),
                    message: error.message().to_string(),
                }
            })?;
            #[cfg(not(target_os = "linux"))]
            return Err(McpToolExecutorError::Closed);
        }
        let input = json!({
            "call": {
                "id": admitted.call_id,
                "name": tool_name,
                "arguments": arguments,
            },
            "registry": self.registry.schemas(),
            "registry_identity": self.registry.identity(),
            "run_id": self.owner.run(),
            "config": self.dispatch_config,
        });
        let cancellation = admitted.state.cancellation.clone();
        let mut sink = DiscardSink;
        #[cfg_attr(not(any(test, feature = "workspace-io-fault")), allow(unused_mut))]
        let mut host = self.host.clone();
        #[cfg(any(test, feature = "workspace-io-fault"))]
        {
            host.commit_observer = self
                .commit_observer
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .clone();
        }
        #[cfg_attr(not(any(test, feature = "workspace-io-fault")), allow(unused_mut))]
        let mut runner = self.runner.clone();
        #[cfg(any(test, feature = "workspace-io-fault"))]
        if let Some(interval) = self.epoch_check_interval_for_test {
            runner = runner.with_epoch_check_interval_for_test(interval);
        }
        let output = runner.with_host(host).run_with_context_and_events(
            json_to_vm_value(&input),
            &mut sink,
            &cancellation,
        );
        match output {
            Ok(output) => match canonical_dispatch_outcome(&vm_value_to_json(&output))? {
                DispatchOutcome::Result(result) => {
                    let encoded = serde_json::to_value(&result).unwrap_or(Value::Null);
                    // Dispatch output is never caller authority. Only the
                    // guest's own durable `tool_commit` freezes a canonical
                    // receipt; a plain dispatch envelope is therefore
                    // submitted as fallback bytes, which a later publication
                    // always outranks: the decision either commits the native
                    // receipt derived from the live ledger or retains the
                    // call, and synthetic bytes are never written over an
                    // effect.
                    match self.lifecycle.settle_call_terminal(
                        &admitted.call_id,
                        CallTerminalRequest::Synthetic(&encoded),
                    ) {
                        Ok(settlement) => {
                            guard.settled = true;
                            guard.retained = settlement.retained;
                            guard.receipt = settlement.result.clone();
                            if let Some(receipt) = settlement.result {
                                return Ok(receipt.result().clone());
                            }
                        }
                        Err(_) => {
                            // The decision owns the reopened token. Keep the
                            // call registered under a derived retry; no second
                            // ledger read may rebind these caller bytes.
                            guard.retained = guard.retained.max(1);
                        }
                    }
                    Ok(result)
                }
                DispatchOutcome::GuestCommitRetained => {
                    // The host refused to freeze the guest commit because a
                    // publisher still owns the call. Those refusal bytes are
                    // a disposition, not a terminal result. Settle from the
                    // live ledger: once the publisher finishes this commits
                    // the native receipt; while it is still in flight the
                    // call stays retained and the caller observes that
                    // disposition instead of a premature refusal.
                    match self
                        .lifecycle
                        .settle_call_terminal(&admitted.call_id, CallTerminalRequest::Derived)
                    {
                        Ok(settlement) => {
                            guard.settled = true;
                            guard.retained = settlement.retained;
                            guard.receipt = settlement.result.clone();
                            match settlement.decision {
                                CallTerminalDecision::Committed | CallTerminalDecision::NoOp
                                    if settlement.result.is_some() =>
                                {
                                    let receipt = settlement.result.expect("checked above");
                                    Ok(receipt.result().clone())
                                }
                                CallTerminalDecision::Retained => {
                                    Err(McpToolExecutorError::Retained {
                                        call_id: admitted.call_id.clone(),
                                    })
                                }
                                _ => Err(McpToolExecutorError::DispatchFailed {
                                    message: "the retained guest commit settled without a receipt"
                                        .to_string(),
                                }),
                            }
                        }
                        Err(_) => {
                            // The decision owns the reopened token and the
                            // guard keeps it registered under a derived retry.
                            guard.settled = true;
                            guard.retained = guard.retained.max(1);
                            Err(McpToolExecutorError::Retained {
                                call_id: admitted.call_id.clone(),
                            })
                        }
                    }
                }
            },
            Err(_) => {
                let cancelled = json!(ToolResult::failure("cancelled", "tool call was cancelled"));
                let deadline = json!(ToolResult::failure(
                    "deadline_elapsed",
                    "tool call deadline elapsed"
                ));
                let request = if cancellation.requested().is_some() {
                    CallTerminalRequest::Synthetic(&cancelled)
                } else if cancellation.deadline_passed() {
                    CallTerminalRequest::Synthetic(&deadline)
                } else {
                    CallTerminalRequest::Derived
                };
                match self
                    .lifecycle
                    .settle_call_terminal(&admitted.call_id, request)
                {
                    Ok(settlement) => {
                        guard.settled = true;
                        guard.retained = settlement.retained;
                        guard.receipt = settlement.result.clone();
                        match settlement.result {
                            // A committed guest result or a published effect
                            // decided the real bytes; synthetic cancellation
                            // never overwrites it.
                            Some(receipt) => Ok(receipt.result().clone()),
                            None => Err(McpToolExecutorError::DispatchFailed {
                                message: "tool dispatch stopped without a committed result"
                                    .to_string(),
                            }),
                        }
                    }
                    Err(error) => Err(McpToolExecutorError::DispatchFailed {
                        message: bounded(&error.message(), MAX_ERROR_BYTES),
                    }),
                }
            }
        }
    }

    /// Authoritative one-read receipt for a call whose VM stopped before the
    /// caller received a result.
    ///
    /// A committed token is read back through the durable boundary; otherwise
    /// the typed native ledger is the only source of truth. This accessor is
    /// test instrumentation; the execution path uses the one terminal
    /// decision instead.
    #[cfg(any(test, feature = "workspace-io-fault"))]
    fn settlement_receipt(
        &self,
        call_id: &str,
    ) -> Result<Option<CallReceipt>, McpToolExecutorError> {
        self.lifecycle
            .derive_call_receipt(call_id)
            .map_err(|error| McpToolExecutorError::DispatchFailed {
                message: bounded(&error.message(), MAX_ERROR_BYTES),
            })
    }

    fn admit_call(
        &self,
        explicit_call_id: Option<&str>,
        request_cancellation: Option<&AdmissionCancellation>,
    ) -> Result<AdmittedCall, McpToolExecutorError> {
        let mut admission = self
            .core
            .admission
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        // The terminal transport latch is consulted inside admission, under
        // the same lock that registers calls. A request that was already
        // queued when the reader queue overflowed is therefore refused even
        // when its worker starts before the watchdog's teardown sets `closed`.
        let gate_latched = self
            .core
            .admission_gate
            .get()
            .is_some_and(|gate| gate.load(Ordering::SeqCst));
        if admission.closed || self.core.closed.load(Ordering::SeqCst) || gate_latched {
            if gate_latched {
                admission.closed = true;
                self.core.closed.store(true, Ordering::SeqCst);
                self.core.shutdown_flag.0.store(true, Ordering::SeqCst);
            }
            return Err(McpToolExecutorError::Closed);
        }
        #[cfg(any(test, feature = "workspace-io-fault"))]
        {
            let observer = self
                .admission_observer
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .clone();
            if let Some(observer) = observer {
                observer(explicit_call_id.unwrap_or(""));
            }
        }
        if self.clock.now_ms() >= self.deadline_ms {
            admission.closed = true;
            self.core.closed.store(true, Ordering::SeqCst);
            self.core.shutdown_flag.0.store(true, Ordering::SeqCst);
            return Err(McpToolExecutorError::LifetimeElapsed);
        }
        let call_id = match explicit_call_id {
            Some(call_id) => {
                validate_call_id(call_id)?;
                if admission.ids.contains(call_id) {
                    return Err(McpToolExecutorError::DuplicateCallId {
                        call_id: bounded(call_id, MAX_CALL_ID_BYTES),
                    });
                }
                call_id.to_string()
            }
            None => loop {
                let generated = format!("mcp-call-{}", Uuid::new_v4());
                if !admission.ids.contains(&generated) {
                    break generated;
                }
            },
        };
        // The quota bounds every burned identity, admitted or cancelled. The
        // check happens before the identity is inserted and before any prepare,
        // so a refused call leaves `ids` at the advertised hard bound.
        if admission
            .admitted
            .saturating_add(admission.retained_identities)
            >= self.max_tool_calls
        {
            return Err(McpToolExecutorError::CallQuotaExhausted {
                limit: self.max_tool_calls,
            });
        }
        // Both cancellation sources are consulted under the admission lock.
        // The request source is consumed twice: here, before the identity is
        // registered, and again after registration below. A cancellation that
        // arrives between the two is therefore recorded against the registered
        // call before this function returns, so no prepare can ever observe an
        // admitted call that missed its cancellation.
        let request_cancelled =
            request_cancellation.is_some_and(AdmissionCancellation::is_cancelled);
        let recorded_cancel = admission.pre_admission_cancels.remove(&call_id);
        if request_cancelled || recorded_cancel {
            admission.ids.insert(call_id.clone());
            admission.retained_identities += 1;
            return Err(McpToolExecutorError::Cancelled {
                call_id: bounded(&call_id, MAX_CALL_ID_BYTES),
            });
        }
        // Re-read the terminal latch at registration. The check at the top of
        // this function and the registration below are one admission critical
        // section, and the overflow latch takes this same lock before it
        // cancels its snapshot, so a worker parked between the two can no
        // longer miss both.
        if self.gate_latched() {
            admission.closed = true;
            self.core.closed.store(true, Ordering::SeqCst);
            self.core.shutdown_flag.0.store(true, Ordering::SeqCst);
            return Err(McpToolExecutorError::Closed);
        }
        admission.ids.insert(call_id.clone());
        admission.admitted += 1;
        let remaining_ms = self.deadline_ms.saturating_sub(self.clock.now_ms());
        let timeout = self
            .call_timeout
            .min(Duration::from_millis(remaining_ms.max(1)));
        let state = Arc::new(CallState {
            cancellation: RunCancellation::with_timeout(timeout),
            // Retain the transport token itself: the publication fence reads
            // this source directly, so a cancellation that arrives after the
            // checks below but before the handler's select branch is still
            // visible before any prepare or publication.
            request_cancellation: request_cancellation.cloned(),
            retained_receipt: Mutex::new(None),
        });
        // Insert under the admission lock so shutdown's `cancel_all` either
        // observes this call or the admission itself observes `closed`.
        self.calls.insert(call_id.clone(), Arc::clone(&state));
        // A request cancellation can arrive after the pre-registration check
        // above. Consume it here, still under the same admission lock that
        // registered the call: record it in the call registry, unregister the
        // call before any prepare can observe it, and keep the identity burned
        // and charged. No cancellation can therefore fall between the token
        // check and the publication fence.
        if request_cancellation.is_some_and(AdmissionCancellation::is_cancelled) {
            self.calls.cancel(&call_id);
            self.calls.remove(&call_id);
            admission.admitted = admission.admitted.saturating_sub(1);
            admission.retained_identities += 1;
            return Err(McpToolExecutorError::Cancelled {
                call_id: bounded(&call_id, MAX_CALL_ID_BYTES),
            });
        }
        drop(admission);
        Ok(AdmittedCall { call_id, state })
    }

    /// Burns a request identity that was cancelled before a worker was ever
    /// enqueued and returns the typed refusal.
    ///
    /// The identity is charged to the same lifetime quota as an admitted call,
    /// so a request cancelled before `spawn_blocking` cannot be re-used and
    /// cannot grow the identity ledger without bound. No prepare or effect is
    /// performed.
    pub fn refuse_cancelled_call(&self, call_id: &str) -> McpToolExecutorError {
        if let Err(error) = validate_call_id(call_id) {
            return error;
        }
        let mut admission = self
            .core
            .admission
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if admission.closed || self.core.closed.load(Ordering::SeqCst) {
            return McpToolExecutorError::Closed;
        }
        if admission.ids.contains(call_id) {
            return McpToolExecutorError::DuplicateCallId {
                call_id: bounded(call_id, MAX_CALL_ID_BYTES),
            };
        }
        if admission
            .admitted
            .saturating_add(admission.retained_identities)
            >= self.max_tool_calls
        {
            return McpToolExecutorError::CallQuotaExhausted {
                limit: self.max_tool_calls,
            };
        }
        admission.ids.insert(call_id.to_string());
        admission.retained_identities += 1;
        McpToolExecutorError::Cancelled {
            call_id: bounded(call_id, MAX_CALL_ID_BYTES),
        }
    }
}

impl Drop for McpToolExecutor {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}

fn validate_workspace(workspace_root: &Path) -> Result<PathBuf, McpToolExecutorError> {
    if workspace_root.as_os_str().is_empty() {
        return Err(McpToolExecutorError::InvalidConfig {
            message: "workspace root must not be empty".to_string(),
        });
    }
    if workspace_root.to_string_lossy().contains('\0') {
        return Err(McpToolExecutorError::InvalidConfig {
            message: "workspace root must not contain NUL".to_string(),
        });
    }
    if !workspace_root.is_absolute() {
        return Err(McpToolExecutorError::InvalidConfig {
            message: "workspace root must be absolute".to_string(),
        });
    }
    let canonical = std::fs::canonicalize(workspace_root).map_err(|error| {
        McpToolExecutorError::InvalidConfig {
            message: bounded(
                &format!("workspace root cannot be resolved: {error}"),
                MAX_ERROR_BYTES,
            ),
        }
    })?;
    if !canonical.is_dir() {
        return Err(McpToolExecutorError::InvalidConfig {
            message: "workspace root must be a directory".to_string(),
        });
    }
    Ok(canonical)
}

fn validate_config_numbers(config: &McpToolExecutorConfig) -> Result<(), McpToolExecutorError> {
    if config.session_id.is_empty() || config.session_id.contains('\0') {
        return Err(McpToolExecutorError::InvalidConfig {
            message: "session id must be non-empty and contain no NUL".to_string(),
        });
    }
    if config.session_id.len() > 128 {
        return Err(McpToolExecutorError::InvalidConfig {
            message: "session id exceeds the 128-byte bound".to_string(),
        });
    }
    if config.max_tool_calls == 0 {
        return Err(McpToolExecutorError::InvalidConfig {
            message: "max_tool_calls must be positive".to_string(),
        });
    }
    if config.max_tool_calls > MAX_EXECUTOR_TOOL_CALLS {
        return Err(McpToolExecutorError::InvalidConfig {
            message: format!(
                "max_tool_calls exceeds the {MAX_EXECUTOR_TOOL_CALLS}-call lifetime ceiling"
            ),
        });
    }
    if config.max_output_bytes == 0 || config.max_output_bytes > MAX_TOOL_OUTPUT_BYTES {
        return Err(McpToolExecutorError::InvalidConfig {
            message: "max_output_bytes must be positive and within the project ceiling".to_string(),
        });
    }
    let minimum_output = match config.profile {
        ToolProfile::ReadOnly => MIN_READ_ONLY_TOOL_OUTPUT_BYTES,
        ToolProfile::Coding => MIN_EFFECT_TOOL_OUTPUT_BYTES,
    };
    if config.max_output_bytes < minimum_output {
        return Err(McpToolExecutorError::InvalidConfig {
            message: format!(
                "max_output_bytes must be at least {minimum_output} bytes for the {:?} profile's canonical receipt",
                config.profile
            ),
        });
    }
    if config.call_timeout.is_zero()
        || config.call_timeout > crate::runtime::rss_runner::MAX_RUN_TIMEOUT
    {
        return Err(McpToolExecutorError::InvalidConfig {
            message: "call_timeout must be positive and within the run-timeout ceiling".to_string(),
        });
    }
    if config.server_lifetime.is_zero() || config.server_lifetime > MAX_EXECUTOR_LIFETIME {
        return Err(McpToolExecutorError::InvalidConfig {
            message: "server_lifetime must be positive and within the process-tool timeout ceiling"
                .to_string(),
        });
    }
    Ok(())
}

fn validate_call_id(call_id: &str) -> Result<(), McpToolExecutorError> {
    if call_id.is_empty() {
        return Err(McpToolExecutorError::InvalidCallId {
            message: "call id must not be empty".to_string(),
        });
    }
    if call_id.len() > MAX_CALL_ID_BYTES {
        return Err(McpToolExecutorError::InvalidCallId {
            message: format!("call id exceeds the {MAX_CALL_ID_BYTES}-byte bound"),
        });
    }
    if call_id
        .chars()
        .any(|character| character == '\0' || character.is_control())
    {
        return Err(McpToolExecutorError::InvalidCallId {
            message: "call id must not contain control characters".to_string(),
        });
    }
    Ok(())
}

/// One dispatch result that may not be a caller-visible terminal result.
enum DispatchOutcome {
    /// A canonical typed tool result.
    Result(ToolResult),
    /// The host refused the guest commit because a publisher still owns the
    /// call. These bytes are a retained disposition, never a receipt.
    GuestCommitRetained,
}

fn canonical_dispatch_outcome(output: &Value) -> Result<DispatchOutcome, McpToolExecutorError> {
    let payload = output
        .pointer("/content_block/result")
        .cloned()
        .ok_or_else(|| McpToolExecutorError::InvalidDispatchOutput {
            message: "dispatch envelope has no canonical tool result".to_string(),
        })?;
    // The host's `commit_retained` code travels through the RSS commit-failure
    // path as a tool error. It is a disposition, not a result: flattening it
    // into the caller's terminal result would freeze a refusal that the live
    // ledger can still outrank.
    if payload
        .get("error")
        .and_then(|error| error.get("code"))
        .and_then(Value::as_str)
        == Some("commit_retained")
    {
        return Ok(DispatchOutcome::GuestCommitRetained);
    }
    serde_json::from_value(payload)
        .map(DispatchOutcome::Result)
        .map_err(|error| McpToolExecutorError::InvalidDispatchOutput {
            message: bounded(
                &format!("canonical tool result is invalid: {error}"),
                MAX_ERROR_BYTES,
            ),
        })
}

fn build_dispatch_config(
    workspace: &Path,
    files: &FileToolConfig,
    processes: &ProcessToolConfig,
    max_output_bytes: usize,
) -> Value {
    json!({
        "workspace_root": workspace.to_string_lossy(),
        "max_read_bytes": files.max_read_bytes,
        "max_read_lines": files.max_read_lines,
        "max_write_bytes": files.max_write_bytes,
        "max_search_files": files.max_search_files,
        "max_search_scanned_bytes": files.max_search_scanned_bytes,
        "max_search_depth": files.max_search_depth,
        "max_search_matches": files.max_search_matches,
        "max_search_output_bytes": files.max_search_output_bytes,
        "max_search_wall_time_ms": positive_duration_ms(files.max_search_wall_time),
        "max_patch_bytes": files.max_patch_bytes,
        "max_patch_preview_bytes": files.max_patch_preview_bytes,
        "max_tool_output_bytes": max_output_bytes,
        "max_output_bytes": max_output_bytes,
        // Only the MCP dispatch configuration selects the lossless overflow
        // ladder. The managed/agent path keeps the historical envelope.
        "overflow_lossless": true,
        "max_timeout_ms": positive_duration_ms(processes.max_timeout),
        "default_timeout_ms": positive_duration_ms(processes.default_timeout),
        "max_stream_bytes": processes.max_stream_bytes,
        "max_stdin_bytes": processes.max_stdin_bytes,
    })
}

fn bounded(value: &str, limit: usize) -> String {
    if value.len() <= limit {
        return value.to_string();
    }
    let mut end = limit;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    value[..end].to_string()
}

/// Bounded diagnostic text with control characters escaped so a rejected tool
/// name cannot inject terminal/control sequences into an MCP error.
fn diagnostic_text(value: &str, limit: usize) -> String {
    let bounded = bounded(value, limit);
    let mut escaped = String::with_capacity(bounded.len());
    for character in bounded.chars() {
        if character.is_control() {
            escaped.push_str(&format!("\\u{{{:x}}}", character as u32));
        } else {
            escaped.push(character);
        }
    }
    escaped
}

#[cfg(test)]
mod round10_retained_settlement_tests {
    use super::*;
    use crate::capabilities::{
        CapabilityRisk, NativeArtifactIdentity, NativeEffectRecord, PrepareMetadata, PrepareOutcome,
    };

    #[test]
    fn retained_settlement_stays_registered_and_shutdown_retries_it() {
        let root = std::env::temp_dir().join(format!(
            "mcp-executor-retained-{}-{}",
            std::process::id(),
            Uuid::new_v4()
        ));
        std::fs::create_dir_all(&root).expect("fixture root");
        let executor = McpToolExecutor::new(
            McpToolExecutorConfig::new(&root)
                .with_process_cleanup_timeout(Duration::from_millis(200))
                .with_server_lifetime(Duration::from_millis(500)),
        )
        .expect("executor");
        let call_id = "r10-retained-unit";
        let _admitted = executor.admit_call(Some(call_id), None).expect("admit");
        let token = match executor
            .lifecycle
            .prepare(
                &executor.owner,
                PrepareMetadata {
                    run_id: executor.owner.run().to_string(),
                    call_id: call_id.to_string(),
                    tool_name: "fixture_tool".to_string(),
                    argument_digest: "digest".to_string(),
                    registry_identity: executor.registry.identity().to_string(),
                    risk_class: CapabilityRisk::Read,
                    summary: "fixture".to_string(),
                },
            )
            .expect("prepare")
        {
            PrepareOutcome::Execute {
                execution_token, ..
            } => execution_token,
            other => panic!("expected execute, got {other:?}"),
        };
        executor
            .lifecycle
            .enter_publication(&token)
            .expect("publication")
            .published_effect(NativeEffectRecord::artifact_store(NativeArtifactIdentity {
                id: "retained-artifact".to_string(),
                len: 3,
                hash: "hash".to_string(),
            }));
        // A later publisher is admitted before the receipt read so its version
        // is part of the receipt, then held open while the guard settles.
        let later = executor
            .lifecycle
            .enter_publication(&token)
            .expect("later publisher");
        let receipt = executor
            .lifecycle
            .derive_call_receipt(call_id)
            .expect("derive receipt")
            .expect("published receipt");
        drop(ActiveCallGuard {
            executor: &executor,
            call_id: call_id.to_string(),
            receipt: Some(receipt.clone()),
            settled: false,
            retained: 0,
        });
        assert_eq!(
            executor.calls.registered_count(),
            1,
            "a retained settlement must keep the call registered"
        );
        assert_eq!(executor.calls.retained_settlements().len(), 1);
        assert_eq!(executor.lifecycle.open_token_count(), 1);
        // The publisher retires without recording an effect, so the ledger
        // version still matches the receipt the guard retained.
        drop(later);
        let proof = executor.shutdown();
        assert_eq!(
            proof,
            ProcessCleanupProof::Clean,
            "shutdown must retry and settle the retained call: {proof:?}"
        );
        assert_eq!(executor.lifecycle.open_token_count(), 0);
        assert_eq!(executor.lifecycle.committed_token_count(), 1);
        assert_eq!(executor.calls.registered_count(), 0);
        let committed = executor
            .lifecycle
            .committed_result(call_id)
            .expect("read committed payload")
            .expect("committed payload");
        assert_eq!(
            committed,
            receipt.encoded().clone(),
            "the retry must commit the exact retained receipt bytes"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn superseded_retained_receipt_is_re_derived_and_committed_once_by_shutdown() {
        let root = std::env::temp_dir().join(format!(
            "mcp-executor-superseded-{}-{}",
            std::process::id(),
            Uuid::new_v4()
        ));
        std::fs::create_dir_all(&root).expect("fixture root");
        let executor = McpToolExecutor::new(
            McpToolExecutorConfig::new(&root)
                .with_process_cleanup_timeout(Duration::from_millis(200))
                .with_server_lifetime(Duration::from_millis(800)),
        )
        .expect("executor");
        let call_id = "r11-superseded-retained";
        let _admitted = executor.admit_call(Some(call_id), None).expect("admit");
        let token = match executor
            .lifecycle
            .prepare(
                &executor.owner,
                PrepareMetadata {
                    run_id: executor.owner.run().to_string(),
                    call_id: call_id.to_string(),
                    tool_name: "fixture_tool".to_string(),
                    argument_digest: "digest".to_string(),
                    registry_identity: executor.registry.identity().to_string(),
                    risk_class: CapabilityRisk::Read,
                    summary: "fixture".to_string(),
                },
            )
            .expect("prepare")
        {
            PrepareOutcome::Execute {
                execution_token, ..
            } => execution_token,
            other => panic!("expected execute, got {other:?}"),
        };
        executor
            .lifecycle
            .enter_publication(&token)
            .expect("publication")
            .published_effect(NativeEffectRecord::artifact_store(NativeArtifactIdentity {
                id: "r11-superseded-artifact".to_string(),
                len: 3,
                hash: "hash".to_string(),
            }));
        let stale = executor
            .lifecycle
            .derive_call_receipt(call_id)
            .expect("derive receipt")
            .expect("published receipt");
        // A later publisher advances the ledger version and retires without
        // recording an effect. The retained receipt's version is now stale.
        drop(
            executor
                .lifecycle
                .enter_publication(&token)
                .expect("later publication"),
        );
        drop(ActiveCallGuard {
            executor: &executor,
            call_id: call_id.to_string(),
            receipt: Some(stale),
            settled: false,
            retained: 0,
        });
        assert_eq!(executor.calls.registered_count(), 1);
        assert_eq!(executor.lifecycle.open_token_count(), 1);
        assert!(
            executor
                .durable_committed_receipt_for_test(call_id)
                .is_none()
        );
        let proof = executor.shutdown();
        assert_eq!(
            proof,
            ProcessCleanupProof::Clean,
            "shutdown must re-derive and settle the superseded receipt: {proof:?}"
        );
        assert_eq!(executor.calls.registered_count(), 0);
        assert_eq!(executor.lifecycle.open_token_count(), 0);
        let committed = executor
            .durable_committed_receipt_for_test(call_id)
            .expect("durable committed result");
        assert!(committed.ok, "the canonical published receipt must win");
        assert_eq!(
            committed.artifacts,
            vec!["r11-superseded-artifact".to_string()],
            "the re-derived receipt must describe the real published effect"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn retained_synthetic_receipt_for_a_retired_publisher_reaches_a_terminal() {
        let root = std::env::temp_dir().join(format!(
            "mcp-executor-synthetic-{}-{}",
            std::process::id(),
            Uuid::new_v4()
        ));
        std::fs::create_dir_all(&root).expect("fixture root");
        let executor = McpToolExecutor::new(
            McpToolExecutorConfig::new(&root)
                .with_process_cleanup_timeout(Duration::from_millis(200))
                .with_server_lifetime(Duration::from_millis(800)),
        )
        .expect("executor");
        let call_id = "r11-synthetic-retained";
        let _admitted = executor.admit_call(Some(call_id), None).expect("admit");
        let token = match executor
            .lifecycle
            .prepare(
                &executor.owner,
                PrepareMetadata {
                    run_id: executor.owner.run().to_string(),
                    call_id: call_id.to_string(),
                    tool_name: "fixture_tool".to_string(),
                    argument_digest: "digest".to_string(),
                    registry_identity: executor.registry.identity().to_string(),
                    risk_class: CapabilityRisk::Read,
                    summary: "fixture".to_string(),
                },
            )
            .expect("prepare")
        {
            PrepareOutcome::Execute {
                execution_token, ..
            } => execution_token,
            other => panic!("expected execute, got {other:?}"),
        };
        // The publisher owns the fence but never records an effect. The empty
        // read produces a synthetic cancellation receipt.
        let permit = executor
            .lifecycle
            .enter_publication(&token)
            .expect("publication");
        let synthetic = executor.lifecycle.bind_synthetic_result(
            call_id,
            ToolResult::failure("cancelled", "tool call was cancelled"),
        );
        drop(ActiveCallGuard {
            executor: &executor,
            call_id: call_id.to_string(),
            receipt: Some(synthetic),
            settled: false,
            retained: 0,
        });
        assert_eq!(executor.calls.registered_count(), 1);
        assert_eq!(executor.lifecycle.open_token_count(), 1);
        // The publisher retires without producing an effect. Shutdown must
        // record the explicit interrupted terminal instead of retrying the
        // synthetic bytes forever.
        drop(permit);
        let proof = executor.shutdown();
        assert_eq!(proof, ProcessCleanupProof::Clean, "{proof:?}");
        assert_eq!(executor.calls.registered_count(), 0);
        assert_eq!(executor.lifecycle.open_token_count(), 0);
        assert_eq!(executor.lifecycle.interrupted_token_count(), 1);
        assert!(
            executor
                .durable_committed_receipt_for_test(call_id)
                .is_none(),
            "a publisher that never produced an effect must not commit synthetic bytes"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn guard_durable_commit_failure_keeps_retry_ownership() {
        let root = std::env::temp_dir().join(format!(
            "mcp-executor-guard-durable-{}-{}",
            std::process::id(),
            Uuid::new_v4()
        ));
        std::fs::create_dir_all(&root).expect("fixture root");
        let executor = McpToolExecutor::new(
            McpToolExecutorConfig::new(&root)
                .with_process_cleanup_timeout(Duration::from_millis(200))
                .with_server_lifetime(Duration::from_millis(800)),
        )
        .expect("executor");
        let call_id = "r13-guard-durable";
        let _admitted = executor.admit_call(Some(call_id), None).expect("admit");
        let token = match executor
            .lifecycle
            .prepare(
                &executor.owner,
                PrepareMetadata {
                    run_id: executor.owner.run().to_string(),
                    call_id: call_id.to_string(),
                    tool_name: "fixture_tool".to_string(),
                    argument_digest: "digest".to_string(),
                    registry_identity: executor.registry.identity().to_string(),
                    risk_class: CapabilityRisk::Read,
                    summary: "fixture".to_string(),
                },
            )
            .expect("prepare")
        {
            PrepareOutcome::Execute {
                execution_token, ..
            } => execution_token,
            other => panic!("expected execute, got {other:?}"),
        };
        executor
            .lifecycle
            .enter_publication(&token)
            .expect("publication")
            .published_effect(NativeEffectRecord::artifact_store(NativeArtifactIdentity {
                id: "r13-guard-effect".to_string(),
                len: 4,
                hash: "hash".to_string(),
            }));
        executor.fail_next_durable_commit_for_test();
        // The guard's terminal decision commits the native receipt; the
        // durable boundary rejects it. The guard must keep the call registered
        // under an explicit retry disposition instead of removing it with a
        // zero retained count.
        drop(ActiveCallGuard {
            executor: &executor,
            call_id: call_id.to_string(),
            receipt: None,
            settled: false,
            retained: 0,
        });
        assert_eq!(
            executor.calls.registered_count(),
            1,
            "a failed durable write must keep the call registered"
        );
        assert_eq!(
            executor.calls.retained_settlements().len(),
            1,
            "the guard must publish an explicit retry disposition"
        );
        assert_eq!(executor.lifecycle.open_token_count(), 1);
        assert_eq!(executor.lifecycle.committed_token_count(), 0);
        let proof = executor.shutdown();
        assert_eq!(proof, ProcessCleanupProof::Clean, "{proof:?}");
        assert_eq!(executor.calls.registered_count(), 0);
        assert_eq!(executor.lifecycle.committed_token_count(), 1);
        let committed = executor
            .durable_committed_receipt_for_test(call_id)
            .expect("the retry must commit the true receipt");
        assert!(committed.ok, "{committed:?}");
        assert_eq!(committed.artifacts, vec!["r13-guard-effect".to_string()]);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn timed_out_teardown_contender_counts_registered_calls() {
        let root = std::env::temp_dir().join(format!(
            "mcp-executor-contender-count-{}-{}",
            std::process::id(),
            Uuid::new_v4()
        ));
        std::fs::create_dir_all(&root).expect("fixture root");
        let executor = Arc::new(
            McpToolExecutor::new(
                McpToolExecutorConfig::new(&root)
                    .with_process_cleanup_timeout(Duration::from_millis(120))
                    .with_server_lifetime(Duration::from_millis(800)),
            )
            .expect("executor"),
        );
        let _admitted = executor
            .admit_call(Some("r11-contender-call"), None)
            .expect("admit");
        let gate = executor.hold_teardown_for_test();
        let contender = {
            let executor = Arc::clone(&executor);
            std::thread::spawn(move || executor.shutdown())
        };
        std::thread::sleep(Duration::from_millis(220));
        drop(gate);
        let proof = contender.join().expect("contender");
        assert!(
            matches!(proof, ProcessCleanupProof::TimedOut { retained } if retained >= 1),
            "a contender that lost the gate must still count the registered call: {proof:?}"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn timed_out_contender_does_not_overwrite_a_proven_clean_proof() {
        let root = std::env::temp_dir().join(format!(
            "mcp-executor-contender-merge-{}-{}",
            std::process::id(),
            Uuid::new_v4()
        ));
        std::fs::create_dir_all(&root).expect("fixture root");
        let executor = Arc::new(
            McpToolExecutor::new(
                McpToolExecutorConfig::new(&root)
                    .with_process_cleanup_timeout(Duration::from_millis(120))
                    .with_server_lifetime(Duration::from_millis(800)),
            )
            .expect("executor"),
        );
        // A previous owner proved the teardown clean.
        executor.core.record_proof(ProcessCleanupProof::Clean);
        assert_eq!(executor.cleanup_outcome(), Some(ProcessCleanupProof::Clean));
        // The contender observes the registered call, then parks at the proof
        // gate with that (soon stale) nonzero count.
        let _admitted = executor
            .admit_call(Some("r12-stale-contender"), None)
            .expect("admit");
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let release = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
        let entered = AtomicBool::new(false);
        *executor
            .core
            .proof_observer
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(Arc::new({
            let release = Arc::clone(&release);
            move || {
                if entered.swap(true, Ordering::SeqCst) {
                    return;
                }
                let _ = entered_tx.send(());
                let (lock, condvar) = &*release;
                let mut released = lock.lock().unwrap_or_else(|error| error.into_inner());
                while !*released {
                    released = condvar
                        .wait(released)
                        .unwrap_or_else(|error| error.into_inner());
                }
            }
        }));
        let teardown = executor.hold_teardown_for_test();
        let contender = {
            let executor = Arc::clone(&executor);
            std::thread::spawn(move || executor.shutdown())
        };
        entered_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("contender must reach the proof gate");
        // The call finishes while the contender is parked, then the owner
        // publishes the proven Clean proof.
        executor.calls.remove("r12-stale-contender");
        executor.core.record_proof(ProcessCleanupProof::Clean);
        assert_eq!(
            executor.cleanup_outcome(),
            Some(ProcessCleanupProof::Clean),
            "the owner must publish Clean before the contender resumes"
        );
        drop(teardown);
        let (lock, condvar) = &*release;
        *lock.lock().unwrap_or_else(|error| error.into_inner()) = true;
        condvar.notify_all();
        let contender_proof = contender.join().expect("contender");
        assert_eq!(
            contender_proof,
            ProcessCleanupProof::Clean,
            "the contender's returned value must be the same merged Clean proof it published"
        );
        assert_eq!(
            executor.cleanup_outcome(),
            Some(ProcessCleanupProof::Clean),
            "a timed-out contender with a stale nonzero observation must not downgrade Clean"
        );
        let _ = std::fs::remove_dir_all(&root);
    }
}
