//! Durable ACP delegation policy.
//!
//! This module owns the boundary between the operator's immutable
//! `config.yaml` launch table and one delegated ACP call:
//!
//! - it resolves a configured logical harness ID to an exact, shell-free argv;
//! - it requires a durable approval produced by the gateway's real manual
//!   approval surface (an authenticated `http-bearer` or `telegram:<id>`
//!   decision bound to the live run, the call and the displayed preview), never
//!   an automatic reviewer decision;
//! - it keeps the peer-assigned external session ID, every call phase and the
//!   approval binding in the session's private durable metadata
//!   (`$.acp_delegation`), which is never projected into the public config
//!   snapshot, a tool input, an event or a log;
//! - every write is a database-enforced compare-and-swap of the whole private
//!   document keyed by the session's durable identity, its owner, the expected
//!   document version and, while a call owns a pin, that exact lease. A
//!   zero-row update is an explicit not-committed result; two pins in one
//!   session cannot lose each other's update and two store connections cannot
//!   both win a stale version;
//! - it separates the durable "prompt send intent" write from the result
//!   settlement, so a crash can never silently re-run a prompt;
//! - it settles the call and releases the pin lease in one durable write;
//! - it only reports `completed` after the peer returned `end_turn` *and* the
//!   supervisor published confirmed process cleanup.
//!
//! The external harness session is created once per `(session, harness)` and
//! restored afterwards. A pin whose remote state is unknown (a create that may
//! have run without a persisted ID, or a prompt that may have run without a
//! settlement) is never rebuilt or continued automatically.
//!
//! Concurrency: the in-process per-pin gate only turns a same-pin collision
//! into an immediate `busy`; it is not the authority. Ownership is the durable
//! lease, and the storage transaction's conditional update is what makes a
//! competing writer fail with an explicit not-committed result. The policy then
//! re-reads the authoritative document and retries its own mutation.
//!
//! Run facts come from the gateway's live run: the retained workspace
//! authority, the run's cancellation root, the admitted deadline and the sealed
//! reviewer. Session display metadata and caller-supplied replacements are
//! never used as authority. A durable lease left behind by another call is only
//! reclaimed after the store's own run/restart recovery proves that the owning
//! run reached a terminal state; an idle local gate, a fresh store connection or
//! an elapsed lease clock is not ownership evidence.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::Semaphore;
use tokio::time::Instant;

use crate::acp::{AcpDelegationError, AcpDelegationLaunch, AcpStopReason, DelegatedAcpClient};
use crate::config_file::{
    AcpHarnessSettings, ConfigFile, MAX_ACP_HARNESS_ARGUMENT_BYTES, MAX_ACP_HARNESS_ARGUMENTS,
    MAX_ACP_HARNESSES,
};
use crate::gateway::store::GatewayPersistence;
use crate::runtime::rss_runner::RunCancellation;
use crate::sqlite_storage_rows::sqlite_storage_first_row;

/// Logical tool name the approval witness is bound to.
pub const DELEGATION_TOOL_NAME: &str = "delegate_acp";
/// Maximum accepted task bytes.
pub const MAX_TASK_BYTES: usize = 8 * 1024;
/// Maximum accepted peer session ID bytes.
pub const MAX_EXTERNAL_SESSION_ID_BYTES: usize = 1024;
/// Maximum concurrent bindings kept per RSS session.
pub const MAX_BINDINGS_PER_SESSION: usize = 8;
/// Maximum durable call records per session. Records are never pruned while
/// they can still prove replay safety: at the cap a new call is refused.
pub const MAX_CALL_RECORDS: usize = 16;
/// Maximum outstanding approval bindings per session.
pub const MAX_PENDING_APPROVALS: usize = 8;
/// Upper bound of one private delegation document.
const MAX_DOCUMENT_BYTES: usize = 1024 * 1024;
/// Maximum active harness processes across the service; no call waits.
pub const MAX_ACTIVE_PROCESSES: usize = 4;
/// Cap of one delegated run.
pub const DELEGATION_DEADLINE_MS: u64 = 120_000;
/// Bounded approval preview budget.
const MAX_PREVIEW_BYTES: usize = 2048;
/// Metadata key owning every private delegation record in one session.
const METADATA_KEY: &str = "acp_delegation";
/// Bounded retries of a lost compare-and-swap.
const CAS_ATTEMPTS: usize = 8;

/// Closed delegation status surface.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AcpDelegationStatus {
    Completed,
    Busy,
    Denied,
    Timeout,
    Cancelled,
    Failed,
    Indeterminate,
}

impl AcpDelegationStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Completed => "completed",
            Self::Busy => "busy",
            Self::Denied => "denied",
            Self::Timeout => "timeout",
            Self::Cancelled => "cancelled",
            Self::Failed => "failed",
            Self::Indeterminate => "indeterminate",
        }
    }
}

/// One delegated task, exactly as the host typed it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AcpDelegationRequest {
    pub harness_id: String,
    pub task: String,
}

/// Turn outcome handed back to the main tool loop.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AcpDelegationResult {
    pub harness_id: String,
    pub status: AcpDelegationStatus,
    pub text: String,
    pub stop_reason: Option<AcpStopReason>,
    pub truncated: bool,
    pub code: Option<&'static str>,
    /// True when the exact call was already settled and this result is the
    /// durable replay rather than a new delegation.
    pub replayed: bool,
}

impl AcpDelegationResult {
    fn refusal(harness_id: &str, status: AcpDelegationStatus, code: &'static str) -> Self {
        Self {
            harness_id: harness_id.to_string(),
            status,
            text: String::new(),
            stop_reason: None,
            truncated: false,
            code: Some(code),
            replayed: false,
        }
    }

    fn settled(
        harness_id: &str,
        status: AcpDelegationStatus,
        text: String,
        stop_reason: Option<AcpStopReason>,
        truncated: bool,
        code: Option<&'static str>,
        replayed: bool,
    ) -> Self {
        Self {
            harness_id: harness_id.to_string(),
            status,
            text,
            stop_reason,
            truncated,
            code,
            replayed,
        }
    }

    /// Bounded JSON envelope for the tool result path.
    pub fn to_json(&self) -> Value {
        json!({
            "harness_id": self.harness_id,
            "status": self.status.as_str(),
            "text": self.text,
            "stop_reason": self.stop_reason.map(stop_reason_code),
            "truncated": self.truncated,
            "code": self.code.unwrap_or(""),
            "replayed": self.replayed,
        })
    }

    /// The serialized public-boundary envelope, but only when it really fits.
    /// `None` means no ACP JSON may be emitted for this budget.
    pub fn to_json_within(&self, budget: usize) -> Option<Value> {
        (envelope_len(self) <= budget).then(|| self.to_json())
    }

    /// Serialized byte length of the public-boundary envelope.
    pub fn serialized_envelope_bytes(&self) -> usize {
        envelope_len(self)
    }
}

/// Durable approval challenge returned to the approval surface.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AcpApprovalChallenge {
    pub approval_id: String,
    pub preview: String,
    pub expires_at_ms: u64,
}

/// Durable approval witness accepted by [`AcpDelegationPolicy::delegate`].
///
/// Only the ID is caller-supplied: every other fact (run, session, call, tool,
/// arguments, decision, deadline) is re-read from the durable approval row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AcpApprovalWitness {
    pub approval_id: String,
}

impl AcpApprovalWitness {
    pub fn new(approval_id: impl Into<String>) -> Self {
        Self {
            approval_id: approval_id.into(),
        }
    }
}

/// Retained workspace authority of one live admitted run.
///
/// The policy only sees the operations it needs to revalidate the exact grant
/// the run was admitted with; it cannot mint, replace or widen an authority.
pub trait AcpWorkspaceAuthority: Send + Sync {
    fn check(&self) -> Result<(), &'static str>;
    fn revoked(&self) -> bool;
    fn canonical_path(&self) -> &str;
    fn generation(&self) -> u64;
    /// Mutex shared with the production revoke publication. It is only held by
    /// the synchronous spawn commit, never across an await.
    fn spawn_gate(&self) -> Arc<std::sync::Mutex<()>>;
    /// Wakeup published once by this exact authority's explicit revocation.
    ///
    /// `None` means the implementation offers no revocation notification; a
    /// started delegation then observes only the run's cancellation root. A
    /// `Some` receiver resolves when the authority was already revoked and on
    /// every later publication, without polling.
    fn revoked_watch(&self) -> Option<tokio::sync::watch::Receiver<bool>> {
        None
    }
}

/// Authoritative facts of one live run, read from the gateway's admitted run.
///
/// These are the only inputs used for workspace identity, cancellation, the
/// absolute deadline and the reviewer topology. A caller cannot substitute a
/// different cancellation root, workspace or clock.
#[derive(Clone)]
pub struct AcpRunFacts {
    pub session_id: String,
    /// The reviewer sealed at admission (`None` means the configured default).
    pub reviewer: Option<String>,
    pub workspace: Option<Arc<dyn AcpWorkspaceAuthority>>,
    pub cancellation: RunCancellation,
    /// Absolute admitted deadline in wall-clock milliseconds; `0` means the
    /// gateway recorded no deadline and only the delegation cap applies.
    pub deadline_ms: u64,
}

/// One manual approval creation routed through the gateway's live approval
/// surface. The surface owns row insertion and the in-memory preview that the
/// HTTP/Telegram decision endpoint requires.
#[derive(Clone, Debug)]
pub struct AcpApprovalRequest {
    pub run_id: String,
    pub session_id: String,
    pub tool_call_id: String,
    pub approval_id: String,
    pub expires_at_ms: u64,
    /// Full submitted task text plus every summary field; never an excerpt.
    pub preview: String,
}

/// The gateway operations the policy needs. Implemented by `AgentService`; a
/// test cannot fabricate a decision because resolution always goes through the
/// production approval endpoints.
pub trait AcpApprovalGateway: Send + Sync {
    /// Inserts the pending row and binds the exact preview to the live run.
    fn request_manual_approval(&self, request: &AcpApprovalRequest) -> Result<(), &'static str>;
    /// Resolver of an already-approved row, only when it names the manual
    /// user path (`http-bearer` or `telegram:<digits>`) and the run's sealed
    /// reviewer still permits a manual decision.
    fn manual_approval_resolver(
        &self,
        run_id: &str,
        approval_id: &str,
    ) -> Result<String, &'static str>;
    /// Whether the owning run is still live (not terminal, not cancelled).
    fn run_active(&self, run_id: &str) -> bool;
    /// Authoritative live facts of one run. `None` means the run is unknown to
    /// this gateway instance.
    fn run_facts(&self, run_id: &str) -> Option<AcpRunFacts>;
    /// Whether the durable store already records this run as terminal.
    ///
    /// The gateway's own restart recovery commits an interrupted active run to
    /// a terminal state; that durable fact is the ownership evidence used to
    /// reclaim a lease left by a previous process.
    fn durable_run_terminal(&self, run_id: &str) -> Result<bool, &'static str>;

    /// Returns only the retained owner, limits and read authority of this run.
    #[cfg(target_os = "linux")]
    #[doc(hidden)]
    fn delegated_read_tools(
        &self,
        _scope: &AcpDelegationScope,
        _deadline: Instant,
        _reads: bool,
        _actions: bool,
    ) -> Option<DelegatedReadTools> {
        None
    }
}

#[cfg(target_os = "linux")]
#[doc(hidden)]
pub struct DelegatedReadTools {
    pub(crate) config: crate::mcp::executor::McpToolExecutorConfig,
    pub(crate) authority: crate::mcp::executor::DelegatedReadAuthority,
    pub(crate) parent: Arc<crate::capabilities::CapabilityLifecycle>,
    pub(crate) actions: Option<Arc<super::acp_actions::DelegatedActions>>,
    pub(crate) reads: bool,
}

/// Exact durable identity of one delegation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AcpDelegationScope {
    pub run_id: String,
    pub session_id: String,
    pub tool_call_id: String,
}

/// Why a delegation was refused before any successful settlement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AcpPolicyRefusal {
    Denied(&'static str),
    Busy(&'static str),
    Failed(&'static str),
    TimedOut(&'static str),
}

impl AcpPolicyRefusal {
    pub fn status(self) -> AcpDelegationStatus {
        match self {
            Self::Denied(_) => AcpDelegationStatus::Denied,
            Self::Busy(_) => AcpDelegationStatus::Busy,
            Self::Failed(_) => AcpDelegationStatus::Failed,
            Self::TimedOut(_) => AcpDelegationStatus::Timeout,
        }
    }

    pub fn code(self) -> &'static str {
        match self {
            Self::Denied(code) | Self::Busy(code) | Self::Failed(code) | Self::TimedOut(code) => {
                code
            }
        }
    }
}

/// Test-only fault cut driven at the recovery boundaries. The policy closes
/// the child and then leaves the durable phase where a crash there would.
#[cfg(feature = "workspace-io-fault")]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AcpPolicyFault {
    #[default]
    None,
    /// The durable prepare committed, but the process was never launched.
    AfterPrepareBeforeSpawn,
    /// `session/new` may have run; the peer ID was never persisted.
    AfterSessionCreate,
    /// The peer ID is persisted; the prompt send intent was never written.
    AfterSessionPersisted,
    /// A restore of an already-bound session succeeded, but the prompt send
    /// intent was never written. This is a recoverable interruption.
    AfterRestoreBeforeIntent,
    /// The prompt may have run; no settlement was written.
    AfterPromptPublished,
    /// The cleanup was confirmed but settlement is deferred to the real
    /// supervisor observer instead of the inline report.
    DeferToObserver,
    /// The cleanup observer ended without any report.
    CleanupObserverLost,
    /// The cleanup report arrived explicitly unconfirmed.
    CleanupUnconfirmed,
}

struct HarnessLaunch {
    command: PathBuf,
    arguments: Vec<OsString>,
    forward_rss_tools: bool,
    forward_rss_actions: bool,
    /// Immutable identity compared on every later call.
    fingerprint: String,
}

struct PolicyInner {
    persistence: Arc<GatewayPersistence>,
    gateway: Arc<dyn AcpApprovalGateway>,
    harnesses: BTreeMap<String, HarnessLaunch>,
    allowed_roots: Vec<PathBuf>,
    max_result_bytes: usize,
    quota: Arc<Semaphore>,
    /// Slots whose cleanup could not be proven. They stay charged for the rest
    /// of the service lifetime; the entry owns the permit explicitly.
    quarantine: Mutex<Vec<QuarantinedSlot>>,
    per_run: Arc<Mutex<HashSet<String>>>,
    gates: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    #[cfg(feature = "workspace-io-fault")]
    fault: Mutex<AcpPolicyFault>,
    #[cfg(feature = "workspace-io-fault")]
    pre_spawn_hook: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    /// Test-only hook at the final commit point: after every async storage
    /// read and immediately before the arbitration locks.
    #[cfg(feature = "workspace-io-fault")]
    commit_hook: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    /// Test-only hook inside the arbitration locks, immediately before the
    /// synchronous process creation.
    #[cfg(feature = "workspace-io-fault")]
    fence_hook: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    /// Test-only one-shot observation immediately before the first CAS attempt.
    #[cfg(feature = "workspace-io-fault")]
    cas_hook: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    /// Test-only rendezvous: the spawned cleanup observer signals entry and
    /// waits for release before settling, so a test can prove ownership while
    /// the observer is still holding it.
    #[cfg(feature = "workspace-io-fault")]
    cleanup_hold: Mutex<Option<(Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>>,
}

/// Installed delegation policy. Cloning shares the same durable gates.
#[derive(Clone)]
pub struct AcpDelegationPolicy {
    inner: Arc<PolicyInner>,
}

impl AcpDelegationPolicy {
    /// Builds the immutable launch table from the already validated config.
    ///
    /// An empty table yields `None`: the capability stays disabled and no
    /// entry point is registered. Every entry is also checked as a launchable
    /// executable here, before any listener or delegation exists.
    pub fn install(
        config: &ConfigFile,
        persistence: Arc<GatewayPersistence>,
        gateway: Arc<dyn AcpApprovalGateway>,
    ) -> Result<Option<Self>, String> {
        if config.acp_harnesses.is_empty() {
            return Ok(None);
        }
        if config.acp_harnesses.len() > MAX_ACP_HARNESSES {
            return Err("agent acp_harnesses exceeds the configured bound".to_string());
        }
        let mut harnesses = BTreeMap::new();
        for harness in &config.acp_harnesses {
            let launch = build_launch(harness)?;
            harnesses.insert(harness.id.clone(), launch);
        }
        let max_result_bytes = config
            .agent
            .max_tool_output_bytes
            .min(crate::acp::delegated_client::MAX_RESULT_TEXT_BYTES);
        Ok(Some(Self {
            inner: Arc::new(PolicyInner {
                persistence,
                gateway,
                harnesses,
                allowed_roots: config.workspaces.allowed_roots.clone(),
                max_result_bytes,
                quota: Arc::new(Semaphore::new(MAX_ACTIVE_PROCESSES)),
                quarantine: Mutex::new(Vec::new()),
                per_run: Arc::new(Mutex::new(HashSet::new())),
                gates: Mutex::new(HashMap::new()),
                #[cfg(feature = "workspace-io-fault")]
                fault: Mutex::new(AcpPolicyFault::None),
                #[cfg(feature = "workspace-io-fault")]
                pre_spawn_hook: Mutex::new(None),
                #[cfg(feature = "workspace-io-fault")]
                commit_hook: Mutex::new(None),
                #[cfg(feature = "workspace-io-fault")]
                fence_hook: Mutex::new(None),
                #[cfg(feature = "workspace-io-fault")]
                cas_hook: Mutex::new(None),
                #[cfg(feature = "workspace-io-fault")]
                cleanup_hold: Mutex::new(None),
            }),
        }))
    }

    /// Configured logical IDs, in stable order.
    pub fn harness_ids(&self) -> Vec<String> {
        self.inner.harnesses.keys().cloned().collect()
    }

    /// Free process slots of the service-wide delegation quota.
    pub fn available_processes(&self) -> usize {
        self.inner.quota.available_permits()
    }

    /// A call whose smallest possible complete result or typed refusal cannot
    /// fit the run's tool-output budget can never deliver anything. It is
    /// refused before an approval row or a process exists, and the refusal is
    /// typed rather than an oversized ACP JSON envelope.
    fn require_deliverable_budget(&self, harness_id: &str) -> Result<(), AcpPolicyRefusal> {
        if minimum_deliverable_envelope_bytes(harness_id) > self.inner.max_result_bytes {
            return Err(AcpPolicyRefusal::Failed("acp_delegation_budget"));
        }
        Ok(())
    }

    #[cfg(feature = "workspace-io-fault")]
    pub fn arm_fault(&self, fault: AcpPolicyFault) {
        *self.inner.fault.lock().expect("acp policy fault") = fault;
    }

    /// Test-only hook invoked after the durable pre-spawn prepare and before
    /// the process is launched, so a cancellation can be observed at the exact
    /// last boundary.
    #[cfg(feature = "workspace-io-fault")]
    pub fn arm_pre_spawn_hook(&self, hook: impl Fn() + Send + Sync + 'static) {
        *self
            .inner
            .pre_spawn_hook
            .lock()
            .expect("acp pre-spawn hook") = Some(Arc::new(hook));
    }

    /// Test-only hook at the final commit point, after the last async read and
    /// before the arbitration locks.
    #[cfg(feature = "workspace-io-fault")]
    pub fn arm_commit_hook(&self, hook: impl Fn() + Send + Sync + 'static) {
        *self.inner.commit_hook.lock().expect("acp commit hook") = Some(Arc::new(hook));
    }

    /// Test-only hook inside the arbitration locks, immediately before the
    /// synchronous process creation.
    #[cfg(feature = "workspace-io-fault")]
    pub fn arm_fence_hook(&self, hook: impl Fn() + Send + Sync + 'static) {
        *self.inner.fence_hook.lock().expect("acp fence hook") = Some(Arc::new(hook));
    }

    /// Test-only one-shot hook invoked after the authoritative read and before
    /// the first conditional write of one mutation.
    #[cfg(feature = "workspace-io-fault")]
    pub fn arm_cas_hook(&self, hook: impl Fn() + Send + Sync + 'static) {
        *self.inner.cas_hook.lock().expect("acp cas hook") = Some(Arc::new(hook));
    }

    /// Test-only rendezvous around the spawned cleanup settlement. The returned
    /// `entered` notification fires once the observer task owns the permit and
    /// the proof; `release` lets it continue.
    #[cfg(feature = "workspace-io-fault")]
    pub fn arm_cleanup_hold(
        &self,
        entered: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Notify>,
    ) {
        *self.inner.cleanup_hold.lock().expect("acp cleanup hold") = Some((entered, release));
    }

    #[cfg(feature = "workspace-io-fault")]
    fn run_cas_hook(&self) {
        let hook = self.inner.cas_hook.lock().expect("acp cas hook").take();
        if let Some(hook) = hook {
            hook();
        }
    }

    #[cfg(feature = "workspace-io-fault")]
    fn take_cleanup_fault(&self) -> Option<AcpPolicyFault> {
        let mut fault = self.inner.fault.lock().expect("acp policy fault");
        match *fault {
            AcpPolicyFault::CleanupObserverLost | AcpPolicyFault::CleanupUnconfirmed => {
                let taken = *fault;
                *fault = AcpPolicyFault::None;
                Some(taken)
            }
            _ => None,
        }
    }

    #[cfg(feature = "workspace-io-fault")]
    fn take_fault(&self, expected: AcpPolicyFault) -> bool {
        let mut fault = self.inner.fault.lock().expect("acp policy fault");
        if *fault == expected {
            *fault = AcpPolicyFault::None;
            true
        } else {
            false
        }
    }

    #[cfg(feature = "workspace-io-fault")]
    fn run_pre_spawn_hook(&self) {
        let hook = self
            .inner
            .pre_spawn_hook
            .lock()
            .expect("acp pre-spawn hook")
            .take();
        if let Some(hook) = hook {
            hook();
        }
    }

    #[cfg(feature = "workspace-io-fault")]
    fn run_commit_hook(&self) {
        let hook = self
            .inner
            .commit_hook
            .lock()
            .expect("acp commit hook")
            .take();
        if let Some(hook) = hook {
            hook();
        }
    }

    #[cfg(feature = "workspace-io-fault")]
    fn take_fence_hook(&self) -> Option<Arc<dyn Fn() + Send + Sync>> {
        self.inner.fence_hook.lock().expect("acp fence hook").take()
    }

    /// Durable settlement classification of one call.
    ///
    /// `NotStarted` means no call record exists at all. A prepared or creating
    /// call may already have spawned a process or created a peer session and is
    /// therefore `Indeterminate`; `Settled` means the recorded outcome is
    /// authoritative.
    pub async fn call_settlement(
        &self,
        session_id: &str,
        call_id: &str,
    ) -> Result<crate::effects::DelegationSettlement, AcpPolicyRefusal> {
        let snapshot = self.read_session(session_id).await?;
        let doc = PinDocument::from_metadata(snapshot.metadata.as_deref());
        Ok(doc
            .calls
            .get(call_id)
            .map(|call| call.phase.settlement())
            .unwrap_or(crate::effects::DelegationSettlement::NotStarted))
    }

    /// Creates the durable pending approval for one exact delegation through
    /// the gateway's real manual approval surface.
    ///
    /// The preview repeats the complete submitted task and every summary field;
    /// it is refused before a row exists when it cannot fit the approval
    /// surface's bounded preview.
    pub async fn request_approval(
        &self,
        scope: &AcpDelegationScope,
        request: &AcpDelegationRequest,
    ) -> Result<AcpApprovalChallenge, AcpPolicyRefusal> {
        validate_request(request)?;
        let Some(launch) = self.inner.harnesses.get(&request.harness_id) else {
            return Err(AcpPolicyRefusal::Denied("acp_harness_unknown"));
        };
        self.require_deliverable_budget(&request.harness_id)?;
        let facts = self
            .inner
            .gateway
            .run_facts(&scope.run_id)
            .ok_or(AcpPolicyRefusal::Denied("acp_run_inactive"))?;
        if facts.session_id != scope.session_id {
            return Err(AcpPolicyRefusal::Denied("acp_binding_mismatch"));
        }
        if facts.cancellation.requested().is_some() {
            return Err(AcpPolicyRefusal::Denied("acp_delegation_cancelled"));
        }
        if !self.inner.gateway.run_active(&scope.run_id) {
            return Err(AcpPolicyRefusal::Denied("acp_run_inactive"));
        }
        let snapshot = self.read_session(&scope.session_id).await?;
        let workspace = admitted_workspace(&facts, &self.inner.allowed_roots)?;
        let doc = PinDocument::from_metadata(snapshot.metadata.as_deref());
        let pin = doc.pins.get(&request.harness_id);
        let pin_version = pin.map(|pin| pin.version).unwrap_or(0);
        let new_session = pin
            .and_then(|pin| pin.external_session_id.as_ref())
            .is_none();
        let approval_id = approval_id(&scope.run_id, &scope.tool_call_id)?;
        let now_ms = crate::domain::timestamp();
        let expires_at_ms = effective_deadline_ms(run_deadline_ms(&facts), now_ms);
        if expires_at_ms <= now_ms {
            return Err(AcpPolicyRefusal::Denied("acp_delegation_deadline"));
        }
        let preview = build_preview(
            &request.harness_id,
            &workspace.path,
            new_session,
            &request.task,
            launch.forward_rss_tools,
            launch.forward_rss_actions,
        )?;
        let binding = ApprovalBinding {
            run_id: scope.run_id.clone(),
            session_id: scope.session_id.clone(),
            session_identity: snapshot.identity(),
            tool_call_id: scope.tool_call_id.clone(),
            harness_id: request.harness_id.clone(),
            task: request.task.clone(),
            launch: launch.fingerprint.clone(),
            workspace: workspace.path.clone(),
            workspace_generation: workspace.generation,
            owner: snapshot.owner.clone(),
            toolset_hash: snapshot.toolset_hash.clone(),
            pin_version,
            new_session,
            expires_at_ms,
        };
        let key = approval_id.clone();
        let stored = binding.clone();
        let approval_identity = snapshot.identity();
        self.mutate(
            &scope.session_id,
            &approval_identity,
            move |doc, snapshot| {
                if snapshot.owner != stored.owner {
                    return Err(AcpPolicyRefusal::Denied("acp_binding_mismatch"));
                }
                if snapshot.identity() != stored.session_identity {
                    return Err(AcpPolicyRefusal::Denied("acp_session_identity_changed"));
                }
                doc.expire_approvals(now_ms);
                if let Some(existing) = doc.pending_approvals.get(&key) {
                    return if existing == &stored {
                        Ok(None)
                    } else {
                        Err(AcpPolicyRefusal::Denied("acp_approval_stale"))
                    };
                }
                if doc.pending_approvals.len() >= MAX_PENDING_APPROVALS {
                    return Err(AcpPolicyRefusal::Failed("acp_approval_capacity"));
                }
                doc.pending_approvals.insert(key.clone(), stored.clone());
                Ok(None)
            },
        )
        .await?;
        let gateway = self.inner.gateway.clone();
        let surface_request = AcpApprovalRequest {
            run_id: scope.run_id.clone(),
            session_id: scope.session_id.clone(),
            tool_call_id: scope.tool_call_id.clone(),
            approval_id: approval_id.clone(),
            expires_at_ms,
            preview: preview.clone(),
        };
        match blocking_gateway(move || gateway.request_manual_approval(&surface_request)).await {
            Ok(()) => Ok(AcpApprovalChallenge {
                approval_id,
                preview,
                expires_at_ms,
            }),
            Err(refusal) => Err(refusal),
        }
    }

    /// Executes one approved delegation.
    ///
    /// The call runs on its own task and owns its charged slot, per-run
    /// admission and pin gate from before the spawn commit. Dropping this
    /// future detaches the work: a call that may already have started keeps
    /// its capacity until real cleanup settles it, and one that has not
    /// reached the process-creation boundary settles as cancelled instead of
    /// spawning for an absent caller.
    ///
    /// Every refusal before the spawn point returns without creating a process.
    pub async fn delegate(
        &self,
        scope: &AcpDelegationScope,
        request: &AcpDelegationRequest,
        witness: &AcpApprovalWitness,
    ) -> AcpDelegationResult {
        let harness_id = request.harness_id.clone();
        if self.require_deliverable_budget(&harness_id).is_err() {
            return AcpDelegationResult::refusal(
                &harness_id,
                AcpDelegationStatus::Failed,
                "acp_delegation_budget",
            );
        }
        let abandoned = Arc::new(AtomicBool::new(false));
        // Dropping this guard marks the caller as gone. It must exist before
        // the await: a call that has not yet passed the final launch predicate
        // then settles without spawning, while one that already did keeps
        // running under its own ownership.
        let _abandon_on_drop = AbandonOnDrop(Arc::clone(&abandoned));
        let policy = self.clone();
        let scope = scope.clone();
        let request = request.clone();
        let witness = witness.clone();
        let joined = tokio::spawn(async move {
            policy
                .delegate_inner(&scope, &request, &witness, &abandoned)
                .await
        })
        .await;
        let result = match joined {
            Ok(Ok(result)) => result,
            Ok(Err(refusal)) => {
                AcpDelegationResult::refusal(&harness_id, refusal.status(), refusal.code())
            }
            Err(_) => AcpDelegationResult::refusal(
                &harness_id,
                AcpDelegationStatus::Indeterminate,
                "acp_session_indeterminate",
            ),
        };
        bounded_result(result, self.inner.max_result_bytes)
    }

    async fn delegate_inner(
        &self,
        scope: &AcpDelegationScope,
        request: &AcpDelegationRequest,
        witness: &AcpApprovalWitness,
        abandoned: &Arc<AtomicBool>,
    ) -> Result<AcpDelegationResult, AcpPolicyRefusal> {
        validate_request(request)?;
        let Some(launch) = self.inner.harnesses.get(&request.harness_id) else {
            return Err(AcpPolicyRefusal::Denied("acp_harness_unknown"));
        };
        self.require_deliverable_budget(&request.harness_id)?;
        let facts = self
            .inner
            .gateway
            .run_facts(&scope.run_id)
            .ok_or(AcpPolicyRefusal::Denied("acp_run_inactive"))?;
        if facts.session_id != scope.session_id {
            return Err(AcpPolicyRefusal::Denied("acp_binding_mismatch"));
        }
        // A settled call is a durable replay, not a new delegation: it must
        // remain readable while this run's admission slot is handed to a
        // cleanup owner.
        let initial = self.read_session(&scope.session_id).await?;
        let initial_identity = initial.identity();
        let initial_doc = PinDocument::from_metadata(initial.metadata.as_deref());
        if let Some(existing) = initial_doc.calls.get(&scope.tool_call_id) {
            if existing.phase == CallPhase::Settled {
                let outcome = existing
                    .outcome
                    .clone()
                    .ok_or(AcpPolicyRefusal::Failed("acp_call_record_invalid"))?;
                self.check_live_run(scope, &facts)?;
                self.verify_replay(existing, scope, request, witness, &initial, &facts, launch)
                    .await?;
                return Ok(outcome.to_result(&request.harness_id, true));
            }
            return Err(AcpPolicyRefusal::Denied("acp_call_indeterminate"));
        }
        let gate = self.pin_gate(&scope.session_id, &request.harness_id);
        // A conflicting call is refused immediately: there is no wait queue.
        let _pin_guard = match gate.try_lock() {
            Ok(guard) => guard,
            Err(_) => return Err(AcpPolicyRefusal::Busy("acp_delegation_busy")),
        };
        // One delegation per run, also refused rather than queued.
        {
            let mut per_run = self.inner.per_run.lock().expect("acp per-run gate");
            if !per_run.insert(scope.run_id.clone()) {
                return Err(AcpPolicyRefusal::Busy("acp_delegation_busy"));
            }
        }
        let run_guard = RunGate {
            runs: Arc::clone(&self.inner.per_run),
            run_id: scope.run_id.clone(),
        };
        // A competing call must fail at the run gate, before taking the
        // cancellation mutex held by the owner during spawn arbitration.
        self.check_live_run(scope, &facts)?;
        let cancellation = facts.cancellation.clone();

        let mut snapshot = self.read_session(&scope.session_id).await?;
        if snapshot.identity() != initial_identity {
            return Err(AcpPolicyRefusal::Denied("acp_session_identity_changed"));
        }
        let original_identity = initial_identity;
        let workspace = admitted_workspace(&facts, &self.inner.allowed_roots)?;
        let doc = PinDocument::from_metadata(snapshot.metadata.as_deref());

        if let Some(existing) = doc.calls.get(&scope.tool_call_id) {
            if existing.phase == CallPhase::Settled {
                let outcome = existing
                    .outcome
                    .clone()
                    .ok_or(AcpPolicyRefusal::Failed("acp_call_record_invalid"))?;
                self.verify_replay(existing, scope, request, witness, &snapshot, &facts, launch)
                    .await?;
                return Ok(outcome.to_result(&request.harness_id, true));
            }
            // The exact call already reached an unrecoverable phase: never
            // restart it, and never let a second delivery look like a retry.
            return Err(AcpPolicyRefusal::Denied("acp_call_indeterminate"));
        }

        let pin_version = doc
            .pins
            .get(&request.harness_id)
            .map(|pin| pin.version)
            .unwrap_or(0);
        // A replay of this exact settled call was already returned above and
        // never spawns. Pin ownership and takeover are decided below.
        let mut stale_call: Option<String> = None;
        if let Some(pin) = doc.pins.get(&request.harness_id) {
            if pin.owner != snapshot.owner
                || pin.workspace != workspace.path
                || pin.workspace_generation != workspace.generation
                || pin.launch != launch.fingerprint
            {
                return Err(AcpPolicyRefusal::Denied("acp_binding_mismatch"));
            }
            if pin.phase.blocks_new_calls() {
                return Err(AcpPolicyRefusal::Failed("acp_session_indeterminate"));
            }
            if let Some(lease) = pin.active.as_ref() {
                // A free in-process gate proves nothing about another process.
                // Reclaim only a call whose own run the durable store already
                // records as terminal, and only when its phase means the peer
                // session may be restored without replaying a prompt.
                if lease.call_id == scope.tool_call_id {
                    return Err(AcpPolicyRefusal::Busy("acp_delegation_busy"));
                }
                let reclaimable = !pin.cleanup_pending
                    && doc.calls.get(&lease.call_id).is_some_and(|call| {
                        call.cleanup_confirmed
                            && matches!(call.phase, CallPhase::SessionBound | CallPhase::Restoring)
                    });
                if !reclaimable {
                    return Err(AcpPolicyRefusal::Failed("acp_session_indeterminate"));
                }
                let owned_run = lease.run_id.clone();
                let gateway = self.inner.gateway.clone();
                let terminal =
                    blocking_gateway(move || gateway.durable_run_terminal(&owned_run)).await?;
                if !terminal {
                    return Err(AcpPolicyRefusal::Failed("acp_session_indeterminate"));
                }
                stale_call = Some(lease.call_id.clone());
            }
        }

        // The approval is revalidated against the current immutable config, the
        // current pin version, the admitted workspace and the exact call.
        self.validate_witness(witness, scope, request, &snapshot, &facts)
            .await?;
        if pin_version
            != doc
                .pins
                .get(&request.harness_id)
                .map(|pin| pin.version)
                .unwrap_or(0)
        {
            return Err(AcpPolicyRefusal::Denied("acp_approval_stale"));
        }
        let deadline = frozen_deadline(&facts);
        if Instant::now() >= deadline {
            return Err(AcpPolicyRefusal::TimedOut("acp_delegation_deadline"));
        }
        let permit = self
            .inner
            .quota
            .clone()
            .try_acquire_owned()
            .map_err(|_| AcpPolicyRefusal::Busy("acp_delegation_capacity"))?;

        // Acquiring the permit is a real boundary: re-read the authoritative
        // session and revalidate the run, approval and deadline before the
        // durable preparation.
        snapshot = self.read_session(&scope.session_id).await?;
        if snapshot.identity() != original_identity {
            return Err(AcpPolicyRefusal::Denied("acp_session_identity_changed"));
        }
        let workspace = admitted_workspace(&facts, &self.inner.allowed_roots)?;
        let doc = PinDocument::from_metadata(snapshot.metadata.as_deref());
        let current_pin_version = doc
            .pins
            .get(&request.harness_id)
            .map(|pin| pin.version)
            .unwrap_or(0);
        if current_pin_version != pin_version {
            return Err(AcpPolicyRefusal::Denied("acp_approval_stale"));
        }
        if !self.inner.gateway.run_active(&scope.run_id) {
            return Err(AcpPolicyRefusal::Denied("acp_run_inactive"));
        }
        if cancellation.requested().is_some() {
            return Err(AcpPolicyRefusal::Denied("acp_delegation_cancelled"));
        }
        let witness_facts = self
            .validate_witness(witness, scope, request, &snapshot, &facts)
            .await?;
        if Instant::now() >= deadline {
            return Err(AcpPolicyRefusal::Failed("acp_delegation_deadline"));
        }

        let binding = ApprovalBinding {
            run_id: scope.run_id.clone(),
            session_id: scope.session_id.clone(),
            session_identity: snapshot.identity(),
            tool_call_id: scope.tool_call_id.clone(),
            harness_id: request.harness_id.clone(),
            task: request.task.clone(),
            launch: launch.fingerprint.clone(),
            workspace: workspace.path.clone(),
            workspace_generation: workspace.generation,
            owner: snapshot.owner.clone(),
            toolset_hash: snapshot.toolset_hash.clone(),
            pin_version,
            new_session: doc
                .pins
                .get(&request.harness_id)
                .and_then(|pin| pin.external_session_id.as_ref())
                .is_none(),
            expires_at_ms: witness_facts.expires_at_ms,
        };

        // Durable preparation: consume the approval binding, insert the
        // prepared call and take the lease in one conditional write.
        let call = AcpCallRecord {
            call_id: scope.tool_call_id.clone(),
            run_id: scope.run_id.clone(),
            session_identity: original_identity.clone(),
            harness_id: request.harness_id.clone(),
            approval_id: witness.approval_id.clone(),
            approval_resolver: Some(witness_facts.resolver.clone()),
            task: request.task.clone(),
            launch: launch.fingerprint.clone(),
            workspace: workspace.path.clone(),
            workspace_generation: workspace.generation,
            owner: snapshot.owner.clone(),
            toolset_hash: snapshot.toolset_hash.clone(),
            pin_version_at_start: pin_version,
            phase: CallPhase::Prepared,
            cleanup_confirmed: false,
            outcome: None,
            prompt_intent_at_ms: 0,
        };
        let expected_binding = binding.clone();
        let harness_id = request.harness_id.clone();
        let call_id = scope.tool_call_id.clone();
        let approval_key = witness.approval_id.clone();
        let owner = snapshot.owner.clone();
        let run_id = scope.run_id.clone();
        let prepare_workspace = workspace.clone();
        let prepare_identity = original_identity.clone();
        let (prepared_snapshot, _) = self
            .mutate(
                &scope.session_id,
                &original_identity,
                move |doc, snapshot| {
                    if snapshot.owner != owner {
                        return Err(AcpPolicyRefusal::Denied("acp_binding_mismatch"));
                    }
                    if snapshot.identity() != prepare_identity {
                        return Err(AcpPolicyRefusal::Denied("acp_session_identity_changed"));
                    }
                    if !doc.pins.contains_key(&harness_id)
                        && doc.pins.len() >= MAX_BINDINGS_PER_SESSION
                    {
                        return Err(AcpPolicyRefusal::Failed("acp_delegation_retention"));
                    }
                    if doc.calls.len() >= MAX_CALL_RECORDS {
                        return Err(AcpPolicyRefusal::Failed("acp_delegation_retention"));
                    }
                    let pin = doc.pins.entry(harness_id.clone()).or_insert_with(|| {
                        AcpPin::new(
                            owner.clone(),
                            &prepare_workspace,
                            launch.fingerprint.clone(),
                        )
                    });
                    if pin.owner != owner
                        || pin.workspace != prepare_workspace.path
                        || pin.workspace_generation != prepare_workspace.generation
                        || pin.launch != launch.fingerprint
                    {
                        return Err(AcpPolicyRefusal::Denied("acp_binding_mismatch"));
                    }
                    if pin.phase.blocks_new_calls() {
                        return Err(AcpPolicyRefusal::Failed("acp_session_indeterminate"));
                    }
                    let mut lease_guard = None;
                    let doc_calls = &mut doc.calls;
                    if let Some(active) = pin.active.clone() {
                        // The takeover must name the exact interruption proven
                        // above; a newer owner is never displaced by this write.
                        if stale_call.as_deref() != Some(active.call_id.as_str())
                            || pin.cleanup_pending
                        {
                            return Err(AcpPolicyRefusal::Failed("acp_session_indeterminate"));
                        }
                        let Some(interrupted) = doc_calls.get_mut(&active.call_id) else {
                            return Err(AcpPolicyRefusal::Failed("acp_session_indeterminate"));
                        };
                        if !matches!(
                            interrupted.phase,
                            CallPhase::SessionBound | CallPhase::Restoring
                        ) {
                            return Err(AcpPolicyRefusal::Failed("acp_session_indeterminate"));
                        }
                        // The old call is settled in the same durable write that
                        // reserves the new one; it is never replayed.
                        interrupted.phase = CallPhase::Settled;
                        interrupted.outcome = Some(SettledOutcome {
                            status: AcpDelegationStatus::Indeterminate,
                            text: String::new(),
                            stop_reason: None,
                            truncated: false,
                            code: Some("acp_call_interrupted".to_string()),
                        });
                        lease_guard = Some((harness_id.clone(), active.call_id.clone()));
                    } else if stale_call.is_some() {
                        return Err(AcpPolicyRefusal::Failed("acp_session_indeterminate"));
                    }
                    let Some(binding) = doc.pending_approvals.get(&approval_key) else {
                        return Err(AcpPolicyRefusal::Denied("acp_approval_stale"));
                    };
                    if binding != &expected_binding || binding.pin_version != pin.version {
                        return Err(AcpPolicyRefusal::Denied("acp_approval_stale"));
                    }
                    if binding.expires_at_ms <= crate::domain::timestamp() {
                        return Err(AcpPolicyRefusal::Denied("acp_approval_expired"));
                    }
                    // Consumption and preparation are the same durable write.
                    doc.pending_approvals.remove(&approval_key);
                    doc_calls.insert(call_id.clone(), call.clone());
                    pin.active = Some(ActiveLease {
                        call_id: call_id.clone(),
                        run_id: run_id.clone(),
                        expires_at_ms: crate::domain::timestamp() + DELEGATION_DEADLINE_MS,
                    });
                    pin.cleanup_pending = false;
                    pin.version += 1;
                    Ok(lease_guard)
                },
            )
            .await?;
        snapshot = prepared_snapshot;
        let permit = CallPermit::new(
            Arc::clone(&self.inner),
            format!("{}:{}", scope.session_id, request.harness_id),
            scope.tool_call_id.clone(),
            run_guard,
            permit,
        );

        #[cfg(feature = "workspace-io-fault")]
        if self.take_fault(AcpPolicyFault::AfterPrepareBeforeSpawn) {
            // A crash here leaves the exact call `prepared` with its lease.
            // It is never reported as not started and never re-executed.
            self.quarantine_ownership(permit);
            return Err(AcpPolicyRefusal::Failed("acp_session_indeterminate"));
        }

        // The durable write is authoritative; confirm the lease that will
        // guard the process and reject a concurrently replaced document.
        if !self.lease_names(&snapshot, &request.harness_id, &scope.tool_call_id) {
            return Err(AcpPolicyRefusal::Failed("acp_storage_conflict"));
        }

        // Last boundary before spawn. The test hook lands exactly here so a
        // stop, a revocation or an elapsed clock can be applied before the
        // arbitration below.
        #[cfg(feature = "workspace-io-fault")]
        self.run_pre_spawn_hook();

        // Fresh authoritative reads: the durable session identity and lease,
        // then the manual witness. These are the last storage waits.
        let fresh = self.read_session(&scope.session_id).await?;
        if fresh.identity() != original_identity {
            return self
                .abort_pre_spawn(
                    scope,
                    request,
                    &original_identity,
                    fresh,
                    permit,
                    AcpDelegationStatus::Denied,
                    "acp_session_identity_changed",
                )
                .await;
        }
        if !self.lease_names(&fresh, &request.harness_id, &scope.tool_call_id) {
            return self
                .abort_pre_spawn(
                    scope,
                    request,
                    &original_identity,
                    fresh,
                    permit,
                    AcpDelegationStatus::Failed,
                    "acp_storage_conflict",
                )
                .await;
        }
        if let Err(refusal) = self
            .validate_witness(witness, scope, request, &fresh, &facts)
            .await
        {
            return self
                .abort_pre_spawn(
                    scope,
                    request,
                    &original_identity,
                    fresh,
                    permit,
                    refusal.status(),
                    refusal.code(),
                )
                .await;
        }
        // Re-read the live run facts after the last storage wait. The
        // cancellation root, reviewer, workspace authority and admitted
        // deadline are the gateway's, never the caller's.
        let Some(live) = self.inner.gateway.run_facts(&scope.run_id) else {
            return self
                .abort_pre_spawn(
                    scope,
                    request,
                    &original_identity,
                    fresh,
                    permit,
                    AcpDelegationStatus::Denied,
                    "acp_run_inactive",
                )
                .await;
        };
        if live.session_id != facts.session_id || live.reviewer != facts.reviewer {
            return self
                .abort_pre_spawn(
                    scope,
                    request,
                    &original_identity,
                    fresh,
                    permit,
                    AcpDelegationStatus::Denied,
                    "acp_binding_mismatch",
                )
                .await;
        }
        // The frozen deadline stays authoritative: the live read above can
        // never extend it.
        snapshot = fresh;

        // Final commit point. Every asynchronous storage read is finished;
        // the hook lands exactly before the arbitration locks.
        #[cfg(feature = "workspace-io-fault")]
        self.run_commit_hook();

        let launch_handle = AcpDelegationLaunch::new(
            launch.command.clone(),
            launch.arguments.clone(),
            workspace.path.clone(),
        )
        .map_err(|_| AcpPolicyRefusal::Failed("acp_delegation_invalid_launch"))?;

        let spawned = match self
            .commit_spawn(
                scope,
                request,
                witness,
                &original_identity,
                &facts,
                &workspace,
                launch_handle,
                deadline,
                Arc::clone(abandoned),
            )
            .await
        {
            Ok(Ok(client)) => client,
            Ok(Err((status, code))) => {
                return self
                    .abort_pre_spawn(
                        scope,
                        request,
                        &original_identity,
                        snapshot,
                        permit,
                        status,
                        code,
                    )
                    .await;
            }
            Err(refusal) => return Err(refusal),
        };

        self.run_call(
            scope,
            request,
            &original_identity,
            spawned,
            cancellation.clone(),
            facts.workspace.clone(),
            witness_facts.expires_at_ms,
            &mut snapshot,
            permit,
        )
        .await
    }

    fn check_live_run(
        &self,
        scope: &AcpDelegationScope,
        facts: &AcpRunFacts,
    ) -> Result<(), AcpPolicyRefusal> {
        if facts.cancellation.requested().is_some() {
            return Err(AcpPolicyRefusal::Denied("acp_delegation_cancelled"));
        }
        if !self.inner.gateway.run_active(&scope.run_id) {
            return Err(AcpPolicyRefusal::Denied("acp_run_inactive"));
        }
        Ok(())
    }

    /// The single synchronous spawn commit.
    ///
    /// The durable session identity, the approval row and the delegation lease
    /// are re-read while holding the same gates their writers use, then the
    /// process is created without releasing them. A stop, revoke, session
    /// replacement or expired approval that already happened is therefore
    /// observed here with zero spawns; one that happens afterwards waits until
    /// the process exists and follows the normal cancel/cleanup path.
    #[allow(clippy::too_many_arguments)]
    async fn commit_spawn(
        &self,
        scope: &AcpDelegationScope,
        request: &AcpDelegationRequest,
        witness: &AcpApprovalWitness,
        identity: &SessionIdentity,
        facts: &AcpRunFacts,
        workspace: &AdmittedWorkspace,
        launch: AcpDelegationLaunch,
        deadline: Instant,
        abandoned: Arc<AtomicBool>,
    ) -> Result<
        Result<crate::acp::DelegatedAcpClient, (AcpDelegationStatus, &'static str)>,
        AcpPolicyRefusal,
    > {
        let persistence = Arc::clone(&self.inner.persistence);
        let gateway = Arc::clone(&self.inner.gateway);
        let cancellation = facts.cancellation.clone();
        let authority = facts.workspace.clone();
        let session_id = scope.session_id.clone();
        let run_id = scope.run_id.clone();
        let call_id = scope.tool_call_id.clone();
        let harness_id = request.harness_id.clone();
        let approval_id = witness.approval_id.clone();
        let expected_identity = identity.clone();
        let expected_path = workspace.path.clone();
        let expected_generation = workspace.generation;
        #[cfg(feature = "workspace-io-fault")]
        let fence_hook = self.take_fence_hook();

        let joined = tokio::task::spawn_blocking(move || {
            let fence = persistence.session_fence();
            let _fence = fence
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let run_arbitration = cancellation.spawn_arbitration();
            let Some(authority) = authority.as_ref() else {
                return Ok(Err((AcpDelegationStatus::Denied, "acp_workspace_unbound")));
            };
            let workspace_gate = authority.spawn_gate();
            let _workspace = workspace_gate
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());

            // Re-read the exact original row; a replacement is never written
            // or spawned from.
            let snapshot = match persistence.session_get(&session_id) {
                Ok(value) => match first_row(&value).and_then(SessionSnapshot::from_row) {
                    Some(snapshot) => snapshot,
                    None => {
                        return Ok(Err((AcpDelegationStatus::Denied, "acp_session_unknown")));
                    }
                },
                Err(_) => return Err("acp_storage_unavailable"),
            };
            if snapshot.identity() != expected_identity {
                return Ok(Err((
                    AcpDelegationStatus::Denied,
                    "acp_session_identity_changed",
                )));
            }
            if !PinDocument::from_metadata(snapshot.metadata.as_deref())
                .pins
                .get(&harness_id)
                .and_then(|pin| pin.active.as_ref())
                .is_some_and(|lease| lease.call_id == call_id && lease.run_id == run_id)
            {
                return Ok(Err((AcpDelegationStatus::Failed, "acp_storage_conflict")));
            }
            let approval = match persistence.approval_get(&approval_id) {
                Ok(value) => value,
                Err(_) => return Err("acp_storage_unavailable"),
            };
            let Some(row) = first_row(&approval) else {
                return Ok(Err((AcpDelegationStatus::Denied, "acp_approval_not_found")));
            };
            let field = |index: usize| row.get(index).and_then(Value::as_str);
            if field(0) != Some(approval_id.as_str())
                || field(1) != Some(run_id.as_str())
                || field(2) != Some(session_id.as_str())
                || field(3) != Some(call_id.as_str())
                || field(4) != Some(DELEGATION_TOOL_NAME)
                || field(7) != Some("approved")
                || row.get(9).and_then(Value::as_i64) != Some(1)
            {
                return Ok(Err((AcpDelegationStatus::Denied, "acp_approval_mismatch")));
            }
            if !matches!(field(6).unwrap_or_default(), "execute" | "privileged") {
                return Ok(Err((AcpDelegationStatus::Denied, "acp_approval_risk")));
            }
            let expires_at_ms = row
                .get(11)
                .and_then(Value::as_i64)
                .unwrap_or_default()
                .max(0) as u64;
            if expires_at_ms != 0 && expires_at_ms <= crate::domain::timestamp() {
                return Ok(Err((AcpDelegationStatus::Denied, "acp_approval_expired")));
            }
            // Resolver eligibility goes through the production gateway method,
            // which checks the sealed reviewer topology and the manual user
            // surface again at commit time.
            if gateway
                .manual_approval_resolver(&run_id, &approval_id)
                .is_err()
            {
                return Ok(Err((AcpDelegationStatus::Denied, "acp_approval_not_user")));
            }
            // Arbitration order: stop, frozen deadline, run liveness, then
            // workspace revoke.
            if run_arbitration.requested().is_some() {
                return Ok(Err((
                    AcpDelegationStatus::Cancelled,
                    "acp_delegation_cancelled",
                )));
            }
            if Instant::now() >= deadline {
                return Ok(Err((
                    AcpDelegationStatus::Timeout,
                    "acp_delegation_deadline",
                )));
            }
            if authority.revoked() || authority.check().is_err() {
                return Ok(Err((AcpDelegationStatus::Denied, "acp_workspace_invalid")));
            }
            if authority.canonical_path() != expected_path
                || authority.generation() != expected_generation
            {
                return Ok(Err((AcpDelegationStatus::Denied, "acp_binding_mismatch")));
            }
            #[cfg(feature = "workspace-io-fault")]
            if let Some(hook) = fence_hook {
                hook();
            }
            // The one process creation is guarded by the caller's final
            // predicate, evaluated here after every preparation step and
            // immediately before `spawn(2)`: the frozen run deadline, the real
            // durable approval expiry and an abandoned caller are all observed
            // at the true boundary. Any observed expiry is zero spawn.
            let final_guard = move || {
                if abandoned.load(Ordering::Acquire) {
                    return Err(crate::acp::delegated_client::AcpLaunchVeto::new(
                        "acp_delegation_cancelled",
                    ));
                }
                if Instant::now() >= deadline {
                    return Err(crate::acp::delegated_client::AcpLaunchVeto::new(
                        "acp_delegation_deadline",
                    ));
                }
                if expires_at_ms != 0 && crate::domain::timestamp() >= expires_at_ms {
                    return Err(crate::acp::delegated_client::AcpLaunchVeto::new(
                        "acp_approval_expired",
                    ));
                }
                Ok(())
            };
            match crate::acp::DelegatedAcpClient::spawn_preconditioned(
                launch,
                deadline,
                final_guard,
            ) {
                Ok(client) => Ok(Ok(client)),
                Err(veto) => {
                    let code = veto.code();
                    let status = match code {
                        "acp_delegation_deadline" => AcpDelegationStatus::Timeout,
                        "acp_approval_expired" => AcpDelegationStatus::Denied,
                        "acp_delegation_cancelled" => AcpDelegationStatus::Cancelled,
                        _ => AcpDelegationStatus::Failed,
                    };
                    Ok(Err((status, code)))
                }
            }
        })
        .await
        .map_err(|_| AcpPolicyRefusal::Failed("acp_delegation_spawn_failed"))?;
        joined.map_err(AcpPolicyRefusal::Failed)
    }

    /// Settles a prepared call that never spawned a process.
    #[allow(clippy::too_many_arguments)]
    async fn abort_pre_spawn(
        &self,
        scope: &AcpDelegationScope,
        request: &AcpDelegationRequest,
        identity: &SessionIdentity,
        snapshot: SessionSnapshot,
        permit: CallPermit,
        status: AcpDelegationStatus,
        code: &'static str,
    ) -> Result<AcpDelegationResult, AcpPolicyRefusal> {
        let mut snapshot = snapshot;
        let outcome = SettledOutcome {
            status,
            text: String::new(),
            stop_reason: None,
            truncated: false,
            code: Some(code.to_string()),
        };
        match self
            .settle_outcome(scope, request, identity, &mut snapshot, outcome, true, true)
            .await
        {
            Ok(result) => {
                permit.release();
                Ok(result)
            }
            Err(_) => {
                self.quarantine_ownership(permit);
                Err(AcpPolicyRefusal::Failed("acp_storage_not_committed"))
            }
        }
    }

    /// Drives one already-spawned connection from handshake to settlement.
    #[allow(clippy::too_many_arguments)]
    async fn run_call(
        &self,
        scope: &AcpDelegationScope,
        request: &AcpDelegationRequest,
        identity: &SessionIdentity,
        mut client: DelegatedAcpClient,
        cancellation: crate::runtime::rss_runner::RunCancellation,
        workspace: Option<Arc<dyn AcpWorkspaceAuthority>>,
        #[cfg_attr(not(target_os = "linux"), allow(unused_variables))] approval_expires_at_ms: u64,
        snapshot: &mut SessionSnapshot,
        permit: CallPermit,
    ) -> Result<AcpDelegationResult, AcpPolicyRefusal> {
        let observer = client.cleanup_observer();
        #[cfg(target_os = "linux")]
        if (self.inner.harnesses[&request.harness_id].forward_rss_tools
            || self.inner.harnesses[&request.harness_id].forward_rss_actions)
            && let Some(authority) = workspace.as_ref()
            && let Some(tools) = self.inner.gateway.delegated_read_tools(
                scope,
                client.deadline(),
                self.inner.harnesses[&request.harness_id].forward_rss_tools,
                self.inner.harnesses[&request.harness_id].forward_rss_actions,
            )
        {
            let cancellation = cancellation.clone();
            let authority = Arc::clone(authority);
            let gateway = Arc::clone(&self.inner.gateway);
            let run_id = scope.run_id.clone();
            let live = Arc::new(move || {
                cancellation.requested().is_none()
                    && !cancellation.deadline_passed()
                    && !authority.revoked()
                    && (approval_expires_at_ms == 0
                        || crate::domain::timestamp() < approval_expires_at_ms)
                    && gateway.run_active(&run_id)
            });
            let _ = client.install_read_tools(tools, live);
        }
        let mut revocation = workspace.and_then(|authority| authority.revoked_watch());

        let capabilities = {
            let future = client.initialize();
            tokio::pin!(future);
            tokio::select! {
                biased;
                interruption = delegation_interrupted(&cancellation, &mut revocation) => Err(interruption),
                result = &mut future => Ok(result),
            }
        };
        let capabilities = match capabilities {
            Err(interruption) => {
                return self
                    .unsent_close(
                        scope,
                        request,
                        identity,
                        snapshot,
                        client,
                        observer,
                        permit,
                        interruption.status(),
                        interruption.code(),
                        true,
                    )
                    .await;
            }
            Ok(Ok(capabilities)) => capabilities,
            Ok(Err(error)) => {
                return self
                    .unsent_close(
                        scope,
                        request,
                        identity,
                        snapshot,
                        client,
                        observer,
                        permit,
                        AcpDelegationStatus::Failed,
                        error.code(),
                        true,
                    )
                    .await;
            }
        };

        let bound_id = PinDocument::from_metadata(snapshot.metadata.as_deref())
            .pins
            .get(&request.harness_id)
            .and_then(|pin| pin.external_session_id.clone());

        let session_id = match bound_id {
            Some(existing) => {
                if capabilities.restore_method().is_none() {
                    return self
                        .unsent_close(
                            scope,
                            request,
                            identity,
                            snapshot,
                            client,
                            observer,
                            permit,
                            AcpDelegationStatus::Failed,
                            "acp_session_restore_unsupported",
                            true,
                        )
                        .await;
                }
                // Record the restore attempt durably before it is issued: an
                // interruption here is an explicit recoverable state, distinct
                // from an unknown `session/new`.
                if self
                    .mark_session_restoring(scope, request, identity, snapshot)
                    .await
                    .is_err()
                {
                    // No restore or prompt was sent. Preserve the known ID only
                    // when cleanup is proven and this exact lease settles.
                    return self
                        .unsent_close(
                            scope,
                            request,
                            identity,
                            snapshot,
                            client,
                            observer,
                            permit,
                            AcpDelegationStatus::Failed,
                            "acp_storage_not_committed",
                            true,
                        )
                        .await;
                }
                let restored = {
                    let future = client.restore_session(existing.clone());
                    tokio::pin!(future);
                    tokio::select! {
                        biased;
                        interruption = delegation_interrupted(&cancellation, &mut revocation) => Err(interruption),
                        result = &mut future => Ok(result),
                    }
                };
                match restored {
                    Err(interruption) => {
                        return self
                            .unsent_close(
                                scope,
                                request,
                                identity,
                                snapshot,
                                client,
                                observer,
                                permit,
                                interruption.status(),
                                interruption.code(),
                                true,
                            )
                            .await;
                    }
                    Ok(Err(error)) => {
                        // A failed restore never falls back to `session/new`.
                        return self
                            .unsent_close(
                                scope,
                                request,
                                identity,
                                snapshot,
                                client,
                                observer,
                                permit,
                                AcpDelegationStatus::Failed,
                                error.code(),
                                true,
                            )
                            .await;
                    }
                    Ok(Ok(_)) => {
                        #[cfg(feature = "workspace-io-fault")]
                        if self.take_fault(AcpPolicyFault::AfterRestoreBeforeIntent) {
                            let report = client.close().await;
                            if report.cleanup_confirmed
                                && self
                                    .mark_cleanup_confirmed(scope, request, identity, snapshot)
                                    .await
                                    .is_ok()
                            {
                                permit.release();
                            } else {
                                self.quarantine_ownership(permit);
                            }
                            return Err(AcpPolicyRefusal::Failed("acp_session_indeterminate"));
                        }
                        existing
                    }
                }
            }
            None => {
                let marked = self
                    .mark_session_creating(scope, request, identity, snapshot)
                    .await;
                if marked.is_err() {
                    return self
                        .abort_unknown_state(
                            scope, request, identity, snapshot, client, observer, permit,
                        )
                        .await;
                }
                let created = {
                    let future = client.new_session();
                    tokio::pin!(future);
                    tokio::select! {
                        biased;
                        interruption = delegation_interrupted(&cancellation, &mut revocation) => Err(interruption),
                        result = &mut future => Ok(result),
                    }
                };
                let created = match created {
                    Err(interruption) => {
                        return self
                            .unsent_close(
                                scope,
                                request,
                                identity,
                                snapshot,
                                client,
                                observer,
                                permit,
                                interruption.status(),
                                interruption.code(),
                                false,
                            )
                            .await;
                    }
                    Ok(Ok(created)) => created,
                    Ok(Err(error)) => {
                        return self
                            .fail_created_unknown(
                                scope,
                                request,
                                identity,
                                snapshot,
                                client,
                                observer,
                                permit,
                                error.code(),
                            )
                            .await;
                    }
                };
                #[cfg(feature = "workspace-io-fault")]
                if self.take_fault(AcpPolicyFault::AfterSessionCreate) {
                    let _ = client.close().await;
                    // The pin and call stay `creating`: the ID was never
                    // persisted. The permit stays charged because cleanup was
                    // not observed here.
                    self.quarantine_ownership(permit);
                    return Err(AcpPolicyRefusal::Failed("acp_session_indeterminate"));
                }
                if created.is_empty() || created.len() > MAX_EXTERNAL_SESSION_ID_BYTES {
                    return self
                        .reject_external_id(
                            scope, request, identity, snapshot, client, observer, permit,
                        )
                        .await;
                }
                if let Err(_error) = self
                    .persist_bound_id(scope, request, identity, snapshot, &created)
                    .await
                {
                    return self
                        .abort_unknown_state(
                            scope, request, identity, snapshot, client, observer, permit,
                        )
                        .await;
                }
                #[cfg(feature = "workspace-io-fault")]
                if self.take_fault(AcpPolicyFault::AfterSessionPersisted) {
                    let report = client.close().await;
                    if report.cleanup_confirmed
                        && self
                            .mark_cleanup_confirmed(scope, request, identity, snapshot)
                            .await
                            .is_ok()
                    {
                        permit.release();
                    } else {
                        self.quarantine_ownership(permit);
                    }
                    return Err(AcpPolicyRefusal::Failed("acp_session_indeterminate"));
                }
                created
            }
        };

        if let Some(interruption) = current_interruption(&cancellation, &revocation) {
            return self
                .unsent_close(
                    scope,
                    request,
                    identity,
                    snapshot,
                    client,
                    observer,
                    permit,
                    interruption.status(),
                    interruption.code(),
                    true,
                )
                .await;
        }

        // Durable prompt-send intent, strictly after the bound ID write.
        if let Err(_error) = self
            .write_prompt_intent(scope, request, identity, snapshot)
            .await
        {
            return self
                .unsent_close(
                    scope,
                    request,
                    identity,
                    snapshot,
                    client,
                    observer,
                    permit,
                    AcpDelegationStatus::Failed,
                    "acp_storage_not_committed",
                    true,
                )
                .await;
        }
        // The intent is durable, so this call can no longer be treated as a
        // zero-send call even if cancellation wins the next poll.
        if let Some(interruption) = current_interruption(&cancellation, &revocation) {
            return self
                .unsent_close(
                    scope,
                    request,
                    identity,
                    snapshot,
                    client,
                    observer,
                    permit,
                    interruption.status(),
                    interruption.code(),
                    false,
                )
                .await;
        }

        let prompt_outcome = {
            let prompt = client.prompt(&session_id, &request.task);
            tokio::pin!(prompt);
            tokio::select! {
                biased;
                interruption = delegation_interrupted(&cancellation, &mut revocation) => PromptWait::Interrupted(interruption),
                result = &mut prompt => PromptWait::Done(result),
            }
        };

        let report = client.close().await;
        // Any outcome whose cleanup is not proven leaves the prompt result
        // unknown; only a positive cleanup report may release the slot.
        #[cfg(feature = "workspace-io-fault")]
        if let Some(fault) = self.take_cleanup_fault() {
            let expected_version = self
                .current_pin_version(&scope.session_id, &request.harness_id)
                .await
                .unwrap_or(u64::MAX);
            let (proof, code) = match fault {
                AcpPolicyFault::CleanupObserverLost => {
                    (CleanupProof::Lost, "acp_cleanup_unverified")
                }
                _ => (
                    CleanupProof::Unconfirmed(unconfirmed_report()),
                    "acp_cleanup_unverified",
                ),
            };
            let released = self
                .settle_after_cleanup(
                    scope,
                    &request.harness_id,
                    identity,
                    proof,
                    Some(permit),
                    expected_version,
                )
                .await;
            let _ = released;
            return Ok(AcpDelegationResult::refusal(
                &request.harness_id,
                AcpDelegationStatus::Indeterminate,
                code,
            ));
        }
        #[cfg(feature = "workspace-io-fault")]
        if self.take_fault(AcpPolicyFault::DeferToObserver) {
            return self
                .hold_until_cleanup(scope, request, identity, observer, permit)
                .await;
        }
        if !report.cleanup_confirmed {
            return self
                .hold_until_cleanup(scope, request, identity, observer, permit)
                .await;
        }

        let (settled, keeps_binding) = match prompt_outcome {
            PromptWait::Done(Ok(result)) => {
                #[cfg(feature = "workspace-io-fault")]
                if self.take_fault(AcpPolicyFault::AfterPromptPublished) {
                    let _ = self
                        .mark_pin_unknown(scope, request, identity, snapshot)
                        .await;
                    permit.release();
                    return Err(AcpPolicyRefusal::Failed("acp_prompt_indeterminate"));
                }
                let mut text = result.text;
                let mut truncated = result.truncated;
                clamp_text(&mut text, self.inner.max_result_bytes, &mut truncated);
                let (status, code) = match result.stop_reason {
                    AcpStopReason::EndTurn => (AcpDelegationStatus::Completed, None),
                    AcpStopReason::Cancelled => (
                        AcpDelegationStatus::Cancelled,
                        Some("acp_delegation_cancelled"),
                    ),
                    _ => (AcpDelegationStatus::Failed, Some("acp_stop_reason")),
                };
                (
                    SettledOutcome {
                        status,
                        text,
                        stop_reason: Some(stop_reason_code(result.stop_reason).to_string()),
                        truncated,
                        code: code.map(str::to_string),
                    },
                    true,
                )
            }
            PromptWait::Done(Err(AcpDelegationError::DeadlineExceeded)) => (
                SettledOutcome {
                    status: AcpDelegationStatus::Timeout,
                    text: String::new(),
                    stop_reason: None,
                    truncated: false,
                    code: Some("acp_delegation_deadline".to_string()),
                },
                false,
            ),
            PromptWait::Interrupted(DelegationInterruption::Revoked) => (
                SettledOutcome {
                    status: AcpDelegationStatus::Denied,
                    text: String::new(),
                    stop_reason: None,
                    truncated: false,
                    code: Some("acp_workspace_invalid".to_string()),
                },
                false,
            ),
            PromptWait::Done(Err(AcpDelegationError::Cancelled))
            | PromptWait::Interrupted(DelegationInterruption::Cancelled) => (
                SettledOutcome {
                    status: AcpDelegationStatus::Cancelled,
                    text: String::new(),
                    stop_reason: Some(stop_reason_code(AcpStopReason::Cancelled).to_string()),
                    truncated: false,
                    code: Some("acp_delegation_cancelled".to_string()),
                },
                false,
            ),
            PromptWait::Done(Err(error)) => (
                SettledOutcome {
                    status: AcpDelegationStatus::Failed,
                    text: String::new(),
                    stop_reason: None,
                    truncated: false,
                    code: Some(error.code().to_string()),
                },
                false,
            ),
        };
        match self
            .settle_outcome(
                scope,
                request,
                identity,
                snapshot,
                settled,
                keeps_binding,
                true,
            )
            .await
        {
            Ok(result) => {
                permit.release();
                Ok(result)
            }
            Err(_) => {
                self.quarantine_ownership(permit);
                Err(AcpPolicyRefusal::Failed("acp_storage_not_committed"))
            }
        }
    }

    /// Closes a client whose prompt was never published and settles the call.
    #[allow(clippy::too_many_arguments)]
    async fn unsent_close(
        &self,
        scope: &AcpDelegationScope,
        request: &AcpDelegationRequest,
        identity: &SessionIdentity,
        snapshot: &mut SessionSnapshot,
        client: DelegatedAcpClient,
        observer: crate::acp::AcpCleanupObserver,
        permit: CallPermit,
        status: AcpDelegationStatus,
        code: &'static str,
        keeps_binding: bool,
    ) -> Result<AcpDelegationResult, AcpPolicyRefusal> {
        let report = client.close().await;
        if !report.cleanup_confirmed {
            return self
                .hold_until_cleanup(scope, request, identity, observer, permit)
                .await;
        }
        let outcome = SettledOutcome {
            status,
            text: String::new(),
            stop_reason: None,
            truncated: false,
            code: Some(code.to_string()),
        };
        match self
            .settle_outcome(
                scope,
                request,
                identity,
                snapshot,
                outcome,
                keeps_binding,
                true,
            )
            .await
        {
            Ok(result) => {
                permit.release();
                Ok(result)
            }
            Err(_) => {
                self.quarantine_ownership(permit);
                Err(AcpPolicyRefusal::Failed("acp_storage_not_committed"))
            }
        }
    }

    /// A create may have succeeded but its ID is unusable: never rebuild.
    #[allow(clippy::too_many_arguments)]
    async fn fail_created_unknown(
        &self,
        scope: &AcpDelegationScope,
        request: &AcpDelegationRequest,
        identity: &SessionIdentity,
        snapshot: &mut SessionSnapshot,
        client: DelegatedAcpClient,
        observer: crate::acp::AcpCleanupObserver,
        permit: CallPermit,
        code: &'static str,
    ) -> Result<AcpDelegationResult, AcpPolicyRefusal> {
        let report = client.close().await;
        if !report.cleanup_confirmed {
            return self
                .hold_until_cleanup(scope, request, identity, observer, permit)
                .await;
        }
        let outcome = SettledOutcome {
            status: AcpDelegationStatus::Indeterminate,
            text: String::new(),
            stop_reason: None,
            truncated: false,
            code: Some(code.to_string()),
        };
        match self
            .settle_outcome(scope, request, identity, snapshot, outcome, false, true)
            .await
        {
            Ok(result) => {
                permit.release();
                Ok(result)
            }
            Err(_) => {
                self.quarantine_ownership(permit);
                Err(AcpPolicyRefusal::Failed("acp_storage_not_committed"))
            }
        }
    }

    /// A remote session may exist but the peer ID is empty or oversized.
    #[allow(clippy::too_many_arguments)]
    async fn reject_external_id(
        &self,
        scope: &AcpDelegationScope,
        request: &AcpDelegationRequest,
        identity: &SessionIdentity,
        snapshot: &mut SessionSnapshot,
        client: DelegatedAcpClient,
        observer: crate::acp::AcpCleanupObserver,
        permit: CallPermit,
    ) -> Result<AcpDelegationResult, AcpPolicyRefusal> {
        self.fail_created_unknown(
            scope,
            request,
            identity,
            snapshot,
            client,
            observer,
            permit,
            "acp_session_create_failed",
        )
        .await
    }

    /// Durable writes failed after the spawn: leave the durable phase exactly
    /// where it was unless cleanup is really proven, and never discard a still
    /// usable observer. Confirmed cleanup settles the call as indeterminate in
    /// the same lease it started with; unproven cleanup hands the whole
    /// ownership (observer, permit, per-run slot) to the one cleanup owner.
    #[allow(clippy::too_many_arguments)]
    async fn abort_unknown_state(
        &self,
        scope: &AcpDelegationScope,
        request: &AcpDelegationRequest,
        identity: &SessionIdentity,
        snapshot: &mut SessionSnapshot,
        client: DelegatedAcpClient,
        observer: crate::acp::AcpCleanupObserver,
        permit: CallPermit,
    ) -> Result<AcpDelegationResult, AcpPolicyRefusal> {
        let report = client.close().await;
        if !report.cleanup_confirmed {
            return self
                .hold_until_cleanup(scope, request, identity, observer, permit)
                .await;
        }
        let outcome = SettledOutcome {
            status: AcpDelegationStatus::Indeterminate,
            text: String::new(),
            stop_reason: None,
            truncated: false,
            code: Some("acp_session_indeterminate".to_string()),
        };
        match self
            .settle_outcome(scope, request, identity, snapshot, outcome, false, true)
            .await
        {
            Ok(_) => {
                permit.release();
                Err(AcpPolicyRefusal::Failed("acp_session_indeterminate"))
            }
            Err(_) => {
                self.quarantine_ownership(permit);
                Err(AcpPolicyRefusal::Failed("acp_storage_not_committed"))
            }
        }
    }

    /// One durable conditional write settles the outcome and releases the pin
    /// lease. The storage predicate still names this exact call as the lease
    /// owner, and the closure re-checks that lease, so a stale settlement can
    /// neither clear a newer owner nor settle a call that lost ownership.
    #[allow(clippy::too_many_arguments)]
    async fn settle_outcome(
        &self,
        scope: &AcpDelegationScope,
        request: &AcpDelegationRequest,
        identity: &SessionIdentity,
        snapshot: &mut SessionSnapshot,
        outcome: SettledOutcome,
        keeps_binding: bool,
        cleanup_confirmed: bool,
    ) -> Result<AcpDelegationResult, AcpPolicyRefusal> {
        let call_id = scope.tool_call_id.clone();
        let harness_id = request.harness_id.clone();
        let run_id = scope.run_id.clone();
        let settle = outcome.clone();
        let (fresh, _) = self
            .mutate(&scope.session_id, identity, move |doc, _snapshot| {
                let Some(call) = doc.calls.get(&call_id) else {
                    return Err(AcpPolicyRefusal::Failed("acp_call_missing"));
                };
                if call.phase == CallPhase::Settled {
                    return Err(AcpPolicyRefusal::Failed("acp_call_settled"));
                }
                let Some(pin) = doc.pins.get(&harness_id) else {
                    return Err(AcpPolicyRefusal::Failed("acp_pin_missing"));
                };
                let owns = pin
                    .active
                    .as_ref()
                    .is_some_and(|lease| lease.call_id == call_id && lease.run_id == run_id);
                if !owns {
                    return Err(AcpPolicyRefusal::Failed("acp_storage_conflict"));
                }
                let Some(call) = doc.calls.get_mut(&call_id) else {
                    return Err(AcpPolicyRefusal::Failed("acp_call_missing"));
                };
                call.phase = CallPhase::Settled;
                call.cleanup_confirmed = cleanup_confirmed;
                call.outcome = Some(settle.clone());
                let pin = doc.pins.get_mut(&harness_id).expect("checked pin");
                pin.active = None;
                pin.cleanup_pending = false;
                if !keeps_binding {
                    pin.phase = PinPhase::Unknown;
                }
                pin.version += 1;
                Ok(Some((harness_id.clone(), call_id.clone())))
            })
            .await?;
        *snapshot = fresh;
        Ok(outcome.to_result(&request.harness_id, false))
    }

    /// Records a real confirmed cleanup without settling the call, so a later
    /// owner may take the stale lease over only when the child is proven gone.
    async fn mark_cleanup_confirmed(
        &self,
        scope: &AcpDelegationScope,
        request: &AcpDelegationRequest,
        identity: &SessionIdentity,
        snapshot: &mut SessionSnapshot,
    ) -> Result<(), AcpPolicyRefusal> {
        let harness_id = request.harness_id.clone();
        let call_id = scope.tool_call_id.clone();
        let run_id = scope.run_id.clone();
        let (fresh, _) = self
            .mutate(&scope.session_id, identity, move |doc, _snapshot| {
                let Some(pin) = doc.pins.get(&harness_id) else {
                    return Err(AcpPolicyRefusal::Failed("acp_pin_missing"));
                };
                if !pin
                    .active
                    .as_ref()
                    .is_some_and(|lease| lease.call_id == call_id && lease.run_id == run_id)
                {
                    return Err(AcpPolicyRefusal::Failed("acp_storage_conflict"));
                }
                let Some(call) = doc.calls.get_mut(&call_id) else {
                    return Err(AcpPolicyRefusal::Failed("acp_call_missing"));
                };
                if call.phase == CallPhase::Settled {
                    return Err(AcpPolicyRefusal::Failed("acp_call_settled"));
                }
                call.cleanup_confirmed = true;
                Ok(Some((harness_id.clone(), call_id.clone())))
            })
            .await?;
        *snapshot = fresh;
        Ok(())
    }

    /// Marks the pin as un-reusable after an unknown remote effect, but only
    /// while this exact call still owns the lease.
    async fn mark_pin_unknown(
        &self,
        scope: &AcpDelegationScope,
        request: &AcpDelegationRequest,
        identity: &SessionIdentity,
        snapshot: &mut SessionSnapshot,
    ) -> Result<(), AcpPolicyRefusal> {
        let harness_id = request.harness_id.clone();
        let call_id = scope.tool_call_id.clone();
        let run_id = scope.run_id.clone();
        let (fresh, _) = self
            .mutate(&scope.session_id, identity, move |doc, _snapshot| {
                let Some(pin) = doc.pins.get(&harness_id) else {
                    return Err(AcpPolicyRefusal::Failed("acp_pin_missing"));
                };
                if !pin
                    .active
                    .as_ref()
                    .is_some_and(|lease| lease.call_id == call_id && lease.run_id == run_id)
                {
                    return Err(AcpPolicyRefusal::Failed("acp_storage_conflict"));
                }
                let pin = doc.pins.get_mut(&harness_id).expect("checked pin");
                pin.phase = PinPhase::Unknown;
                pin.active = None;
                pin.version += 1;
                Ok(Some((harness_id.clone(), call_id.clone())))
            })
            .await?;
        *snapshot = fresh;
        Ok(())
    }

    async fn mark_session_creating(
        &self,
        scope: &AcpDelegationScope,
        request: &AcpDelegationRequest,
        identity: &SessionIdentity,
        snapshot: &mut SessionSnapshot,
    ) -> Result<(), AcpPolicyRefusal> {
        let harness_id = request.harness_id.clone();
        let call_id = scope.tool_call_id.clone();
        let run_id = scope.run_id.clone();
        let (fresh, _) = self
            .mutate(&scope.session_id, identity, move |doc, _snapshot| {
                let Some(pin) = doc.pins.get(&harness_id) else {
                    return Err(AcpPolicyRefusal::Failed("acp_pin_missing"));
                };
                if !pin
                    .active
                    .as_ref()
                    .is_some_and(|lease| lease.call_id == call_id && lease.run_id == run_id)
                {
                    return Err(AcpPolicyRefusal::Failed("acp_storage_conflict"));
                }
                if !doc.calls.contains_key(&call_id) {
                    return Err(AcpPolicyRefusal::Failed("acp_call_missing"));
                }
                let pin = doc.pins.get_mut(&harness_id).expect("checked pin");
                pin.phase = PinPhase::Creating;
                let call = doc.calls.get_mut(&call_id).expect("checked call");
                if call.phase != CallPhase::Settled {
                    call.phase = CallPhase::Creating;
                }
                pin.version += 1;
                Ok(Some((harness_id.clone(), call_id.clone())))
            })
            .await?;
        *snapshot = fresh;
        Ok(())
    }

    async fn mark_session_restoring(
        &self,
        scope: &AcpDelegationScope,
        request: &AcpDelegationRequest,
        identity: &SessionIdentity,
        snapshot: &mut SessionSnapshot,
    ) -> Result<(), AcpPolicyRefusal> {
        let harness_id = request.harness_id.clone();
        let call_id = scope.tool_call_id.clone();
        let run_id = scope.run_id.clone();
        let (fresh, _) = self
            .mutate(&scope.session_id, identity, move |doc, _snapshot| {
                let Some(pin) = doc.pins.get(&harness_id) else {
                    return Err(AcpPolicyRefusal::Failed("acp_pin_missing"));
                };
                if !pin
                    .active
                    .as_ref()
                    .is_some_and(|lease| lease.call_id == call_id && lease.run_id == run_id)
                {
                    return Err(AcpPolicyRefusal::Failed("acp_storage_conflict"));
                }
                let Some(call) = doc.calls.get(&call_id) else {
                    return Err(AcpPolicyRefusal::Failed("acp_call_missing"));
                };
                if call.phase != CallPhase::Prepared {
                    return Err(AcpPolicyRefusal::Failed("acp_call_record_invalid"));
                }
                let call = doc.calls.get_mut(&call_id).expect("checked call");
                call.phase = CallPhase::Restoring;
                let pin = doc.pins.get_mut(&harness_id).expect("checked pin");
                pin.phase = PinPhase::Bound;
                pin.version += 1;
                Ok(Some((harness_id.clone(), call_id.clone())))
            })
            .await?;
        *snapshot = fresh;
        Ok(())
    }

    async fn persist_bound_id(
        &self,
        scope: &AcpDelegationScope,
        request: &AcpDelegationRequest,
        identity: &SessionIdentity,
        snapshot: &mut SessionSnapshot,
        external_session_id: &str,
    ) -> Result<(), AcpPolicyRefusal> {
        let harness_id = request.harness_id.clone();
        let call_id = scope.tool_call_id.clone();
        let run_id = scope.run_id.clone();
        let external = external_session_id.to_string();
        let (fresh, _) = self
            .mutate(&scope.session_id, identity, move |doc, _snapshot| {
                let Some(pin) = doc.pins.get(&harness_id) else {
                    return Err(AcpPolicyRefusal::Failed("acp_pin_missing"));
                };
                if !pin
                    .active
                    .as_ref()
                    .is_some_and(|lease| lease.call_id == call_id && lease.run_id == run_id)
                {
                    return Err(AcpPolicyRefusal::Failed("acp_storage_conflict"));
                }
                if !doc.calls.contains_key(&call_id) {
                    return Err(AcpPolicyRefusal::Failed("acp_call_missing"));
                }
                let pin = doc.pins.get_mut(&harness_id).expect("checked pin");
                pin.phase = PinPhase::Bound;
                pin.external_session_id = Some(external.clone());
                pin.version += 1;
                let call = doc.calls.get_mut(&call_id).expect("checked call");
                if call.phase != CallPhase::Settled {
                    call.phase = CallPhase::SessionBound;
                }
                Ok(Some((harness_id.clone(), call_id.clone())))
            })
            .await?;
        *snapshot = fresh;
        Ok(())
    }

    async fn write_prompt_intent(
        &self,
        scope: &AcpDelegationScope,
        request: &AcpDelegationRequest,
        identity: &SessionIdentity,
        snapshot: &mut SessionSnapshot,
    ) -> Result<(), AcpPolicyRefusal> {
        let harness_id = request.harness_id.clone();
        let call_id = scope.tool_call_id.clone();
        let run_id = scope.run_id.clone();
        let (fresh, _) = self
            .mutate(&scope.session_id, identity, move |doc, _snapshot| {
                let Some(pin) = doc.pins.get(&harness_id) else {
                    return Err(AcpPolicyRefusal::Failed("acp_pin_missing"));
                };
                if !pin
                    .active
                    .as_ref()
                    .is_some_and(|lease| lease.call_id == call_id && lease.run_id == run_id)
                {
                    return Err(AcpPolicyRefusal::Failed("acp_storage_conflict"));
                }
                let call = doc
                    .calls
                    .get_mut(&call_id)
                    .ok_or(AcpPolicyRefusal::Failed("acp_call_missing"))?;
                call.phase = CallPhase::PromptIntent;
                call.prompt_intent_at_ms = crate::domain::timestamp();
                let pin = doc.pins.get_mut(&harness_id).expect("checked pin");
                pin.phase = PinPhase::Bound;
                pin.version += 1;
                Ok(Some((harness_id.clone(), call_id.clone())))
            })
            .await?;
        *snapshot = fresh;
        Ok(())
    }

    /// Replays a settled call only when every recorded fact still matches the
    /// original request, session, run, call, harness and approval identity.
    #[allow(clippy::too_many_arguments)]
    async fn verify_replay(
        &self,
        call: &AcpCallRecord,
        scope: &AcpDelegationScope,
        request: &AcpDelegationRequest,
        witness: &AcpApprovalWitness,
        snapshot: &SessionSnapshot,
        facts: &AcpRunFacts,
        launch: &HarnessLaunch,
    ) -> Result<(), AcpPolicyRefusal> {
        let Some(authority) = facts.workspace.as_ref() else {
            return Err(AcpPolicyRefusal::Denied("acp_workspace_unbound"));
        };
        if call.call_id != scope.tool_call_id
            || call.run_id != scope.run_id
            || call.session_identity != snapshot.identity()
            || call.harness_id != request.harness_id
            || call.task != request.task
            || call.launch != launch.fingerprint
            || call.workspace != authority.canonical_path()
            || call.workspace_generation != authority.generation()
            || call.owner != snapshot.owner
            || call.toolset_hash != snapshot.toolset_hash
            || call.approval_id != witness.approval_id
        {
            return Err(AcpPolicyRefusal::Denied("acp_call_mismatch"));
        }
        let persistence = self.inner.persistence.clone();
        let id = witness.approval_id.clone();
        let result = blocking(move || persistence.approval_get(&id)).await?;
        let row = first_row(&result).ok_or(AcpPolicyRefusal::Denied("acp_approval_not_found"))?;
        let field = |index: usize| row.get(index).and_then(Value::as_str);
        let resolver = field(13).unwrap_or_default();
        if field(0) != Some(witness.approval_id.as_str())
            || field(1) != Some(scope.run_id.as_str())
            || field(2) != Some(scope.session_id.as_str())
            || field(3) != Some(scope.tool_call_id.as_str())
            || field(4) != Some(DELEGATION_TOOL_NAME)
            || field(7) != Some("approved")
            || call.approval_resolver.as_deref() != Some(resolver)
            || !manual_resolver(resolver)
        {
            return Err(AcpPolicyRefusal::Denied("acp_call_mismatch"));
        }
        Ok(())
    }

    /// Pins that could not prove cleanup and therefore keep their process slot.
    pub fn quarantined_slots(&self) -> usize {
        self.inner.quarantine.lock().expect("acp quarantine").len()
    }

    /// Pin key and owning call of every quarantined slot, for diagnostics.
    pub fn quarantined_calls(&self) -> Vec<(String, String)> {
        self.inner
            .quarantine
            .lock()
            .expect("acp quarantine")
            .iter()
            .map(|slot| (slot.pin_key.clone(), slot.call_id.clone()))
            .collect()
    }

    /// Parks one call's charged capacity for the service lifetime and keeps
    /// its per-run admission slot handed off. Used only when cleanup could not
    /// be proven; a confirmed cleanup releases both instead.
    fn quarantine_ownership(&self, permit: CallPermit) {
        // `CallPermit::drop` performs the handoff and parks the exact permit;
        // keeping one path makes a missed release impossible to express.
        drop(permit);
    }

    /// Last durable pin version written by this policy for one harness.
    async fn current_pin_version(&self, session_id: &str, harness_id: &str) -> Option<u64> {
        let snapshot = self.read_session(session_id).await.ok()?;
        PinDocument::from_metadata(snapshot.metadata.as_deref())
            .pins
            .get(harness_id)
            .map(|pin| pin.version)
    }

    /// Waits for the supervisor's cleanup evidence and hands the exact call
    /// ownership (identity, permit, per-run slot) to the one settlement path.
    async fn hold_until_cleanup(
        &self,
        scope: &AcpDelegationScope,
        request: &AcpDelegationRequest,
        identity: &SessionIdentity,
        observer: crate::acp::AcpCleanupObserver,
        permit: CallPermit,
    ) -> Result<AcpDelegationResult, AcpPolicyRefusal> {
        let policy = self.clone();
        let scope = scope.clone();
        let identity = identity.clone();
        let harness_id = request.harness_id.clone();
        let expected_version = self
            .current_pin_version(&scope.session_id, &harness_id)
            .await
            .unwrap_or(u64::MAX);
        #[cfg(feature = "workspace-io-fault")]
        let cleanup_hold = self
            .inner
            .cleanup_hold
            .lock()
            .expect("acp cleanup hold")
            .take();
        tokio::spawn(async move {
            #[cfg(feature = "workspace-io-fault")]
            if let Some((entered, release)) = cleanup_hold {
                entered.notify_one();
                release.notified().await;
            }
            let proof = match observer.wait_for_cleanup().await {
                Some(report) if report.cleanup_confirmed => CleanupProof::Confirmed(report),
                Some(report) => CleanupProof::Unconfirmed(report),
                None => CleanupProof::Lost,
            };
            policy
                .settle_after_cleanup(
                    &scope,
                    &harness_id,
                    &identity,
                    proof,
                    Some(permit),
                    expected_version,
                )
                .await;
        });
        Ok(AcpDelegationResult::refusal(
            &request.harness_id,
            AcpDelegationStatus::Indeterminate,
            "acp_cleanup_unconfirmed",
        ))
    }

    /// Settles a call whose prompt outcome was lost, using the cleanup proof.
    ///
    /// The slot and the per-run admission are released exactly once and only
    /// when the settlement itself committed under the original identity and
    /// lease and cleanup was proven; otherwise both stay charged in the
    /// service-lifetime quarantine. The pin becomes `unknown` when the call
    /// had a durable prompt intent, and only a call without one may keep its
    /// known binding.
    async fn settle_after_cleanup(
        &self,
        scope: &AcpDelegationScope,
        harness_id: &str,
        identity: &SessionIdentity,
        proof: CleanupProof,
        permit: Option<CallPermit>,
        expected_version: u64,
    ) -> bool {
        let confirmed = match &proof {
            CleanupProof::Confirmed(report) => report.cleanup_confirmed,
            CleanupProof::Unconfirmed(report) => report.cleanup_confirmed,
            CleanupProof::Lost => false,
        };
        let code = if confirmed {
            "acp_prompt_unsettled"
        } else {
            "acp_cleanup_unverified"
        };
        let call_id = scope.tool_call_id.clone();
        let harness_id_owned = harness_id.to_string();
        let run_id = scope.run_id.clone();
        let settled = self
            .mutate(&scope.session_id, identity, move |doc, _snapshot| {
                let Some(call) = doc.calls.get(&call_id) else {
                    return Err(AcpPolicyRefusal::Failed("acp_call_missing"));
                };
                if call.phase == CallPhase::Settled {
                    return Err(AcpPolicyRefusal::Failed("acp_call_settled"));
                }
                let Some(pin) = doc.pins.get(&harness_id_owned) else {
                    return Err(AcpPolicyRefusal::Failed("acp_pin_missing"));
                };
                let owns = pin.version == expected_version
                    && pin
                        .active
                        .as_ref()
                        .is_some_and(|lease| lease.call_id == call_id && lease.run_id == run_id);
                if !owns {
                    return Err(AcpPolicyRefusal::Failed("acp_storage_conflict"));
                }
                let had_intent =
                    call.phase == CallPhase::PromptIntent || call.phase == CallPhase::Creating;
                let call = doc.calls.get_mut(&call_id).expect("checked call");
                call.phase = CallPhase::Settled;
                call.cleanup_confirmed = confirmed;
                call.outcome = Some(SettledOutcome {
                    status: AcpDelegationStatus::Indeterminate,
                    text: String::new(),
                    stop_reason: None,
                    truncated: false,
                    code: Some(code.to_string()),
                });
                let pin = doc.pins.get_mut(&harness_id_owned).expect("checked pin");
                if !confirmed {
                    // Ownership is not released without a real terminal
                    // cleanup. The active lease and the process slot stay
                    // charged; a later call must not take this pin.
                    pin.phase = PinPhase::CleanupPending;
                    pin.cleanup_pending = true;
                } else {
                    pin.active = None;
                    pin.cleanup_pending = false;
                    pin.phase = if had_intent {
                        PinPhase::Unknown
                    } else {
                        PinPhase::Bound
                    };
                }
                pin.version += 1;
                Ok(Some((harness_id_owned.clone(), call_id.clone())))
            })
            .await;
        let committed = settled.is_ok();
        match (committed, confirmed, permit) {
            // The single proven release: settlement committed and the
            // supervisor proved that no owned process remains.
            (true, true, Some(permit)) => {
                permit.release();
            }
            (_, _, Some(permit)) => self.quarantine_ownership(permit),
            (_, _, None) => {}
        }
        committed && confirmed
    }

    /// Test-only entry that settles with a stale version and no charged slot,
    /// so a test can prove an old settlement never clears a newer owner.
    #[cfg(feature = "workspace-io-fault")]
    #[doc(hidden)]
    pub async fn settle_stale_cleanup_for_test(
        &self,
        scope: &AcpDelegationScope,
        harness_id: &str,
        expected_version: u64,
    ) {
        let Ok(snapshot) = self.read_session(&scope.session_id).await else {
            return;
        };
        let identity = snapshot.identity();
        self.settle_after_cleanup(
            scope,
            harness_id,
            &identity,
            CleanupProof::Unconfirmed(unconfirmed_report()),
            None,
            expected_version,
        )
        .await;
    }

    /// Re-reads and revalidates the durable manual approval.
    async fn validate_witness(
        &self,
        witness: &AcpApprovalWitness,
        scope: &AcpDelegationScope,
        request: &AcpDelegationRequest,
        snapshot: &SessionSnapshot,
        facts: &AcpRunFacts,
    ) -> Result<WitnessFacts, AcpPolicyRefusal> {
        let persistence = self.inner.persistence.clone();
        let id = witness.approval_id.clone();
        let result = blocking(move || persistence.approval_get(&id)).await?;
        let row = first_row(&result).ok_or(AcpPolicyRefusal::Denied("acp_approval_not_found"))?;
        let field = |index: usize| row.get(index).and_then(Value::as_str);
        if field(0) != Some(witness.approval_id.as_str())
            || field(1) != Some(scope.run_id.as_str())
            || field(2) != Some(scope.session_id.as_str())
            || field(3) != Some(scope.tool_call_id.as_str())
            || field(4) != Some(DELEGATION_TOOL_NAME)
            || field(7) != Some("approved")
        {
            return Err(AcpPolicyRefusal::Denied("acp_approval_mismatch"));
        }
        // The policy's own row has no model-supplied argument text; every
        // binding fact lives in the private durable document instead.
        if field(5) != Some("{}") {
            return Err(AcpPolicyRefusal::Denied("acp_approval_mismatch"));
        }
        if row.get(9).and_then(Value::as_i64) != Some(1) {
            return Err(AcpPolicyRefusal::Denied("acp_approval_not_one_time"));
        }
        let expires_at_ms = row
            .get(11)
            .and_then(Value::as_i64)
            .unwrap_or_default()
            .max(0) as u64;
        if expires_at_ms != 0 && expires_at_ms <= crate::domain::timestamp() {
            return Err(AcpPolicyRefusal::Denied("acp_approval_expired"));
        }
        let risk = field(6).unwrap_or_default();
        if !matches!(risk, "execute" | "privileged") {
            return Err(AcpPolicyRefusal::Denied("acp_approval_risk"));
        }
        // The decision scope must describe the reviewer topology sealed into
        // this exact run: an explicit user row is a single call; every other
        // reviewer (including the Telegram default and an unset reviewer) must
        // reach a real durable `human_pending` decision.
        let decision_scope = field(8).unwrap_or_default();
        let expected_scope = match facts.reviewer.as_deref() {
            Some("user") => "single_call",
            Some("auto") | Some("guardian") | None => "human_pending",
            Some(_) => return Err(AcpPolicyRefusal::Denied("acp_approval_not_user")),
        };
        if decision_scope != expected_scope {
            return Err(AcpPolicyRefusal::Denied("acp_approval_mismatch"));
        }
        let _ = (snapshot, request);
        // The decision must come from the authenticated manual surface. An
        // automatic/Guardian row has a different resolver and is refused here.
        let gateway = self.inner.gateway.clone();
        let run_id = scope.run_id.clone();
        let approval_id = witness.approval_id.clone();
        let resolver =
            blocking_gateway(move || gateway.manual_approval_resolver(&run_id, &approval_id))
                .await?;
        Ok(WitnessFacts {
            resolver,
            expires_at_ms,
        })
    }

    async fn read_session(&self, session_id: &str) -> Result<SessionSnapshot, AcpPolicyRefusal> {
        let persistence = self.inner.persistence.clone();
        let id = session_id.to_string();
        let result = blocking(move || persistence.session_get(&id)).await?;
        let row = first_row(&result).ok_or(AcpPolicyRefusal::Denied("acp_session_unknown"))?;
        SessionSnapshot::from_row(row).ok_or(AcpPolicyRefusal::Denied("acp_session_unknown"))
    }

    /// Applies one mutation to the authoritative document through the storage
    /// compare-and-swap, retrying from the returned document on conflict.
    ///
    /// `identity` is the original session row this call was approved and
    /// observed against. Every read and retry must still be that exact row; a
    /// replacement (even with the same owner) is never written.
    ///
    /// The closure must be idempotent and only touch its own pin/call. It
    /// returns the lease the update expects to still own, which the storage
    /// predicate checks in the same transaction.
    async fn mutate<F>(
        &self,
        session_id: &str,
        identity: &SessionIdentity,
        mut apply: F,
    ) -> Result<(SessionSnapshot, PinDocument), AcpPolicyRefusal>
    where
        F: FnMut(
            &mut PinDocument,
            &SessionSnapshot,
        ) -> Result<Option<(String, String)>, AcpPolicyRefusal>,
    {
        let mut snapshot = self.read_session(session_id).await?;
        // A retry is only a revision conflict on this exact row. If the row is
        // deleted and recreated (or its owner changes), the original identity
        // is gone and no approval, lease or outcome may be carried into the new
        // instance.
        if &snapshot.identity() != identity {
            return Err(AcpPolicyRefusal::Denied("acp_session_identity_changed"));
        }
        #[cfg(feature = "workspace-io-fault")]
        self.run_cas_hook();
        for _ in 0..CAS_ATTEMPTS {
            let mut doc = PinDocument::from_metadata(snapshot.metadata.as_deref());
            let expected_version = doc.version;
            let lease = apply(&mut doc, &snapshot)?;
            doc.version = expected_version.saturating_add(1);
            let document_json = serde_json::to_string(&doc)
                .map_err(|_| AcpPolicyRefusal::Failed("acp_pin_invalid"))?;
            if document_json.len() > MAX_DOCUMENT_BYTES {
                return Err(AcpPolicyRefusal::Failed("acp_delegation_retention"));
            }
            let (lease_path, lease_call) = match lease {
                Some((harness_id, call_id)) => (lease_path(&harness_id), call_id),
                None => (String::new(), String::new()),
            };
            let payload = json!({
                "session_id": session_id,
                "owner": identity.owner,
                "created_at_ms": identity.created_at_ms,
                "expected_version": expected_version,
                "lease_path": lease_path,
                "lease_call": lease_call,
                "document_json": document_json,
                "now_ms": crate::domain::timestamp() as i64,
            });
            let persistence = self.inner.persistence.clone();
            let result = blocking(move || persistence.session_acp_delegation_cas(&payload)).await?;
            let applied = result.get("applied").and_then(Value::as_bool) == Some(true);
            let row = result
                .get("rows")
                .and_then(Value::as_array)
                .and_then(|rows| rows.first())
                .and_then(Value::as_array)
                .cloned()
                .ok_or(AcpPolicyRefusal::Failed("acp_session_unknown"))?;
            let next = SessionSnapshot::from_row(row)
                .ok_or(AcpPolicyRefusal::Failed("acp_session_unknown"))?;
            if &next.identity() != identity {
                return Err(AcpPolicyRefusal::Denied("acp_session_identity_changed"));
            }
            snapshot = next;
            if applied {
                return Ok((snapshot, doc));
            }
        }
        Err(AcpPolicyRefusal::Failed("acp_storage_conflict"))
    }

    fn lease_names(&self, snapshot: &SessionSnapshot, harness_id: &str, call_id: &str) -> bool {
        PinDocument::from_metadata(snapshot.metadata.as_deref())
            .pins
            .get(harness_id)
            .and_then(|pin| pin.active.as_ref())
            .is_some_and(|lease| lease.call_id == call_id)
    }

    fn pin_gate(&self, session_id: &str, harness_id: &str) -> Arc<tokio::sync::Mutex<()>> {
        let key = format!("{session_id}\u{1f}{harness_id}");
        let mut gates = self.inner.gates.lock().expect("acp pin gates");
        gates
            .entry(key)
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone()
    }
}

fn unconfirmed_report() -> crate::acp::AcpCleanupReport {
    crate::acp::AcpCleanupReport {
        direct_child_reaped: false,
        exit_status: None,
        group_signal_sent: false,
        forced: false,
        group_clear: false,
        cleanup_confirmed: false,
    }
}

/// Cleanup evidence observed for a delegation whose prompt outcome was lost.
#[derive(Debug)]
enum CleanupProof {
    Confirmed(crate::acp::AcpCleanupReport),
    Unconfirmed(crate::acp::AcpCleanupReport),
    Lost,
}

/// One process slot kept charged because cleanup could not be proven.
struct QuarantinedSlot {
    pin_key: String,
    call_id: String,
    _admission: CallAdmission,
}

/// The two admission tokens move together, including after cleanup handoff.
/// Field order releases the run gate before making process capacity visible.
struct CallAdmission {
    _run: RunGate,
    _process: tokio::sync::OwnedSemaphorePermit,
}

/// Owns one call's charged slots independently of the caller future.
/// Dropping the owner without `release` parks both tokens in quarantine.
struct CallPermit {
    policy: Arc<PolicyInner>,
    pin_key: String,
    call_id: String,
    admission: Option<CallAdmission>,
}

impl CallPermit {
    fn new(
        policy: Arc<PolicyInner>,
        pin_key: String,
        call_id: String,
        run: RunGate,
        process: tokio::sync::OwnedSemaphorePermit,
    ) -> Self {
        Self {
            policy,
            pin_key,
            call_id,
            admission: Some(CallAdmission {
                _run: run,
                _process: process,
            }),
        }
    }

    /// Releases both slots once, after confirmed cleanup and settlement.
    fn release(mut self) {
        drop(self.admission.take());
    }
}

impl Drop for CallPermit {
    fn drop(&mut self) {
        let Some(admission) = self.admission.take() else {
            return;
        };
        self.policy
            .quarantine
            .lock()
            .expect("acp quarantine")
            .push(QuarantinedSlot {
                pin_key: std::mem::take(&mut self.pin_key),
                call_id: std::mem::take(&mut self.call_id),
                _admission: admission,
            });
    }
}

/// Marks the awaiting caller as gone when its delegate future is dropped.
struct AbandonOnDrop(Arc<AtomicBool>);

impl Drop for AbandonOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

struct RunGate {
    runs: Arc<Mutex<HashSet<String>>>,
    run_id: String,
}

impl Drop for RunGate {
    fn drop(&mut self) {
        self.runs
            .lock()
            .expect("acp per-run gate")
            .remove(&self.run_id);
    }
}

#[derive(Clone, Copy)]
enum DelegationInterruption {
    Cancelled,
    Revoked,
}

impl DelegationInterruption {
    fn status(self) -> AcpDelegationStatus {
        match self {
            Self::Cancelled => AcpDelegationStatus::Cancelled,
            Self::Revoked => AcpDelegationStatus::Denied,
        }
    }

    fn code(self) -> &'static str {
        match self {
            Self::Cancelled => "acp_delegation_cancelled",
            Self::Revoked => "acp_workspace_invalid",
        }
    }
}

type WorkspaceRevocation = Option<tokio::sync::watch::Receiver<bool>>;

fn current_interruption(
    cancellation: &crate::runtime::rss_runner::RunCancellation,
    revocation: &WorkspaceRevocation,
) -> Option<DelegationInterruption> {
    if cancellation.requested().is_some() {
        Some(DelegationInterruption::Cancelled)
    } else if revocation.as_ref().is_some_and(|watch| *watch.borrow()) {
        Some(DelegationInterruption::Revoked)
    } else {
        None
    }
}

async fn delegation_interrupted(
    cancellation: &crate::runtime::rss_runner::RunCancellation,
    revocation: &mut WorkspaceRevocation,
) -> DelegationInterruption {
    let revoked = async {
        if let Some(watch) = revocation
            && watch.wait_for(|revoked| *revoked).await.is_ok()
        {
            return;
        }
        std::future::pending::<()>().await;
    };
    tokio::select! {
        biased;
        _ = cancellation.cancelled() => DelegationInterruption::Cancelled,
        _ = revoked => DelegationInterruption::Revoked,
    }
}

enum PromptWait {
    Done(Result<crate::acp::AcpPromptResult, AcpDelegationError>),
    Interrupted(DelegationInterruption),
}

fn build_launch(harness: &AcpHarnessSettings) -> Result<HarnessLaunch, String> {
    if harness.args.len() > MAX_ACP_HARNESS_ARGUMENTS
        || harness.argument_bytes() > MAX_ACP_HARNESS_ARGUMENT_BYTES
    {
        return Err("agent acp_harnesses entry exceeds the argument bound".to_string());
    }
    let command = harness
        .command
        .to_str()
        .ok_or_else(|| "agent acp_harnesses command must be UTF-8".to_string())?
        .to_string();
    if !harness.command.is_absolute() {
        return Err("agent acp_harnesses command must be absolute".to_string());
    }
    // A command that cannot be executed is not a launch definition. This is
    // checked at startup (install) and again by the launch constructor.
    let metadata = std::fs::metadata(&harness.command)
        .map_err(|_| "agent acp_harnesses command must name an executable file".to_string())?;
    if !metadata.is_file() || !executable(&metadata) {
        return Err("agent acp_harnesses command must name an executable file".to_string());
    }
    if (harness.forward_rss_tools || harness.forward_rss_actions) && !cfg!(target_os = "linux") {
        return Err("agent acp_harnesses forward_rss_tools requires Linux".into());
    }
    // Preserve the original identity for never-opted-in sessions only.
    let mut identity = json!({ "command": command, "args": harness.args });
    if harness.forward_rss_tools {
        identity["rss_tool_forwarding"] = json!("read-only/v1");
    }
    if harness.forward_rss_actions {
        identity["rss_action_forwarding"] = json!("reviewed/v1");
    }
    let fingerprint = identity.to_string();
    Ok(HarnessLaunch {
        command: harness.command.clone(),
        arguments: harness.args.iter().map(OsString::from).collect(),
        forward_rss_tools: harness.forward_rss_tools,
        forward_rss_actions: harness.forward_rss_actions,
        fingerprint,
    })
}

fn executable(metadata: &std::fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        metadata.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        let _ = metadata;
        true
    }
}

fn validate_request(request: &AcpDelegationRequest) -> Result<(), AcpPolicyRefusal> {
    if !crate::config_file::valid_acp_harness_id(&request.harness_id) {
        return Err(AcpPolicyRefusal::Denied("acp_harness_invalid"));
    }
    if request.task.is_empty() || request.task.len() > MAX_TASK_BYTES || request.task.contains('\0')
    {
        return Err(AcpPolicyRefusal::Denied("acp_task_invalid"));
    }
    Ok(())
}

fn approval_id(run_id: &str, call_id: &str) -> Result<String, AcpPolicyRefusal> {
    if run_id.is_empty()
        || call_id.is_empty()
        || run_id.len() > 256
        || call_id.len() > 256
        || run_id.contains('\0')
        || call_id.contains('\0')
    {
        return Err(AcpPolicyRefusal::Denied("acp_call_invalid"));
    }
    Ok(format!("acp-delegation:{run_id}:{call_id}"))
}

/// The admitted run deadline, when the gateway recorded one.
fn run_deadline_ms(facts: &AcpRunFacts) -> Option<u64> {
    (facts.deadline_ms > 0).then_some(facts.deadline_ms)
}

fn effective_deadline_ms(run_deadline_ms: Option<u64>, now_ms: u64) -> u64 {
    let cap = now_ms.saturating_add(DELEGATION_DEADLINE_MS);
    match run_deadline_ms {
        Some(deadline) if deadline > 0 => deadline.min(cap),
        _ => cap,
    }
}

fn frozen_deadline(facts: &AcpRunFacts) -> Instant {
    let now = Instant::now();
    let now_ms = crate::domain::timestamp();
    let cap = now + Duration::from_millis(DELEGATION_DEADLINE_MS);
    let wall = match run_deadline_ms(facts) {
        Some(deadline) if deadline <= now_ms => now,
        Some(deadline) => now + Duration::from_millis(deadline - now_ms),
        None => cap,
    };
    let monotonic = facts
        .cancellation
        .deadline_instant()
        .map(Instant::from_std)
        .unwrap_or(cap);
    cap.min(wall).min(monotonic)
}

fn build_preview(
    harness_id: &str,
    workspace: &str,
    new_session: bool,
    task: &str,
    forwards_reads: bool,
    forwards_actions: bool,
) -> Result<String, AcpPolicyRefusal> {
    let mode = if new_session {
        "create a new external session"
    } else {
        "continue the bound external session"
    };
    // The complete submitted text is shown; an approval must never cover a
    // task the operator could not read in full.
    let read_notice = if forwards_reads {
        "\nWhen the run allows reads, the harness may also use RSS read_file and search_files in this workspace."
    } else {
        ""
    };
    let actions_notice = if forwards_actions {
        "\nThe harness may request RSS write and process actions under the run policy. This approval does not approve those actions."
    } else {
        ""
    };
    let preview = format!(
        "Delegate to ACP harness `{harness_id}` in workspace `{workspace}` ({mode}).\n\
         Task ({bytes} bytes, complete):\n{task}\n\
         The external program runs as the local user with this gateway's file and network \
         access; RustScript does not sandbox it or proxy its model credential.{read_notice}{actions_notice}",
        bytes = task.len()
    );
    if preview.len() > MAX_PREVIEW_BYTES {
        return Err(AcpPolicyRefusal::Denied("acp_approval_preview_unavailable"));
    }
    Ok(preview)
}

fn stop_reason_code(reason: AcpStopReason) -> &'static str {
    match reason {
        AcpStopReason::EndTurn => "end_turn",
        AcpStopReason::MaxTokens => "max_tokens",
        AcpStopReason::MaxTurnRequests => "max_turn_requests",
        AcpStopReason::Refusal => "refusal",
        AcpStopReason::Cancelled => "cancelled",
        AcpStopReason::Other => "other",
    }
}

fn stop_reason_from_code(code: &str) -> Option<AcpStopReason> {
    match code {
        "end_turn" => Some(AcpStopReason::EndTurn),
        "max_tokens" => Some(AcpStopReason::MaxTokens),
        "max_turn_requests" => Some(AcpStopReason::MaxTurnRequests),
        "refusal" => Some(AcpStopReason::Refusal),
        "cancelled" => Some(AcpStopReason::Cancelled),
        "other" => Some(AcpStopReason::Other),
        _ => None,
    }
}

fn clamp_text(text: &mut String, budget: usize, truncated: &mut bool) {
    if text.len() <= budget {
        return;
    }
    let mut end = budget;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text.truncate(end);
    *truncated = true;
}

/// Shrinks the text until the whole serialized result envelope fits the run's
/// tool-output budget, preserving UTF-8 boundaries.
///
/// The pre-spawn budget check guarantees that the typed budget refusal itself
/// fits. An outcome that cannot carry any text is therefore replaced by that
/// refusal directly; there is no intermediate "drop the code and hope" path.
fn bounded_result(mut result: AcpDelegationResult, budget: usize) -> AcpDelegationResult {
    if envelope_len(&result) <= budget {
        return result;
    }
    let source = result.text.clone();
    let mut boundaries: Vec<usize> = source.char_indices().map(|(index, _)| index).collect();
    boundaries.push(source.len());
    let fitting = boundaries.partition_point(|&end| {
        result.text = source[..end].to_string();
        envelope_len(&result) <= budget
    });
    let chosen = if fitting == 0 {
        0
    } else {
        boundaries[fitting - 1]
    };
    result.text = source[..chosen].to_string();
    if chosen < source.len() {
        result.truncated = true;
    }
    if envelope_len(&result) <= budget {
        return result;
    }
    budget_refusal_result(&result.harness_id, result.replayed)
}

/// Smallest possible typed refusal for one harness. Below this budget no ACP
/// result envelope may be emitted at all.
fn minimum_success_envelope_bytes(harness_id: &str) -> usize {
    let result = AcpDelegationResult::settled(
        harness_id,
        AcpDelegationStatus::Completed,
        String::new(),
        Some(AcpStopReason::EndTurn),
        false,
        None,
        false,
    );
    result.serialized_envelope_bytes()
}

/// Smallest possible typed refusal for one harness.
fn minimum_refusal_envelope_bytes(harness_id: &str) -> usize {
    envelope_len(&budget_refusal_result(harness_id, false))
}

/// Smallest budget at which either a complete success or the typed budget
/// refusal can always be delivered at the public boundary.
fn minimum_deliverable_envelope_bytes(harness_id: &str) -> usize {
    minimum_success_envelope_bytes(harness_id).max(minimum_refusal_envelope_bytes(harness_id))
}

/// Minimal bounded refusal used when an outcome cannot be encoded within the
/// configured budget. It never claims a delivered result.
fn budget_refusal_result(harness_id: &str, replayed: bool) -> AcpDelegationResult {
    AcpDelegationResult::settled(
        harness_id,
        AcpDelegationStatus::Failed,
        String::new(),
        None,
        false,
        Some("acp_delegation_budget"),
        replayed,
    )
}

fn envelope_len(result: &AcpDelegationResult) -> usize {
    serde_json::to_vec(&result.to_json())
        .map(|bytes| bytes.len())
        .unwrap_or(usize::MAX)
}

fn lease_path(harness_id: &str) -> String {
    format!("$.\"{METADATA_KEY}\".\"pins\".\"{harness_id}\".\"active\".\"call_id\"")
}

fn manual_resolver(resolver: &str) -> bool {
    resolver == "http-bearer"
        || resolver
            .strip_prefix("telegram:")
            .is_some_and(|id| !id.is_empty() && id.bytes().all(|byte| byte.is_ascii_digit()))
}

async fn blocking<T, F>(operation: F) -> Result<T, AcpPolicyRefusal>
where
    F: FnOnce() -> Result<T, crate::gateway::store::StorageError> + Send + 'static,
    T: Send + 'static,
{
    match tokio::task::spawn_blocking(operation).await {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(_)) | Err(_) => Err(AcpPolicyRefusal::Failed("acp_storage_unavailable")),
    }
}

async fn blocking_gateway<T, F>(operation: F) -> Result<T, AcpPolicyRefusal>
where
    F: FnOnce() -> Result<T, &'static str> + Send + 'static,
    T: Send + 'static,
{
    match tokio::task::spawn_blocking(operation).await {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(code)) => Err(AcpPolicyRefusal::Denied(code)),
        Err(_) => Err(AcpPolicyRefusal::Failed("acp_storage_unavailable")),
    }
}

fn first_row(value: &Value) -> Option<Vec<Value>> {
    sqlite_storage_first_row(value)
}

/// Admitted workspace resolved from the session's authoritative binding.
#[derive(Clone)]
struct AdmittedWorkspace {
    path: String,
    generation: u64,
}

fn admitted_workspace(
    facts: &AcpRunFacts,
    allowed_roots: &[PathBuf],
) -> Result<AdmittedWorkspace, AcpPolicyRefusal> {
    let Some(authority) = facts.workspace.as_ref() else {
        return Err(AcpPolicyRefusal::Denied("acp_workspace_unbound"));
    };
    if authority.revoked() {
        return Err(AcpPolicyRefusal::Denied("acp_workspace_invalid"));
    }
    authority
        .check()
        .map_err(|_| AcpPolicyRefusal::Denied("acp_workspace_invalid"))?;
    let path = PathBuf::from(authority.canonical_path());
    if !path.is_absolute()
        || path
            .components()
            .any(|component| matches!(component, std::path::Component::ParentDir))
    {
        return Err(AcpPolicyRefusal::Denied("acp_workspace_invalid"));
    }
    // The admitted boundary must still be the canonical directory.
    let canonical = std::fs::canonicalize(&path)
        .map_err(|_| AcpPolicyRefusal::Denied("acp_workspace_invalid"))?;
    if canonical != path {
        return Err(AcpPolicyRefusal::Denied("acp_workspace_invalid"));
    }
    if !allowed_roots.is_empty() && !allowed_roots.iter().any(|root| path.starts_with(root)) {
        return Err(AcpPolicyRefusal::Denied("acp_workspace_invalid"));
    }
    Ok(AdmittedWorkspace {
        path: authority.canonical_path().to_string(),
        generation: authority.generation(),
    })
}

/// Durable identity of one exact session row. A replacement row with the same
/// id but a new owner or creation time is a different instance and never
/// inherits an approval, lease, outcome or charge.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct SessionIdentity {
    owner: String,
    created_at_ms: i64,
}

/// Durable session columns read by the policy.
#[derive(Clone)]
struct SessionSnapshot {
    owner: String,
    toolset_hash: String,
    metadata: Option<String>,
    created_at_ms: i64,
}

impl SessionSnapshot {
    /// Durable row identity: a recreated session with the same ID but a new
    /// owner or creation time is a different instance and never inherits a
    /// previous document.
    fn identity(&self) -> SessionIdentity {
        SessionIdentity {
            owner: self.owner.clone(),
            created_at_ms: self.created_at_ms,
        }
    }

    fn from_row(row: Vec<Value>) -> Option<Self> {
        let text = |index: usize| {
            row.get(index)
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string()
        };
        row.first()?.as_str()?;
        Some(Self {
            owner: text(6),
            toolset_hash: text(12),
            metadata: row.get(13).and_then(Value::as_str).map(str::to_string),
            created_at_ms: row.get(15).and_then(Value::as_i64).unwrap_or_default(),
        })
    }
}

/// Private durable delegation document kept under `$.acp_delegation`.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct PinDocument {
    #[serde(default)]
    version: i64,
    #[serde(default)]
    pins: BTreeMap<String, AcpPin>,
    #[serde(default)]
    calls: BTreeMap<String, AcpCallRecord>,
    #[serde(default)]
    pending_approvals: BTreeMap<String, ApprovalBinding>,
}

impl Default for PinDocument {
    fn default() -> Self {
        Self {
            version: -1,
            pins: BTreeMap::new(),
            calls: BTreeMap::new(),
            pending_approvals: BTreeMap::new(),
        }
    }
}

impl PinDocument {
    fn from_metadata(metadata: Option<&str>) -> Self {
        let Some(metadata) = metadata else {
            return Self::default();
        };
        let Ok(value) = serde_json::from_str::<Value>(metadata) else {
            return Self::default();
        };
        let Some(mut document) = value.get(METADATA_KEY).cloned() else {
            return Self::default();
        };
        if document.get("version").is_none()
            && let Some(object) = document.as_object_mut()
        {
            // An absent document is version -1; a stored document without a
            // version field is treated as the first durable generation.
            object.insert("version".to_string(), Value::from(-1));
        }
        serde_json::from_value(document).unwrap_or_default()
    }

    fn expire_approvals(&mut self, now_ms: u64) {
        self.pending_approvals
            .retain(|_, binding| binding.expires_at_ms > now_ms);
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum PinPhase {
    /// A remote session may exist but its ID is not durable: never reuse.
    Creating,
    /// The peer session ID is durable and may be restored.
    #[default]
    Bound,
    /// A prompt may have run without settlement: never reuse or rebuild.
    Unknown,
    /// Cleanup of one call could not be proven. Ownership of the pin and its
    /// process slot is retained until a real terminal cleanup exists.
    CleanupPending,
}

impl PinPhase {
    fn blocks_new_calls(self) -> bool {
        !matches!(self, Self::Bound)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct AcpPin {
    owner: String,
    workspace: String,
    #[serde(default)]
    workspace_generation: u64,
    launch: String,
    phase: PinPhase,
    #[serde(default)]
    external_session_id: Option<String>,
    #[serde(default)]
    active: Option<ActiveLease>,
    /// A cleanup proof was never obtained; the pin and its process slot stay
    /// owned and no later call may take this binding.
    #[serde(default)]
    cleanup_pending: bool,
    version: u64,
}

impl AcpPin {
    fn new(owner: String, workspace: &AdmittedWorkspace, launch: String) -> Self {
        Self {
            owner,
            workspace: workspace.path.clone(),
            workspace_generation: workspace.generation,
            launch,
            phase: PinPhase::Bound,
            external_session_id: None,
            active: None,
            cleanup_pending: false,
            version: 0,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ActiveLease {
    call_id: String,
    run_id: String,
    expires_at_ms: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum CallPhase {
    /// Durable preparation before any process exists. A crash after this write
    /// may have spawned, so the call is never reported as `NotStarted`.
    Prepared,
    /// `session/new` may have run and its ID was never persisted.
    Creating,
    /// The peer session ID is durable; no prompt intent was written.
    SessionBound,
    /// A restore of an already-bound peer session was issued; the prompt send
    /// intent was not written. Recoverable once the owning run is terminal.
    Restoring,
    /// The prompt send intent is durable; no settlement exists.
    PromptIntent,
    /// The call settled; the recorded outcome is authoritative.
    Settled,
}

impl CallPhase {
    /// Durable settlement classification shared with the effect vocabulary.
    fn settlement(self) -> crate::effects::DelegationSettlement {
        match self {
            Self::Settled => crate::effects::DelegationSettlement::Settled,
            Self::Prepared
            | Self::Creating
            | Self::SessionBound
            | Self::Restoring
            | Self::PromptIntent => crate::effects::DelegationSettlement::Indeterminate,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct AcpCallRecord {
    call_id: String,
    run_id: String,
    #[serde(default)]
    session_identity: SessionIdentity,
    harness_id: String,
    approval_id: String,
    #[serde(default)]
    approval_resolver: Option<String>,
    task: String,
    launch: String,
    workspace: String,
    #[serde(default)]
    workspace_generation: u64,
    owner: String,
    toolset_hash: String,
    pin_version_at_start: u64,
    phase: CallPhase,
    /// A real terminal cleanup report for this call was observed. Only such a
    /// call may have its stale lease reclaimed after its owning run is durable
    /// terminal; a terminal run alone never proves the child was reaped.
    #[serde(default)]
    cleanup_confirmed: bool,
    #[serde(default)]
    outcome: Option<SettledOutcome>,
    #[serde(default)]
    prompt_intent_at_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct ApprovalBinding {
    run_id: String,
    session_id: String,
    #[serde(default)]
    session_identity: SessionIdentity,
    tool_call_id: String,
    harness_id: String,
    task: String,
    launch: String,
    workspace: String,
    workspace_generation: u64,
    owner: String,
    toolset_hash: String,
    pin_version: u64,
    new_session: bool,
    expires_at_ms: u64,
}

struct WitnessFacts {
    resolver: String,
    expires_at_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct SettledOutcome {
    status: AcpDelegationStatus,
    text: String,
    #[serde(default)]
    stop_reason: Option<String>,
    truncated: bool,
    #[serde(default)]
    code: Option<String>,
}

impl SettledOutcome {
    fn to_result(&self, harness_id: &str, replayed: bool) -> AcpDelegationResult {
        AcpDelegationResult::settled(
            harness_id,
            self.status,
            self.text.clone(),
            self.stop_reason.as_deref().and_then(stop_reason_from_code),
            self.truncated,
            self.code.as_deref().and_then(known_code),
            replayed,
        )
    }
}

/// Only static diagnostic codes are re-emitted; anything else is dropped.
fn known_code(code: &str) -> Option<&'static str> {
    const CODES: &[&str] = &[
        "acp_delegation_invalid_launch",
        "acp_delegation_spawn_failed",
        "acp_delegation_deadline",
        "acp_delegation_not_initialized",
        "acp_delegation_invalid_phase",
        "acp_delegation_protocol_version",
        "acp_delegation_initialize_failed",
        "acp_session_create_failed",
        "acp_session_restore_unsupported",
        "acp_session_restore_failed",
        "acp_session_mismatch",
        "acp_delegation_prompt_failed",
        "acp_delegation_task_invalid",
        "acp_delegation_frame_too_large",
        "acp_delegation_notification_flood",
        "acp_harness_exited",
        "acp_delegation_cancelled",
        "acp_delegation_closed",
        "acp_stop_reason",
        "acp_cleanup_unconfirmed",
        "acp_cleanup_unverified",
        "acp_session_indeterminate",
        "acp_prompt_indeterminate",
        "acp_storage_unavailable",
        "acp_storage_conflict",
        "acp_storage_not_committed",
        "acp_pin_invalid",
        "acp_call_missing",
        "acp_pin_missing",
        "acp_call_record_invalid",
        "acp_call_settled",
        "acp_call_mismatch",
        "acp_call_interrupted",
        "acp_delegation_budget",
        "acp_session_identity_changed",
        "acp_delegation_retention",
        "acp_approval_capacity",
        "acp_approval_stale",
        "acp_approval_mismatch",
        "acp_approval_expired",
        "acp_approval_not_one_time",
        "acp_approval_risk",
        "acp_approval_preview_unavailable",
        "acp_approval_not_user",
        "acp_approval_not_found",
        "acp_approval_unavailable",
        "acp_human_review_required",
        "acp_run_inactive",
        "acp_binding_mismatch",
        "acp_workspace_unbound",
        "acp_workspace_invalid",
        "acp_harness_invalid",
        "acp_task_invalid",
        "acp_call_invalid",
        "acp_harness_unknown",
    ];
    CODES.iter().copied().find(|known| *known == code)
}

/// Adapter between the bundled RSS pinned invocation and the delegation policy.
/// Scope and registry come from the service's retained run, never the guest.
pub(crate) async fn run_rss_delegation(
    policy: &AcpDelegationPolicy,
    persistence: &Arc<GatewayPersistence>,
    context: &crate::domain::RunContext,
    facts: &AcpRunFacts,
    registry: &crate::registry::ToolRegistrySnapshot,
    call_id: &str,
    arguments: &Value,
) -> Value {
    use crate::effects::DelegationSettlement;
    use crate::runtime::agent_host::pinned_outcome;

    let bare_refusal = |code| pinned_outcome(false, "", "", code, code, "");
    if context.metadata["registry_identity"].as_str() != Some(registry.identity())
        || registry
            .validate_arguments(DELEGATION_TOOL_NAME, arguments)
            .is_err()
    {
        return bare_refusal("acp_arguments_invalid");
    }
    let Some(harness_id) = arguments["harness_id"].as_str() else {
        return bare_refusal("acp_arguments_invalid");
    };
    let Some(task) = arguments["task"].as_str() else {
        return bare_refusal("acp_arguments_invalid");
    };
    let Some(budget) = context.limits["max_tool_output_bytes"]
        .as_u64()
        .and_then(|n| usize::try_from(n).ok())
    else {
        return bare_refusal("acp_delegation_budget");
    };
    // Refuse before an approval or process when the canonical minimum cannot
    // fit. No oversized failure result is emitted either.
    let smallest = AcpDelegationResult::settled(
        harness_id,
        AcpDelegationStatus::Completed,
        String::new(),
        Some(AcpStopReason::EndTurn),
        true,
        None,
        false,
    );
    if encode_rss_result(&smallest, call_id, budget).is_none() {
        return bare_refusal("acp_delegation_budget");
    }
    let refusal = |status, code| AcpDelegationResult::refusal(harness_id, status, code);
    let request = AcpDelegationRequest {
        harness_id: harness_id.to_owned(),
        task: task.to_owned(),
    };
    let scope = AcpDelegationScope {
        run_id: context.run_id.clone(),
        session_id: context.session_id.clone(),
        tool_call_id: call_id.to_owned(),
    };
    let outcome = async {
        let key = approval_id(&scope.run_id, &scope.tool_call_id)?;
        let witness = AcpApprovalWitness::new(key);
        match policy.call_settlement(&scope.session_id, call_id).await? {
            DelegationSettlement::Settled => {
                return Ok(policy.delegate(&scope, &request, &witness).await);
            }
            DelegationSettlement::Indeterminate => {
                return Ok(refusal(
                    AcpDelegationStatus::Indeterminate,
                    "acp_call_indeterminate",
                ));
            }
            DelegationSettlement::NotStarted => {}
        }
        if !matches!(
            context.metadata["approval_settings"]["process"].as_str(),
            Some("ask" | "allow")
        ) {
            return Err(AcpPolicyRefusal::Denied("approval_policy_denied"));
        }
        let challenge = policy.request_approval(&scope, &request).await?;
        wait_for_rss_approval(persistence, &scope, facts, &challenge).await?;
        Ok(policy.delegate(&scope, &request, &witness).await)
    }
    .await;
    let result =
        outcome.unwrap_or_else(|error: AcpPolicyRefusal| refusal(error.status(), error.code()));
    encode_rss_result(&result, call_id, budget)
        .unwrap_or_else(|| bare_refusal("acp_delegation_budget"))
}

async fn wait_for_rss_approval(
    persistence: &Arc<GatewayPersistence>,
    scope: &AcpDelegationScope,
    facts: &AcpRunFacts,
    challenge: &AcpApprovalChallenge,
) -> Result<(), AcpPolicyRefusal> {
    loop {
        if facts.cancellation.requested().is_some() {
            return Err(AcpPolicyRefusal::Denied("acp_delegation_cancelled"));
        }
        if crate::domain::timestamp() >= challenge.expires_at_ms {
            return Err(AcpPolicyRefusal::TimedOut("acp_approval_expired"));
        }
        let store = Arc::clone(persistence);
        let id = challenge.approval_id.clone();
        let stored = tokio::select! {
            biased;
            _ = facts.cancellation.cancelled() => return Err(AcpPolicyRefusal::Denied("acp_delegation_cancelled")),
            stored = blocking_gateway(move || store.approval_get(&id).map_err(|_| "acp_storage_unavailable")) => stored?,
        };
        let row = sqlite_storage_first_row(&stored)
            .ok_or(AcpPolicyRefusal::Denied("acp_approval_unavailable"))?;
        if row.first().and_then(Value::as_str) != Some(challenge.approval_id.as_str())
            || row.get(1).and_then(Value::as_str) != Some(scope.run_id.as_str())
            || row.get(2).and_then(Value::as_str) != Some(scope.session_id.as_str())
            || row.get(3).and_then(Value::as_str) != Some(scope.tool_call_id.as_str())
            || row.get(4).and_then(Value::as_str) != Some(DELEGATION_TOOL_NAME)
        {
            return Err(AcpPolicyRefusal::Denied("acp_approval_invalid"));
        }
        match row.get(7).and_then(Value::as_str) {
            Some("approved") => return Ok(()), // policy independently verifies the human resolver
            Some("pending") => tokio::select! {
                biased;
                _ = facts.cancellation.cancelled() => return Err(AcpPolicyRefusal::Denied("acp_delegation_cancelled")),
                _ = tokio::time::sleep(Duration::from_millis(50)) => {},
            },
            _ => return Err(AcpPolicyRefusal::Denied("acp_approval_denied")),
        }
    }
}

#[derive(Serialize)]
struct AcpPublicResult<'a> {
    harness_id: &'a str,
    status: AcpDelegationStatus,
    text: &'a str,
    stop_reason: Option<&'static str>,
    truncated: bool,
}

/// Bound the actual projected block, including both the fallback display text
/// and the typed canonical result. This counts JSON escapes and UTF-8 bytes.
fn encode_rss_result(result: &AcpDelegationResult, call_id: &str, budget: usize) -> Option<Value> {
    let ok = result.status == AcpDelegationStatus::Completed;
    let code = result.code.unwrap_or("");
    let error = if ok {
        json!({})
    } else {
        json!({"code": code, "message": code})
    };
    let encode = |text: &str, truncated: bool| {
        let data = serde_json::to_value(AcpPublicResult {
            harness_id: &result.harness_id,
            status: result.status,
            text,
            stop_reason: result.stop_reason.map(stop_reason_code),
            truncated,
        })
        .ok()?;
        let block = json!({
            "type": "tool_result", "tool_call_id": call_id, "name": DELEGATION_TOOL_NAME,
            "content": text, "is_error": !ok, "result": data, "error": error, "truncated": truncated,
        });
        (block.to_string().len() <= budget).then(|| {
            crate::runtime::agent_host::pinned_outcome(ok, text, "", code, code, &data.to_string())
        })
    };
    if let Some(full) = encode(&result.text, result.truncated) {
        return Some(full);
    }
    let mut prefix = encode("", true)?;
    let mut low = 1;
    let mut high = result.text.len();
    while low <= high {
        let middle = low + (high - low) / 2;
        let mut end = middle;
        while !result.text.is_char_boundary(end) {
            end -= 1;
        }
        if let Some(encoded) = encode(&result.text[..end], true) {
            prefix = encoded;
            low = middle + 1;
        } else {
            high = middle - 1;
        }
    }
    Some(prefix)
}
