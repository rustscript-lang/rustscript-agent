//! Injectable durable lifecycle, clock, tokens, and approval.

use std::{
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use parking_lot::Mutex;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::tool_result::{ToolError, ToolResult};

use super::types::{
    CapabilityOwner, CapabilityRisk, CommitOutcome, DurableStarted, LifecycleError,
    LifecycleLimits, PrepareMetadata, PrepareOutcome, TokenClaims,
};

/// Wall/monotonic clock used by prepare and commit.
pub trait LifecycleClock: Send + Sync {
    fn now_ms(&self) -> u64;
    fn now(&self) -> Instant;
    /// Monotonic milliseconds from an admitted origin.
    ///
    /// Fake clocks may return `now_ms()` so JumpClock tests stay deterministic.
    /// Overflow is fail-closed (`None`).
    fn monotonic_ms(&self) -> Option<u64> {
        Some(self.now_ms())
    }
}

/// Serialize a duration as whole milliseconds, ceiling any positive sub-ms
/// value to `1` so a non-zero budget cannot collapse to zero. Zero stays zero.
pub fn positive_duration_ms(duration: Duration) -> u64 {
    match u64::try_from(duration.as_millis()) {
        Ok(0) if !duration.is_zero() => 1,
        Ok(ms) => ms,
        Err(_) => u64::MAX,
    }
}

/// Issues opaque, unforgeable execution token identifiers.
pub trait TokenIssuer: Send + Sync {
    fn issue(&self) -> String;
}

/// Durable run/parent/replay/started/result/interrupt boundary.
pub trait DurableToolLifecycle: Send + Sync {
    fn assert_active_run(&self, run_id: &str) -> Result<(), LifecycleError>;
    fn prepare_parent(
        &self,
        run_id: &str,
        call_id: &str,
        tool_name: &str,
    ) -> Result<(), LifecycleError>;
    /// Original Native parent arguments, independent of the bridge request.
    /// Embedders that invoke retained programs directly must supply these facts.
    fn parent_arguments(
        &self,
        _run_id: &str,
        _call_id: &str,
        _tool_name: &str,
    ) -> Result<Option<Value>, LifecycleError> {
        Ok(None)
    }
    fn replay_result(
        &self,
        run_id: &str,
        call_id: &str,
        tool_name: &str,
    ) -> Result<Option<Value>, LifecycleError>;
    fn commit_started(&self, record: &DurableStarted) -> Result<(), LifecycleError>;
    fn commit_result(&self, call_id: &str, result: &Value) -> Result<Value, LifecycleError>;
    fn interrupt(&self, call_id: &str) -> Result<(), LifecycleError>;
}

/// Approval policy. Returns the approved risk ceiling.
pub trait ApprovalGate: Send + Sync {
    fn authorize(&self, metadata: &PrepareMetadata) -> Result<CapabilityRisk, LifecycleError>;

    /// Record an RSS-owned decision against immutable native call facts. Gates
    /// that do not support review attestations reject this operation by default.
    fn attest(
        &self,
        _owner: &CapabilityOwner,
        _metadata: &PrepareMetadata,
        _generation: u64,
        _now_ms: u64,
        _deadline_ms: u64,
    ) -> Result<(), LifecycleError> {
        Err(LifecycleError::ApprovalDenied {
            reason: "approval gate does not accept review attestations".to_string(),
        })
    }

    /// Context-aware check used after lifecycle owner, run, registry, deadline,
    /// and cancellation validation.
    fn authorize_at(
        &self,
        metadata: &PrepareMetadata,
        _generation: u64,
        _now_ms: u64,
    ) -> Result<CapabilityRisk, LifecycleError> {
        self.authorize(metadata)
    }
}

/// Cooperative cancellation observed at prepare/commit.
pub trait CancellationFlag: Send + Sync {
    fn is_cancelled(&self) -> bool;
}

/// Production clock: unix milliseconds plus monotonic Instant.
#[derive(Debug, Default)]
pub struct SystemClock;

fn system_clock_origin() -> Instant {
    static ORIGIN: OnceLock<Instant> = OnceLock::new();
    *ORIGIN.get_or_init(Instant::now)
}

impl LifecycleClock for SystemClock {
    fn now_ms(&self) -> u64 {
        crate::domain::timestamp()
    }

    fn now(&self) -> Instant {
        Instant::now()
    }

    fn monotonic_ms(&self) -> Option<u64> {
        let elapsed = system_clock_origin().elapsed().as_millis();
        let ms = u64::try_from(elapsed).ok()?;
        (ms <= i64::MAX as u64).then_some(ms)
    }
}

/// Unforgeable UUID token issuer.
#[derive(Debug, Default)]
pub struct UuidIssuer;

impl TokenIssuer for UuidIssuer {
    fn issue(&self) -> String {
        Uuid::new_v4().to_string()
    }
}

/// Default gate: approve the requested class as the ceiling.
#[derive(Debug, Default)]
pub struct AllowAllApproval;

impl ApprovalGate for AllowAllApproval {
    fn authorize(&self, metadata: &PrepareMetadata) -> Result<CapabilityRisk, LifecycleError> {
        Ok(metadata.risk_class)
    }
}

#[derive(Clone, Debug)]
struct ApprovalAttestation {
    owner: CapabilityOwner,
    metadata: PrepareMetadata,
    generation: u64,
    expires_at_ms: u64,
}

#[derive(Default)]
struct GuardianApprovalState {
    pending: HashMap<String, ApprovalAttestation>,
}

/// Fact-checking, one-use approval gate for the production RSS Guardian path.
/// It stores only native identity facts; RSS owns the assessment and outcome.
pub struct GuardianApprovalGate {
    clock: Arc<dyn LifecycleClock>,
    max_pending: usize,
    state: Mutex<GuardianApprovalState>,
}

impl GuardianApprovalGate {
    pub fn new(clock: Arc<dyn LifecycleClock>, max_pending: usize) -> Self {
        Self {
            clock,
            max_pending: max_pending.max(1),
            state: Mutex::new(GuardianApprovalState::default()),
        }
    }

    fn denied(reason: &'static str) -> LifecycleError {
        LifecycleError::ApprovalDenied {
            reason: reason.to_string(),
        }
    }
}

impl ApprovalGate for GuardianApprovalGate {
    fn authorize(&self, _metadata: &PrepareMetadata) -> Result<CapabilityRisk, LifecycleError> {
        Err(Self::denied("approval context is required"))
    }

    fn attest(
        &self,
        owner: &CapabilityOwner,
        metadata: &PrepareMetadata,
        generation: u64,
        now_ms: u64,
        deadline_ms: u64,
    ) -> Result<(), LifecycleError> {
        if metadata.risk_class == CapabilityRisk::Read {
            return Err(Self::denied(
                "read-only actions do not accept write approval",
            ));
        }
        if now_ms >= deadline_ms || self.clock.now_ms() >= deadline_ms {
            return Err(LifecycleError::DeadlineElapsed);
        }
        let mut state = self.state.lock();
        let now = self.clock.now_ms();
        state.pending.retain(|_, fact| fact.expires_at_ms > now);
        if state.pending.contains_key(&metadata.call_id) {
            return Err(Self::denied("approval for this call is already pending"));
        }
        if state.pending.len() >= self.max_pending {
            return Err(Self::denied("approval review capacity is exhausted"));
        }
        state.pending.insert(
            metadata.call_id.clone(),
            ApprovalAttestation {
                owner: owner.clone(),
                metadata: metadata.clone(),
                generation,
                expires_at_ms: deadline_ms,
            },
        );
        Ok(())
    }

    fn authorize_at(
        &self,
        metadata: &PrepareMetadata,
        generation: u64,
        now_ms: u64,
    ) -> Result<CapabilityRisk, LifecycleError> {
        let mut state = self.state.lock();
        let Some(fact) = state.pending.remove(&metadata.call_id) else {
            return if metadata.risk_class == CapabilityRisk::Read {
                Ok(CapabilityRisk::Read)
            } else {
                Err(Self::denied("Guardian approval is required"))
            };
        };
        if &fact.metadata != metadata {
            return Err(Self::denied("approval does not match the original action"));
        }
        if fact.owner.run() != metadata.run_id {
            return Err(Self::denied("approval owner does not match the action run"));
        }
        if fact.generation != generation {
            return Err(Self::denied("approval context is stale"));
        }
        if now_ms >= fact.expires_at_ms || self.clock.now_ms() >= fact.expires_at_ms {
            return Err(LifecycleError::DeadlineElapsed);
        }
        Ok(metadata.risk_class)
    }
}

/// Default cancellation: never cancelled.
#[derive(Debug, Default)]
pub struct NeverCancelled;

impl CancellationFlag for NeverCancelled {
    fn is_cancelled(&self) -> bool {
        false
    }
}

/// Per-call cancellation state observed at prepare/authorize/commit/pre-effect.
///
/// The lifecycle-wide [`CancellationFlag`] covers executor shutdown; this
/// source binds an individual admitted call's RSS control root to native
/// capability authorization and settlement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CallCancellationState {
    Active,
    Cancelled,
    DeadlineElapsed,
}

/// Optional call-scoped cancellation source.
///
/// The default implementation keeps every call active so legacy lifecycle
/// callers are unchanged.
pub trait CallCancellationSource: Send + Sync {
    fn call_state(&self, _call_id: &str) -> CallCancellationState {
        CallCancellationState::Active
    }
}

/// Default call-scoped source: no call is individually cancelled.
#[derive(Debug, Default)]
pub struct AllowAllCallCancellation;

impl CallCancellationSource for AllowAllCallCancellation {}

/// Per-lifecycle policy for an open token that already crossed its publication
/// fence when its lease is aborted or its run is recovered.
///
/// The managed/agent-run lifecycle keeps the base behavior: an abort or
/// recovery interrupts the token and the durable journal records the
/// interruption. The standalone MCP executor instead settles the exact
/// published effect through one canonical receipt, so it is the only owner
/// that enables [`PublishedTokenPolicy::RetainForSettlement`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum PublishedTokenPolicy {
    /// Base behavior: abort and recovery interrupt every open token.
    #[default]
    Abort,
    /// MCP behavior: a published or publishing token keeps its right to one
    /// canonical receipt; abort and recovery must not retract it.
    RetainForSettlement,
}

/// Builder for [`CapabilityLifecycle`].
pub struct CapabilityLifecycleBuilder {
    owner: Option<CapabilityOwner>,
    registry_identity: Option<String>,
    workspace: Option<PathBuf>,
    limits: Option<LifecycleLimits>,
    deadline_ms: Option<u64>,
    clock: Option<Arc<dyn LifecycleClock>>,
    tokens: Option<Arc<dyn TokenIssuer>>,
    durable: Option<Arc<dyn DurableToolLifecycle>>,
    approval: Option<Arc<dyn ApprovalGate>>,
    cancellation: Option<Arc<dyn CancellationFlag>>,
    call_cancellation: Option<Arc<dyn CallCancellationSource>>,
    defer_lease_abort: bool,
    published_token_policy: PublishedTokenPolicy,
    generation: u64,
}

impl Default for CapabilityLifecycleBuilder {
    fn default() -> Self {
        Self {
            owner: None,
            registry_identity: None,
            workspace: None,
            limits: None,
            deadline_ms: None,
            clock: None,
            tokens: None,
            durable: None,
            approval: None,
            cancellation: None,
            call_cancellation: None,
            defer_lease_abort: false,
            published_token_policy: PublishedTokenPolicy::Abort,
            generation: 1,
        }
    }
}

impl CapabilityLifecycleBuilder {
    pub fn owner(mut self, owner: CapabilityOwner) -> Self {
        self.owner = Some(owner);
        self
    }

    pub fn registry_identity(mut self, identity: impl Into<String>) -> Self {
        self.registry_identity = Some(identity.into());
        self
    }

    pub fn workspace(mut self, workspace: impl Into<PathBuf>) -> Self {
        self.workspace = Some(workspace.into());
        self
    }

    pub fn limits(mut self, limits: LifecycleLimits) -> Self {
        self.limits = Some(limits);
        self
    }

    pub fn deadline_ms(mut self, deadline_ms: u64) -> Self {
        self.deadline_ms = Some(deadline_ms);
        self
    }

    pub fn clock(mut self, clock: Arc<dyn LifecycleClock>) -> Self {
        self.clock = Some(clock);
        self
    }

    pub fn tokens(mut self, tokens: Arc<dyn TokenIssuer>) -> Self {
        self.tokens = Some(tokens);
        self
    }

    pub fn durable(mut self, durable: Arc<dyn DurableToolLifecycle>) -> Self {
        self.durable = Some(durable);
        self
    }

    pub fn approval(mut self, approval: Arc<dyn ApprovalGate>) -> Self {
        self.approval = Some(approval);
        self
    }

    pub fn cancellation(mut self, cancellation: Arc<dyn CancellationFlag>) -> Self {
        self.cancellation = Some(cancellation);
        self
    }

    /// Installs a call-scoped cancellation source. Legacy builders may omit it;
    /// every call stays active by default.
    pub fn call_cancellation(mut self, call_cancellation: Arc<dyn CallCancellationSource>) -> Self {
        self.call_cancellation = Some(call_cancellation);
        self
    }

    /// Declares that the owner settles every call through
    /// [`CapabilityLifecycle::settle_call_with_receipt`] and therefore must not
    /// receive host-state abort leases. The standalone MCP executor sets this;
    /// managed/gateway builders keep the default and their RAII abort leases.
    pub fn defer_lease_abort(mut self, defer: bool) -> Self {
        self.defer_lease_abort = defer;
        self
    }

    /// Selects how abort and recovery treat a token whose effect already
    /// crossed its publication fence. The manager/agent-run default is
    /// [`PublishedTokenPolicy::Abort`]; only the standalone MCP executor
    /// enables [`PublishedTokenPolicy::RetainForSettlement`].
    pub fn published_token_policy(mut self, policy: PublishedTokenPolicy) -> Self {
        self.published_token_policy = policy;
        self
    }

    pub fn generation(mut self, generation: u64) -> Self {
        self.generation = generation;
        self
    }

    pub fn build(self) -> Result<CapabilityLifecycle, LifecycleError> {
        let owner = self.owner.ok_or_else(|| {
            LifecycleError::InvalidMetadata("lifecycle owner is required".to_string())
        })?;
        let registry_identity = self.registry_identity.ok_or_else(|| {
            LifecycleError::InvalidMetadata("registry identity is required".to_string())
        })?;
        let workspace = self
            .workspace
            .ok_or_else(|| LifecycleError::InvalidMetadata("workspace is required".to_string()))?;
        let limits = self.limits.ok_or_else(|| {
            LifecycleError::InvalidMetadata("lifecycle limits are required".to_string())
        })?;
        if limits.max_tool_calls == 0
            || limits.max_output_bytes == 0
            || limits.max_summary_bytes == 0
        {
            return Err(LifecycleError::InvalidMetadata(
                "lifecycle limits must be positive".to_string(),
            ));
        }
        let deadline_ms = self.deadline_ms.ok_or_else(|| {
            LifecycleError::InvalidMetadata("deadline_ms is required".to_string())
        })?;
        let clock = self
            .clock
            .ok_or_else(|| LifecycleError::InvalidMetadata("clock is required".to_string()))?;
        let tokens = self.tokens.ok_or_else(|| {
            LifecycleError::InvalidMetadata("token issuer is required".to_string())
        })?;
        let durable = self.durable.ok_or_else(|| {
            LifecycleError::InvalidMetadata("durable lifecycle is required".to_string())
        })?;
        let approval = self.approval.ok_or_else(|| {
            LifecycleError::InvalidMetadata("approval gate is required".to_string())
        })?;
        Ok(CapabilityLifecycle {
            inner: Arc::new(LifecycleInner {
                owner,
                registry_identity,
                workspace,
                limits,
                deadline_ms,
                clock,
                tokens,
                durable,
                approval,
                cancellation: self
                    .cancellation
                    .unwrap_or_else(|| Arc::new(NeverCancelled)),
                delegated_calls: Mutex::new(HashMap::new()),
                call_cancellation: self
                    .call_cancellation
                    .unwrap_or_else(|| Arc::new(AllowAllCallCancellation)),
                defer_lease_abort: self.defer_lease_abort,
                published_token_policy: self.published_token_policy,
                generation: AtomicU64::new(self.generation),
                call_count: AtomicU64::new(0),
                token_states: Mutex::new(HashMap::new()),
                preparing_calls: Mutex::new(HashSet::new()),
                prepare_gates: Mutex::new(PrepareGates::default()),
                recovery_pending: Mutex::new(Vec::new()),
                #[cfg(any(test, feature = "workspace-io-fault"))]
                settle_snapshot_observer: Mutex::new(None),
                #[cfg(any(test, feature = "workspace-io-fault"))]
                admission_recheck_observer: Mutex::new(None),
                #[cfg(any(test, feature = "workspace-io-fault"))]
                recovery_pre_generation_observer: Mutex::new(None),
                #[cfg(any(test, feature = "workspace-io-fault"))]
                recovery_entry_observer: Mutex::new(None),
                #[cfg(any(test, feature = "workspace-io-fault"))]
                settle_commit_observer: Mutex::new(None),
                #[cfg(any(test, feature = "workspace-io-fault"))]
                settle_prepublish_observer: Mutex::new(None),
                #[cfg(any(test, feature = "workspace-io-fault"))]
                settle_unpublished_observer: Mutex::new(None),
                #[cfg(any(test, feature = "workspace-io-fault"))]
                publisher_copy_observer: Mutex::new(None),
                #[cfg(all(target_os = "linux", feature = "workspace-io-fault"))]
                delegated_cancel_gate: Mutex::new(None),
                #[cfg(any(test, feature = "workspace-io-fault"))]
                commit_attempt_observer: Mutex::new(None),
                #[cfg(any(test, feature = "workspace-io-fault"))]
                commit_decision_observer: Mutex::new(None),
            }),
        })
    }
}

enum TokenState {
    Open {
        claims: Box<TokenClaims>,
        resources: Vec<Arc<dyn TokenOwnedResource>>,
        /// One authoritative per-call publication fence. The first effect that
        /// crosses it owns the irreversible native point; a later cancellation
        /// can no longer invalidate that effect's canonical receipt.
        fence: Arc<Mutex<PublicationFenceState>>,
    },
    /// The call-wide terminal decision is taken and its single durable write
    /// is still in progress.
    ///
    /// The token is neither open nor terminal: its fence is already closed so
    /// a publisher that copied it is refused, but a concurrent settlement must
    /// observe retained ownership and the exact retry disposition rather than
    /// NoOp. On durable success this becomes `Committed`/`Interrupted`; on
    /// failure the original open token is restored so its owner keeps the
    /// retry.
    PendingWrite(Box<PendingTerminal>),
    Committed {
        call_id: String,
        /// Tool identity retained so the committed payload can be read back
        /// through the durable replay boundary.
        tool_name: String,
    },
    Interrupted {
        call_id: String,
    },
}

/// Token material held while one call's durable terminal write is in flight.
#[derive(Clone)]
struct PendingTerminal {
    call_id: String,
    /// Exact caller-visible disposition the pending decision selected: the
    /// receipt being persisted for a commit, or the bytes an interrupt will
    /// report. A second settler returns this instead of deriving new bytes.
    retry: Option<CallReceipt>,
    claims: Box<TokenClaims>,
    resources: Vec<Arc<dyn TokenOwnedResource>>,
    fence: Arc<Mutex<PublicationFenceState>>,
    /// Whether the token had published before the terminal decision, so the
    /// commit arm releases only its unpublished siblings' resources.
    published: bool,
}

/// Terminal state one successful pending write installs for its tokens.
#[derive(Clone, Copy)]
enum PendingTerminalState {
    Committed,
    Interrupted,
}

/// Exclusive owner of one in-flight call-wide terminal write.
///
/// The terminal decision removes every open token into this owner and
/// installs [`TokenState::PendingWrite`] for each while it still holds the
/// token-state lock and every contributor fence. From that point the owner is
/// the only writer allowed to finish the call:
///
/// - [`Self::finish`] installs the durable terminal state and hands the closed
///   entries back so exactly the resources that failed to bind are released.
/// - [`Self::reopen`] restores every original open token, with its claims,
///   resources and an unclosed fence, so the owner keeps the retry.
/// - `Drop` reopens whatever was not finished, so a panic in resource release
///   or in the durable callback can never strand a `PendingWrite` token with no
///   writer left to finish it.
///
/// Resources are therefore held until the durable write acknowledges: an
/// interrupt that fails reopens the token with the very resources it owned,
/// and a commit releases only the resources of siblings that never published.
struct PendingTerminalWrite<'a> {
    lifecycle: &'a CapabilityLifecycle,
    closing: Vec<(String, PendingTerminal)>,
    finished: bool,
}

impl<'a> PendingTerminalWrite<'a> {
    fn new(lifecycle: &'a CapabilityLifecycle, closing: Vec<(String, PendingTerminal)>) -> Self {
        Self {
            lifecycle,
            closing,
            finished: false,
        }
    }

    /// Installs the pending state while the caller still holds the token-state
    /// lock and every contributor fence.
    fn install(&self, states: &mut HashMap<String, TokenState>) {
        for (token, pending) in &self.closing {
            states.insert(
                token.clone(),
                TokenState::PendingWrite(Box::new(pending.clone())),
            );
        }
    }

    /// Count of tokens this write owns.
    fn len(&self) -> usize {
        self.closing.len()
    }

    /// Installs the durable terminal state and returns the closed entries.
    ///
    /// The owner stays armed until every terminal state is installed, so a
    /// panic during installation reopens only the tokens still pending.
    fn finish(mut self, terminal: PendingTerminalState) -> Vec<(String, PendingTerminal)> {
        let mut states = self.lifecycle.inner.token_states.lock();
        for (token, pending) in &self.closing {
            let still_pending = matches!(
                states.get(token),
                Some(TokenState::PendingWrite(current)) if current.call_id == pending.call_id
            );
            if !still_pending {
                continue;
            }
            let next = match terminal {
                PendingTerminalState::Committed => TokenState::Committed {
                    call_id: pending.call_id.clone(),
                    tool_name: pending.claims.tool_name.clone(),
                },
                PendingTerminalState::Interrupted => TokenState::Interrupted {
                    call_id: pending.call_id.clone(),
                },
            };
            states.insert(token.clone(), next);
        }
        drop(states);
        self.finished = true;
        std::mem::take(&mut self.closing)
    }

    /// Restores every token this write closed.
    fn reopen(mut self) {
        self.lifecycle.reopen_pending_tokens(&self.closing);
        self.finished = true;
    }
}

impl Drop for PendingTerminalWrite<'_> {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        self.lifecycle.reopen_pending_tokens(&self.closing);
    }
}

/// One call id whose durable start is being persisted.
///
/// Inserting the call id into [`LifecycleInner::preparing_calls`] before the
/// durable write and removing it afterwards keeps exactly one durable start
/// per call without holding the shared token-state lock across persistence.
/// Dropping the reservation without [`Self::commit`] releases the call id, so
/// a failed or panicking start can be retried by a later prepare.
struct StartReservation<'a> {
    lifecycle: &'a CapabilityLifecycle,
    call_id: String,
    committed: bool,
}

impl<'a> StartReservation<'a> {
    fn new(lifecycle: &'a CapabilityLifecycle, call_id: String) -> Self {
        Self {
            lifecycle,
            call_id,
            committed: false,
        }
    }

    fn commit(mut self) {
        self.committed = true;
        self.lifecycle
            .inner
            .preparing_calls
            .lock()
            .remove(&self.call_id);
    }
}

impl Drop for StartReservation<'_> {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        self.lifecycle
            .inner
            .preparing_calls
            .lock()
            .remove(&self.call_id);
    }
}

/// Cross-call ordering for native effect records. The executor reads the
/// authoritative effect of a call back as its settlement result, so the order
/// must be deterministic even when token storage is a `HashMap`.
static PUBLICATION_SEQUENCE: AtomicU64 = AtomicU64::new(1);

/// Irreversible native primitive that crossed a call's publication fence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeEffectKind {
    /// An atomic destination replacement (file write or patch).
    AtomicWrite,
    /// An artifact object was inserted into the bounded store.
    ArtifactStore,
    /// An operating-system child process was spawned.
    ProcessSpawn,
}

/// Terminal disposition of one native effect. `Indeterminate` and `Restored`
/// are recorded as `Failed` with an explicit marker so a failed effect can
/// never be presented as an artifact-only success.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeEffectStatus {
    Ok,
    Failed,
}

/// Bounded error carried by a native effect record.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeEffectError {
    pub code: String,
    pub message: Option<String>,
}

/// Identity of one artifact stored by a crossing primitive.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeArtifactIdentity {
    pub id: String,
    pub len: usize,
    pub hash: String,
}

/// Bounded write identity recorded by an atomic destination replacement.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeWriteOutcome {
    pub len: usize,
    pub hash: String,
    pub durable: bool,
    pub staging_cleaned: bool,
}

/// Observed process state of one OS spawn.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeProcessState {
    Running,
    Exited { code: Option<i32> },
    Signaled { signal: i32 },
    Unknown,
}

/// One OS spawn identity and its last observed process state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NativeProcessOutcome {
    pub pid: u32,
    pub background: bool,
    pub state: NativeProcessState,
}

/// Observed file type of a post-rename directory entry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeObservedFileType {
    File,
    Directory,
    Symlink,
    Other,
}

/// Observed device/inode identity of a post-rename directory entry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NativeObservedIdentity {
    pub file_type: NativeObservedFileType,
    pub device: u64,
    pub inode: u64,
}

/// Evidence recorded when a rename succeeded but its post-rename readback
/// failed. `temp_completed` records that the temporary guard was already
/// marked complete, so the effect may exist even though it could not be
/// classified.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NativeIndeterminateEvidence {
    pub destination: Option<NativeObservedIdentity>,
    pub staging: Option<NativeObservedIdentity>,
    pub temp_completed: bool,
}

/// One complete typed native effect outcome.
///
/// Every irreversible primitive that crosses its call's publication fence
/// writes exactly one of these into the call's ledger. The record is never a
/// fragment: an atomic write carries its bounded write identity, an artifact
/// store carries the artifact id/length/hash, and an OS spawn carries the
/// exact pid plus its observed running/exited/signaled state. Post-rename
/// readback failures and restored directory exchanges are explicit failed
/// outcomes with their observed evidence.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeEffectRecord {
    pub effect: NativeEffectKind,
    pub status: NativeEffectStatus,
    pub error: Option<NativeEffectError>,
    pub artifacts: Vec<NativeArtifactIdentity>,
    pub write: Option<NativeWriteOutcome>,
    pub process: Option<NativeProcessOutcome>,
    pub indeterminate: Option<NativeIndeterminateEvidence>,
    /// The exchange happened and a proven reverse exchange restored the
    /// destination directory. The net effect is not published, but the
    /// primitive did cross the fence and must not look unpublished.
    pub restored: bool,
}

const MAX_EFFECT_ERROR_CODE_BYTES: usize = 48;
const MAX_EFFECT_ERROR_MESSAGE_BYTES: usize = 96;

fn bounded_effect_text(value: &str, limit: usize) -> String {
    if value.len() <= limit {
        return value.to_string();
    }
    let mut end = limit;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    value[..end].to_string()
}

impl NativeEffectError {
    fn bounded(code: &str, message: Option<&str>) -> Self {
        Self {
            code: bounded_effect_text(code, MAX_EFFECT_ERROR_CODE_BYTES),
            message: message
                .map(|message| bounded_effect_text(message, MAX_EFFECT_ERROR_MESSAGE_BYTES)),
        }
    }
}

impl NativeEffectRecord {
    /// Successful atomic destination replacement.
    pub fn atomic_write(outcome: NativeWriteOutcome) -> Self {
        Self {
            effect: NativeEffectKind::AtomicWrite,
            status: NativeEffectStatus::Ok,
            error: None,
            artifacts: Vec::new(),
            write: Some(outcome),
            process: None,
            indeterminate: None,
            restored: false,
        }
    }

    /// Rename succeeded but the post-rename readback could not classify it.
    pub fn atomic_write_indeterminate(
        write: Option<NativeWriteOutcome>,
        evidence: NativeIndeterminateEvidence,
    ) -> Self {
        Self {
            effect: NativeEffectKind::AtomicWrite,
            status: NativeEffectStatus::Failed,
            error: Some(NativeEffectError::bounded(
                "publication_indeterminate",
                Some("write publication could not be classified"),
            )),
            artifacts: Vec::new(),
            write,
            process: None,
            indeterminate: Some(evidence),
            restored: false,
        }
    }

    /// Exchange happened, then a proven reverse exchange restored the
    /// destination directory.
    pub fn atomic_write_restored(
        write: NativeWriteOutcome,
        evidence: NativeIndeterminateEvidence,
    ) -> Self {
        Self {
            effect: NativeEffectKind::AtomicWrite,
            status: NativeEffectStatus::Failed,
            error: Some(NativeEffectError::bounded(
                "publication_restored",
                Some("write publication was restored after an exchange"),
            )),
            artifacts: Vec::new(),
            write: Some(write),
            process: None,
            indeterminate: Some(evidence),
            restored: true,
        }
    }

    /// Successful artifact store.
    pub fn artifact_store(artifact: NativeArtifactIdentity) -> Self {
        Self {
            effect: NativeEffectKind::ArtifactStore,
            status: NativeEffectStatus::Ok,
            error: None,
            artifacts: vec![artifact],
            write: None,
            process: None,
            indeterminate: None,
            restored: false,
        }
    }

    /// Successful OS spawn, observed running immediately after the syscall.
    pub fn process_spawn(pid: u32, background: bool) -> Self {
        Self {
            effect: NativeEffectKind::ProcessSpawn,
            status: NativeEffectStatus::Ok,
            error: None,
            artifacts: Vec::new(),
            write: None,
            process: Some(NativeProcessOutcome {
                pid,
                background,
                state: NativeProcessState::Running,
            }),
            indeterminate: None,
            restored: false,
        }
    }

    /// Replace the terminal failure of an already recorded effect exactly once.
    pub(crate) fn mark_failed(&mut self, code: &str, message: Option<&str>) {
        if self.status == NativeEffectStatus::Ok {
            self.status = NativeEffectStatus::Failed;
            self.error = Some(NativeEffectError::bounded(code, message));
        }
    }

    /// Record a later observed process state without downgrading a terminal
    /// state back to `Running`.
    pub(crate) fn observe_process(&mut self, state: NativeProcessState) {
        let Some(process) = self.process.as_mut() else {
            return;
        };
        if matches!(process.state, NativeProcessState::Running) {
            process.state = state;
        }
    }
}

/// The authoritative typed outcome of one call plus its call-level fence
/// observations. `record` is complete; `artifacts` may aggregate identities
/// stored by later effects of the same call.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeEffectOutcome {
    pub record: NativeEffectRecord,
    pub artifacts: Vec<NativeArtifactIdentity>,
    pub cancel_requested: bool,
    pub deadline_elapsed: bool,
}

impl NativeEffectOutcome {
    /// Canonical model-visible result for a call whose guest never committed.
    ///
    /// The record's terminal status is authoritative. A foreground process
    /// spawn that is settled after cancellation/deadline remains a typed
    /// failure whose data still carries the real pid and process state; a
    /// background spawn keeps its complete success receipt. An artifact-only
    /// OK record can never replace a failed or indeterminate terminal record.
    pub fn to_tool_result(&self, output_budget: usize) -> ToolResult {
        let record = &self.record;
        let data = effect_data(record);
        let artifacts = merged_artifact_ids(record, &self.artifacts);
        let result = match record.status {
            NativeEffectStatus::Failed => {
                let error = record.error.as_ref();
                ToolResult::failure_with(
                    error.map_or("effect_failed", |error| error.code.as_str()),
                    error
                        .and_then(|error| error.message.clone())
                        .unwrap_or_default(),
                    "",
                    data,
                    false,
                )
            }
            NativeEffectStatus::Ok => {
                let completed_successfully = record.process.is_some_and(|process| {
                    matches!(process.state, NativeProcessState::Exited { code: Some(0) })
                });
                if record.effect == NativeEffectKind::ProcessSpawn
                    && !record.process.is_some_and(|process| process.background)
                    && !completed_successfully
                    && (self.cancel_requested || self.deadline_elapsed)
                {
                    let (code, message) = if self.deadline_elapsed {
                        ("deadline_elapsed", "tool call deadline elapsed")
                    } else {
                        ("cancelled", "tool call was cancelled")
                    };
                    ToolResult::failure_with(code, message, "", data, false)
                } else {
                    let content = match record.effect {
                        NativeEffectKind::ArtifactStore => record
                            .artifacts
                            .first()
                            .map(|artifact| format!("artifact {}", artifact.id))
                            .unwrap_or_default(),
                        _ => String::new(),
                    };
                    ToolResult::success(content, data)
                }
            }
        };
        let mut result = result;
        result.artifacts = artifacts;
        result.compact_to_bytes(output_budget)
    }
}

/// JSON data describing the authoritative native effect. Later callers may
/// compact this at the typed byte boundary; they never synthesize a fragment.
fn effect_data(record: &NativeEffectRecord) -> Value {
    let mut data = serde_json::Map::new();
    match record.effect {
        NativeEffectKind::AtomicWrite => {
            data.insert("effect".to_string(), json!("atomic_write"));
            let publication = if record.restored {
                "restored"
            } else if record.indeterminate.is_some() {
                "indeterminate"
            } else {
                "published"
            };
            data.insert("publication".to_string(), json!(publication));
            if let Some(write) = &record.write {
                data.insert("len".to_string(), json!(write.len));
                data.insert("hash".to_string(), json!(write.hash));
                data.insert("durable".to_string(), json!(write.durable));
                data.insert("staging_cleaned".to_string(), json!(write.staging_cleaned));
            }
            if let Some(evidence) = &record.indeterminate {
                data.insert("temp_completed".to_string(), json!(evidence.temp_completed));
                data.insert(
                    "destination".to_string(),
                    evidence
                        .destination
                        .map(observed_identity_value)
                        .unwrap_or(Value::Null),
                );
                data.insert(
                    "staging".to_string(),
                    evidence
                        .staging
                        .map(observed_identity_value)
                        .unwrap_or(Value::Null),
                );
            }
        }
        NativeEffectKind::ArtifactStore => {
            data.insert("effect".to_string(), json!("artifact_store"));
            if let Some(artifact) = record.artifacts.first() {
                data.insert("artifact".to_string(), json!(artifact.id));
                data.insert("len".to_string(), json!(artifact.len));
                data.insert("hash".to_string(), json!(artifact.hash));
            }
        }
        NativeEffectKind::ProcessSpawn => {
            data.insert("effect".to_string(), json!("process_spawn"));
            if let Some(process) = &record.process {
                data.insert("pid".to_string(), json!(process.pid));
                data.insert("background".to_string(), json!(process.background));
                match process.state {
                    NativeProcessState::Running => {
                        data.insert("process_state".to_string(), json!("running"));
                    }
                    NativeProcessState::Exited { code } => {
                        data.insert("process_state".to_string(), json!("exited"));
                        if let Some(code) = code {
                            data.insert("exit_code".to_string(), json!(code));
                        }
                    }
                    NativeProcessState::Signaled { signal } => {
                        data.insert("process_state".to_string(), json!("signaled"));
                        data.insert("signal".to_string(), json!(signal));
                    }
                    NativeProcessState::Unknown => {
                        data.insert("process_state".to_string(), json!("unknown"));
                    }
                }
            }
        }
    }
    Value::Object(data)
}

fn observed_identity_value(identity: NativeObservedIdentity) -> Value {
    json!({
        "file_type": match identity.file_type {
            NativeObservedFileType::File => "file",
            NativeObservedFileType::Directory => "directory",
            NativeObservedFileType::Symlink => "symlink",
            NativeObservedFileType::Other => "other",
        },
        "device": identity.device,
        "inode": identity.inode,
    })
}

fn merged_artifact_ids(
    record: &NativeEffectRecord,
    aggregated: &[NativeArtifactIdentity],
) -> Vec<String> {
    let mut ids: Vec<String> = Vec::new();
    for artifact in record.artifacts.iter().chain(aggregated.iter()) {
        if !ids.iter().any(|existing| existing == &artifact.id) {
            ids.push(artifact.id.clone());
        }
    }
    ids
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum PublicationPhase {
    #[default]
    Unpublished,
    Publishing,
    Published,
}

#[derive(Clone, Debug, Default)]
struct PublicationFenceState {
    phase: PublicationPhase,
    cancel_requested: bool,
    /// Later effects of this call that hold an inactive publication permit and
    /// have not recorded their outcome yet. A recovery (or a settlement from
    /// the ledger) must not observe a ledger that is still being appended to,
    /// so it skips the call while this is non-zero and reports it pending.
    pending_publishers: usize,
    /// Complete native effect records written by primitives that crossed this
    /// call's fence, in publication order. Settlement chooses the worst
    /// terminal outcome and appends every artifact identity; a later artifact
    /// record can never replace a failed or indeterminate terminal status.
    effects: Vec<(u64, NativeEffectRecord)>,
    /// Monotonic version of the ledger this fence describes. Every admission
    /// of a later publisher and every recorded or amended effect advances it.
    /// A settlement receipt carries the version its snapshot was derived from;
    /// a mismatch at the final closure means the receipt no longer describes
    /// the whole ledger and must be retained for a retry.
    ledger_version: u64,
    /// Set under the same fence lock when this token leaves the open state.
    /// A publisher that copied this fence before the transition must observe
    /// the closure when it finally takes the lock instead of appending to an
    /// already settled call.
    closed: bool,
}

/// Ledger snapshot a settlement receipt was derived from.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ReceiptLedgerVersion {
    latest_effect: u64,
    ledger_version: u64,
}

/// Canonical caller-visible receipt together with the exact ledger snapshot
/// its bytes describe.
///
/// [`CapabilityLifecycle::derive_call_receipt`] builds the bytes and the
/// per-token versions under one token-state/fence critical section, so a
/// ledger change can never slip between the read that produced the bytes and
/// the sample that gives them a version.
#[derive(Clone, Debug, PartialEq)]
pub struct CallReceipt {
    result: ToolResult,
    encoded: Value,
    binding: ReceiptBinding,
}

#[derive(Clone, Debug, PartialEq)]
enum ReceiptBinding {
    /// The receipt bytes were derived from the native effect ledger. Each open
    /// published token carries the exact version visible at derivation time.
    Ledger(Vec<(String, ReceiptLedgerVersion)>),
    /// Bytes read back from an already durable committed receipt. They have no
    /// live ledger version, so a prepared settlement can never use them to
    /// close a published contributor that the durable read never described.
    Authoritative,
}

impl CallReceipt {
    fn new(result: ToolResult, binding: ReceiptBinding) -> Self {
        let encoded = serde_json::to_value(&result).unwrap_or(Value::Null);
        Self {
            result,
            encoded,
            binding,
        }
    }

    /// The caller-visible result these bytes represent.
    pub fn result(&self) -> &ToolResult {
        &self.result
    }

    /// Exact canonical bytes settlement commits for this receipt.
    pub fn encoded(&self) -> &Value {
        &self.encoded
    }

    /// Receipt from already canonical bytes plus the binding captured with
    /// them. The accepted payload is normalized to a typed result before it is
    /// exposed or persisted, so the bytes this receipt commits always
    /// round-trip through a strict typed replay. Missing optional fields are
    /// filled with their canonical defaults; a payload without a canonical
    /// `ok`/`content` pair becomes the explicit `internal_error` failure.
    fn from_encoded(encoded: Value, binding: ReceiptBinding) -> Self {
        let result = serde_json::from_value(encoded.clone())
            .unwrap_or_else(|_| receipt_result_from_canonical_bytes(&encoded));
        Self::new(result, binding)
    }
}

/// Builds the typed result described by a raw canonical receipt.
///
/// The public raw settlement path accepts the canonical `ok`/`content` shape
/// rather than a fully typed `ToolResult`. Normalizing it here keeps the
/// returned typed result and the bytes persisted to the durable boundary the
/// same representation; a payload outside that canonical shape is an explicit
/// `internal_error` failure, never verbatim unreadable bytes.
fn receipt_result_from_canonical_bytes(encoded: &Value) -> ToolResult {
    let Some(object) = encoded.as_object() else {
        return ToolResult::failure(
            "internal_error",
            "settlement receipt is not a typed canonical result",
        );
    };
    let Some(ok) = object.get("ok").and_then(Value::as_bool) else {
        return ToolResult::failure(
            "internal_error",
            "settlement receipt is not a typed canonical result",
        );
    };
    let content = object
        .get("content")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let data = object.get("data").cloned().unwrap_or_else(|| json!({}));
    let error = object
        .get("error")
        .and_then(|value| serde_json::from_value::<ToolError>(value.clone()).ok());
    let truncated = object
        .get("truncated")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let artifacts = object
        .get("artifacts")
        .and_then(Value::as_array)
        .map(|values| {
            values
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    ToolResult {
        ok,
        content,
        data,
        error,
        truncated,
        artifacts,
        replayed: false,
    }
}

/// Ledger binding decision for one published token.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ReceiptVersion {
    /// Validate the receipt against this exact version before closing.
    Bound(ReceiptLedgerVersion),
    /// The receipt does not describe this token; keep it open.
    Missing,
}

impl PublicationFenceState {
    /// Whether this fence's current ledger is exactly the one a receipt
    /// version was derived from. A closed fence, a later in-flight publisher,
    /// a phase that never published or any appended/amended effect makes the
    /// receipt stale; committing it would describe only part of the call.
    fn receipt_describes(&self, version: ReceiptVersion) -> bool {
        match version {
            ReceiptVersion::Bound(snapshot) => {
                let latest_effect = self
                    .effects
                    .iter()
                    .map(|(sequence, _)| *sequence)
                    .max()
                    .unwrap_or(0);
                !self.closed
                    && self.phase == PublicationPhase::Published
                    && self.pending_publishers == 0
                    && latest_effect <= snapshot.latest_effect
                    && self.ledger_version == snapshot.ledger_version
            }
            ReceiptVersion::Missing => false,
        }
    }

    /// Authoritative record plus every artifact stored by later effects of
    /// this call. Any failed/indeterminate/restored record outranks every OK
    /// record; among OK records the first non-artifact native terminal is the
    /// primary record that later artifacts may only append to. Artifact
    /// identities from all effects are merged into the chosen record.
    fn authoritative(&self) -> Option<(NativeEffectRecord, Vec<NativeArtifactIdentity>)> {
        // A failed/indeterminate/restored terminal is always authoritative and
        // the earliest such record wins. When every effect succeeded, the
        // earliest non-artifact native terminal is the record that a later
        // artifact may only append to; an artifact-only call uses its artifact
        // record. No later artifact can replace the chosen terminal status or
        // the typed identity of the primitive that produced it.
        let mut best_failed: Option<(u64, &NativeEffectRecord)> = None;
        let mut best_primary: Option<(u64, &NativeEffectRecord)> = None;
        let mut best_artifact: Option<(u64, &NativeEffectRecord)> = None;
        for (sequence, record) in &self.effects {
            match record.status {
                NativeEffectStatus::Failed => {
                    if best_failed.is_none_or(|(best, _)| *sequence < best) {
                        best_failed = Some((*sequence, record));
                    }
                }
                NativeEffectStatus::Ok if record.effect == NativeEffectKind::ArtifactStore => {
                    if best_artifact.is_none_or(|(best, _)| *sequence < best) {
                        best_artifact = Some((*sequence, record));
                    }
                }
                NativeEffectStatus::Ok => {
                    if best_primary.is_none_or(|(best, _)| *sequence < best) {
                        best_primary = Some((*sequence, record));
                    }
                }
            }
        }
        let (_, record) = best_failed.or(best_primary).or(best_artifact)?;
        let mut artifacts = Vec::new();
        for (_, effect) in &self.effects {
            for artifact in &effect.artifacts {
                if !artifacts
                    .iter()
                    .any(|existing: &NativeArtifactIdentity| existing.id == artifact.id)
                {
                    artifacts.push(artifact.clone());
                }
            }
        }
        let mut record = record.clone();
        record.artifacts = artifacts.clone();
        Some((record, artifacts))
    }
}

/// Outcome of one authoritative call settlement.
///
/// Exactly one terminal decision is taken for the whole call over the live
/// token set: `Committed` writes one receipt, `Interrupted` closes every open
/// token without a receipt, `Retained` leaves every open token in place for a
/// later retry, and `NoOp` finds no open token. An interrupt and a receipt
/// commit are never mixed for one call.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct CallSettlement {
    pub decision: CallTerminalDecision,
    /// Exact caller-visible bytes the decision selected, together with the
    /// ledger snapshot they were derived from or validated against. For a
    /// retained decision this is the disposition a later retry must reuse.
    pub result: Option<CallReceipt>,
    pub interrupted: usize,
    pub committed: usize,
    pub retained: usize,
}

/// One call-wide terminal decision.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum CallTerminalDecision {
    /// No open token belongs to the call.
    #[default]
    NoOp,
    /// Every open token was unpublished; the call closed without a receipt.
    Interrupted,
    /// One canonical receipt is the terminal outcome of the whole call.
    Committed,
    /// A publisher is still crossing the fence or the supplied receipt no
    /// longer describes every contributor; nothing was closed.
    Retained,
}

/// Input facts one terminal decision is asked to settle.
#[derive(Clone, Copy)]
pub enum CallTerminalRequest<'a> {
    /// Caller-visible canonical bytes that are not a native derivation (guest
    /// result or caller-supplied receipt). Their ledger versions are captured
    /// in the same critical section that decides the call.
    Caller(&'a Value),
    /// Synthetic cancellation/deadline bytes. They are returned to the caller
    /// only while nothing published; a published contributor always wins and
    /// the terminal bytes are derived from the live ledger instead.
    Synthetic(&'a Value),
    /// Guest `tool_commit` bytes. They always decide a receipt commit for the
    /// whole call, even when no native effect published, but the decision
    /// retains instead of freezing while any publisher still holds a permit.
    /// The ledger versions they describe are captured in the same critical
    /// section that decides the call.
    GuestCommit(&'a Value),
    /// Bytes and versions captured earlier by [`CapabilityLifecycle::derive_call_receipt`].
    /// The decision refuses the receipt if any live contributor advanced.
    Prepared(&'a CallReceipt),
    /// No caller bytes: derive the authoritative native receipt from the live
    /// ledger. A call with no published contributor is interrupted.
    Derived,
}

/// Exclusive right to cross one call's publication fence.
///
/// The permit is returned only after all cancellation/deadline/generation
/// checks were evaluated under the same lock that a cancellation request
/// uses. The caller then performs the real native publication and reports
/// [`PublicationPermit::published`]; until that call the fence stays
/// unpublished, so a failed or refused effect can never be mistaken for a
/// committed one.
pub struct PublicationPermit {
    fence: Arc<Mutex<PublicationFenceState>>,
    active: bool,
    /// This permit is a later effect that was counted as an in-flight
    /// publisher, so every exit path (recorded, refused, or unwound) must
    /// decrement that count.
    counted: bool,
}

impl PublicationPermit {
    /// Records that the irreversible native effect really published and stores
    /// its complete typed outcome.
    ///
    /// Every crossing primitive writes exactly one complete record: an atomic
    /// write carries its identity, an artifact store its id/len/hash, and an
    /// OS spawn its pid and observed process state. A later effect of the same
    /// call receives an inactive permit and still records its outcome; only
    /// its artifacts are merged into the authoritative terminal record.
    pub fn published_effect(mut self, record: NativeEffectRecord) {
        self.finish(Some(record));
    }

    fn finish(&mut self, record: Option<NativeEffectRecord>) {
        let mut state = self.fence.lock();
        if self.active {
            state.phase = PublicationPhase::Published;
            self.active = false;
        }
        if self.counted {
            state.pending_publishers = state.pending_publishers.saturating_sub(1);
            self.counted = false;
        }
        if let Some(record) = record {
            let sequence = PUBLICATION_SEQUENCE.fetch_add(1, Ordering::SeqCst);
            state.effects.push((sequence, record));
            state.ledger_version = state.ledger_version.saturating_add(1);
        }
    }
}

impl Drop for PublicationPermit {
    fn drop(&mut self) {
        if !self.active && !self.counted {
            return;
        }
        let mut state = self.fence.lock();
        if self.active && state.phase == PublicationPhase::Publishing {
            state.phase = PublicationPhase::Unpublished;
        }
        self.active = false;
        if self.counted {
            state.pending_publishers = state.pending_publishers.saturating_sub(1);
            self.counted = false;
        }
    }
}

/// Resource bound to an open execution token. Released on interrupt, not on commit.
pub(crate) trait TokenOwnedResource: Send + Sync {
    fn release(&self);
    /// Retract unpublished side effects when commit fails after publication.
    /// Interrupt still uses [`release`](Self::release). Default is a no-op so
    /// process reapers are not killed on a retryable commit rejection.
    fn rollback_unpublished_side_effects(&self) {}
}

fn release_resources(resources: Vec<Arc<dyn TokenOwnedResource>>) {
    for resource in resources {
        resource.release();
    }
}

fn token_call_id(state: &TokenState) -> &str {
    match state {
        TokenState::Open { claims, .. } => claims.call_id.as_str(),
        TokenState::PendingWrite(pending) => pending.call_id.as_str(),
        TokenState::Committed { call_id, .. } => call_id.as_str(),
        TokenState::Interrupted { call_id } => call_id.as_str(),
    }
}

/// Claims and fence of a token that is not terminal, whether it is still open
/// or its terminal write is pending. Both states own a live publication
/// ledger that observers of a call may read.
fn token_live_parts(
    state: &TokenState,
) -> Option<(&TokenClaims, &Arc<Mutex<PublicationFenceState>>)> {
    match state {
        TokenState::Open { claims, fence, .. } => Some((claims, fence)),
        TokenState::PendingWrite(pending) => Some((&pending.claims, &pending.fence)),
        TokenState::Committed { .. } | TokenState::Interrupted { .. } => None,
    }
}

/// Test-only observer that receives the token a seam is about to act on.
#[cfg(any(test, feature = "workspace-io-fault"))]
type TokenObserver = Arc<dyn Fn(&str) + Send + Sync>;

struct LifecycleInner {
    owner: CapabilityOwner,
    registry_identity: String,
    workspace: PathBuf,
    limits: LifecycleLimits,
    deadline_ms: u64,
    clock: Arc<dyn LifecycleClock>,
    tokens: Arc<dyn TokenIssuer>,
    durable: Arc<dyn DurableToolLifecycle>,
    approval: Arc<dyn ApprovalGate>,
    cancellation: Arc<dyn CancellationFlag>,
    call_cancellation: Arc<dyn CallCancellationSource>,
    delegated_calls: Mutex<HashMap<String, DelegatedCallBoundary>>,
    defer_lease_abort: bool,
    published_token_policy: PublishedTokenPolicy,
    generation: AtomicU64,
    call_count: AtomicU64,
    token_states: Mutex<HashMap<String, TokenState>>,
    /// Call ids whose durable start is being persisted. `prepare` inserts its
    /// call id before it releases every lock for `commit_started`, so a second
    /// prepare of that call cannot write a second start; other calls never
    /// wait on this set or on the durable write.
    preparing_calls: Mutex<HashSet<String>>,
    /// Call-scoped gates at the durable prepare boundary.
    ///
    /// Each call owns its own gate, so a prepare, approval validation or
    /// cancellation of one call never waits on another call's durable write.
    /// A gate is created by a prepare or by a cancellation recorded before the
    /// call prepared; a completed prepare drops it again, so the map stays
    /// bounded by the in-flight prepares plus the cancelled-call budget.
    prepare_gates: Mutex<PrepareGates>,
    /// Calls the last recovery attempt could not claim because a publisher was
    /// still in flight. The owner observes them as pending and retries
    /// instead of treating a successful-but-partial recovery as complete.
    recovery_pending: Mutex<Vec<String>>,
    /// Test-only seam at the entry of the call-wide terminal decision, before
    /// the live token set is read. A test can publish inside this window and
    /// prove the publication is part of the one snapshot the decision takes.
    #[cfg(any(test, feature = "workspace-io-fault"))]
    settle_snapshot_observer: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    /// Test-only seam between a later effect's `ensure_call_active` pass and
    /// the final fence revalidation that counts it as an in-flight publisher.
    #[cfg(any(test, feature = "workspace-io-fault"))]
    admission_recheck_observer: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    /// Test-only seam after recovery released its per-call claims and before
    /// it advances the generation.
    #[cfg(any(test, feature = "workspace-io-fault"))]
    recovery_pre_generation_observer: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    /// Test-only seam at the entry of a recovery attempt, before any token
    /// state is read.
    #[cfg(any(test, feature = "workspace-io-fault"))]
    recovery_entry_observer: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    /// Test-only seam of a settlement commit while it holds the publication
    /// fence, after the ledger validation and before the token closure.
    #[cfg(any(test, feature = "workspace-io-fault"))]
    settle_commit_observer: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    /// Test-only seam after the token transitioned to `Committed` (and every
    /// lock was released) but before the durable result write. A test can stop
    /// the run exactly in that window and prove a later result publication is
    /// refused rather than persisting after the stop was accepted.
    #[cfg(any(test, feature = "workspace-io-fault"))]
    settle_prepublish_observer: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    /// Test-only seam of the unpublished-arm decision. In the settlement it
    /// runs while the fence is still held; the fence is never released between
    /// the phase decision and the token closure.
    #[cfg(any(test, feature = "workspace-io-fault"))]
    settle_unpublished_observer: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    /// Test-only seam after a publisher copied its fence and before it locks
    /// it. A settlement can then be proven to win the fence atomically.
    #[cfg(any(test, feature = "workspace-io-fault"))]
    publisher_copy_observer: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    #[cfg(all(target_os = "linux", feature = "workspace-io-fault"))]
    delegated_cancel_gate: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
    /// Test-only seam at the entry of a retention-mode guest commit, before
    /// the token state is read. A test can hold a publisher permit on the
    /// exact token while the guest reaches `tool_commit`.
    #[cfg(any(test, feature = "workspace-io-fault"))]
    commit_attempt_observer: Mutex<Option<TokenObserver>>,
    /// Test-only seam immediately after a retention-mode guest commit is
    /// decided and before the guest receives its envelope. A test can finish
    /// a publication that was refused by the decision.
    #[cfg(any(test, feature = "workspace-io-fault"))]
    commit_decision_observer: Mutex<Option<TokenObserver>>,
}

/// Admission into one call's durable prepare boundary.
///
/// The gate belongs to exactly one call id. `admission` admits one prepare
/// into the boundary section. The cancelled-before-prepare ledger deliberately
/// does *not* live here: a cancellation request records it in
/// [`PrepareGates::cancelled`] under the same map lock a prepare takes for its
/// lookup and retirement, so setting the flag and removing the entry can never
/// be reordered. A cancellation therefore never waits on this call's durable
/// write (and, because the gate is per call, never on another call's either).
struct PrepareGate {
    /// Held across the final per-call cancellation read and the durable
    /// parent insert, so exactly one prepare for this call crosses the
    /// boundary at a time.
    admission: Mutex<()>,
}

impl Default for PrepareGate {
    fn default() -> Self {
        Self {
            admission: Mutex::new(()),
        }
    }
}

/// Call-scoped prepare gates and the lifecycle's own cancellation ledger.
///
/// Unlike a lifecycle-wide fence, nothing here is held across a durable write:
/// the map lock only covers lookups, insertion, the cancellation ledger and
/// removal of per-call gates.
#[derive(Default)]
struct PrepareGates {
    /// One admission gate per call id whose prepare is still able to cross the
    /// boundary. An entry is retired only when its prepare is the last holder
    /// and its token exists (or that prepare gave up), so every prepare of one
    /// call id shares exactly one mutex and the map stays bounded by the
    /// concurrent prepares.
    calls: HashMap<String, Arc<PrepareGate>>,
    /// Call ids whose cancellation arrived while no open token existed, i.e.
    /// before the durable prepare. This is the lifecycle's shared
    /// cancellation source: every [`CapabilityLifecycle::check_call_cancellation`]
    /// reads it, so the cancellation is observed by the default source too,
    /// not only by an owner that installs a per-call one. It is bounded by the
    /// lifetime call limit; if it is ever exhausted the ledger seals and every
    /// later prepare is refused, which is the safe direction for a
    /// durable-effect boundary.
    cancelled: HashSet<String>,
    sealed: bool,
    /// Test-only: how many admission gates were ever created. A same-call
    /// prepare that is refused before the boundary must not create a second
    /// gate for the call id.
    #[cfg(any(test, feature = "workspace-io-fault"))]
    created: u64,
}

/// One prepare's reference to its call's gate.
///
/// The gate stays in the call's map entry while this lease lives, which is from
/// the durable boundary through the token handoff. Dropping the lease retires
/// the entry only when this prepare is the last holder.
struct PrepareGateLease {
    inner: Arc<LifecycleInner>,
    call_id: String,
    gate: Arc<PrepareGate>,
}

impl PrepareGateLease {
    /// Retires the call's gate now that the token exists and owns the call.
    ///
    /// Consumes the lease, so the retirement runs exactly once and only after
    /// the handoff.
    fn retire(self) {
        // Dropping the lease here runs `retire_prepare_gate`.
    }
}

impl Drop for PrepareGateLease {
    fn drop(&mut self) {
        retire_prepare_gate(&self.inner, &self.call_id, &self.gate);
    }
}

/// Retires one call's gate when this prepare is its last holder.
///
/// Two references are the map's and this prepare's. While another prepare
/// still holds the gate, the entry stays, so every prepare of one call id keeps
/// sharing exactly one admission mutex; the last prepare to finish removes it.
fn retire_prepare_gate(inner: &LifecycleInner, call_id: &str, gate: &Arc<PrepareGate>) {
    let mut gates = inner.prepare_gates.lock();
    let current = gates
        .calls
        .get(call_id)
        .is_some_and(|existing| Arc::ptr_eq(existing, gate));
    if current && Arc::strong_count(gate) == 2 {
        gates.calls.remove(call_id);
    }
}

/// Atomic lifetime-call reservation. The counter is incremented before any
/// approval or effect preparation and released if prepare fails afterwards.
struct CallSlotReservation {
    inner: Arc<LifecycleInner>,
    committed: bool,
}

impl CallSlotReservation {
    fn reserve(inner: &Arc<LifecycleInner>) -> Result<Self, LifecycleError> {
        inner
            .call_count
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |count| {
                (count < inner.limits.max_tool_calls).then_some(count + 1)
            })
            .map_err(|_| LifecycleError::LimitExceeded)?;
        Ok(Self {
            inner: Arc::clone(inner),
            committed: false,
        })
    }

    fn commit(mut self) {
        self.committed = true;
    }
}

impl Drop for CallSlotReservation {
    fn drop(&mut self) {
        if !self.committed {
            self.inner.call_count.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

#[derive(Clone)]
struct DelegatedCallBoundary {
    deadline_ms: u64,
    cancelled: Arc<dyn Fn() -> bool + Send + Sync>,
}

#[cfg(target_os = "linux")]
pub(crate) struct DelegatedCallGuard {
    inner: Arc<LifecycleInner>,
    id: String,
}

#[cfg(target_os = "linux")]
impl Drop for DelegatedCallGuard {
    fn drop(&mut self) {
        self.inner.delegated_calls.lock().remove(&self.id);
    }
}

/// Run-scoped generic tool lifecycle engine.
#[derive(Clone)]
pub struct CapabilityLifecycle {
    inner: Arc<LifecycleInner>,
}

impl CapabilityLifecycle {
    pub fn builder() -> CapabilityLifecycleBuilder {
        CapabilityLifecycleBuilder::default()
    }

    /// Frozen workspace path captured at admission.
    pub fn workspace(&self) -> &Path {
        &self.inner.workspace
    }

    /// Registry identity captured when this lifecycle was admitted.
    pub fn registry_identity(&self) -> &str {
        &self.inner.registry_identity
    }

    /// True when the owner is the authoritative settlement path, so hosts must
    /// not hold an abort lease for prepared tokens.
    pub fn defers_lease_abort(&self) -> bool {
        self.inner.defer_lease_abort
    }

    /// True when this lifecycle keeps a published token open for the owner's
    /// canonical settlement instead of interrupting it on abort/recovery.
    pub fn retains_published_tokens(&self) -> bool {
        self.inner.published_token_policy == PublishedTokenPolicy::RetainForSettlement
    }

    fn check_call_cancellation(&self, call_id: &str) -> Result<(), LifecycleError> {
        // The prepare ledger is the lifecycle's shared source: a cancellation
        // recorded before the call's token existed is observed here by every
        // later prepare, validation, publication and settlement check, not only
        // by an owner that installed its own per-call source. A sealed ledger
        // cannot prove that this call's intent was ever recorded, so it fails
        // closed here even when the owner's cancellation source is the default
        // one and reports `Active`.
        {
            let gates = self.inner.prepare_gates.lock();
            if gates.sealed || gates.cancelled.contains(call_id) {
                return Err(LifecycleError::Cancelled);
            }
        }
        if let Some(boundary) = self.delegated_call(call_id) {
            if self.inner.clock.now_ms() >= boundary.deadline_ms {
                return Err(LifecycleError::DeadlineElapsed);
            }
            if (boundary.cancelled)() {
                return Err(LifecycleError::Cancelled);
            }
        }
        match self.inner.call_cancellation.call_state(call_id) {
            CallCancellationState::Active => Ok(()),
            CallCancellationState::Cancelled => Err(LifecycleError::Cancelled),
            CallCancellationState::DeadlineElapsed => Err(LifecycleError::DeadlineElapsed),
        }
    }

    /// Crosses the durable prepare boundary for one call.
    ///
    /// The gate is call-scoped: it admits exactly one prepare for this call and
    /// is never shared with another call, so a prepare, approval validation or
    /// cancellation of a different call never waits behind this call's durable
    /// write.
    ///
    /// The final per-call cancellation read and `prepare_parent` run under the
    /// gate, and the gate stays in the call's map entry until the returned
    /// lease is dropped after the token handoff. A cancellation recorded before
    /// the boundary therefore cannot enter the durable prepare, while one
    /// recorded after the gate was entered belongs to the token's publication
    /// fence: it is stored in the shared prepare ledger and transferred to the
    /// fence when the token is created.
    fn prepare_parent_for_call(
        &self,
        run_id: &str,
        call_id: &str,
        tool_name: &str,
    ) -> Result<PrepareGateLease, LifecycleError> {
        let gate = self.prepare_gate(call_id);
        let outcome = {
            let _admission = gate.admission.lock();
            self.cross_prepare_boundary(call_id, run_id, tool_name)
        };
        let lease = PrepareGateLease {
            inner: Arc::clone(&self.inner),
            call_id: call_id.to_string(),
            gate,
        };
        outcome.map(|()| lease)
    }

    /// One attempt at the durable boundary, with the call's gate held.
    fn cross_prepare_boundary(
        &self,
        call_id: &str,
        run_id: &str,
        tool_name: &str,
    ) -> Result<(), LifecycleError> {
        // A sealed ledger means the cancelled-before-prepare set overflowed,
        // so this lifecycle can no longer prove that no cancellation arrived
        // first. The cancellation read is part of one critical section that no
        // later removal can reorder: the flag lives in this map, not in the
        // gate, so retiring a gate can never lose it.
        let refused = {
            let gates = self.inner.prepare_gates.lock();
            gates.sealed || gates.cancelled.contains(call_id)
        };
        if refused {
            return Err(LifecycleError::Cancelled);
        }
        self.check_call_cancellation(call_id)?;
        // The boundary is crossed; a later cancellation belongs to the token's
        // publication fence, not to this one.
        self.inner
            .durable
            .prepare_parent(run_id, call_id, tool_name)
    }

    /// Reserves one call id for the whole prepare, from before the durable
    /// boundary through the token handoff.
    ///
    /// The existing-reservation check, the live-token check and the insertion
    /// share the `preparing_calls` lock, so a concurrent or late prepare of the
    /// same call id is refused before it can create a second admission gate or
    /// write a second durable start. A committed or interrupted token is left
    /// to the replay/unresolved checks of `prepare`, so a completed call still
    /// replays instead of being refused here.
    fn begin_prepare_call(&self, call_id: &str) -> Result<StartReservation<'_>, LifecycleError> {
        let mut preparing = self.inner.preparing_calls.lock();
        if preparing.contains(call_id) {
            return Err(LifecycleError::UnresolvedCall);
        }
        {
            let states = self.inner.token_states.lock();
            if states.values().any(|state| {
                token_call_id(state) == call_id
                    && matches!(state, TokenState::Open { .. } | TokenState::PendingWrite(_))
            }) {
                return Err(LifecycleError::UnresolvedCall);
            }
        }
        preparing.insert(call_id.to_string());
        drop(preparing);
        Ok(StartReservation::new(self, call_id.to_string()))
    }

    /// The gate of one call, created on first use.
    ///
    /// Entry creation by a prepare is bounded by the concurrent prepares
    /// because the prepare retires its own entry again after the token handoff.
    fn prepare_gate(&self, call_id: &str) -> Arc<PrepareGate> {
        let mut gates = self.inner.prepare_gates.lock();
        if let Some(gate) = gates.calls.get(call_id) {
            return Arc::clone(gate);
        }
        let gate = Arc::new(PrepareGate::default());
        gates.calls.insert(call_id.to_string(), Arc::clone(&gate));
        #[cfg(any(test, feature = "workspace-io-fault"))]
        {
            gates.created = gates.created.saturating_add(1);
        }
        gate
    }

    /// Test-only: the number of admission gates ever created, the number still
    /// alive in the map, and the cancelled-ledger size/seal state.
    #[cfg(any(test, feature = "workspace-io-fault"))]
    #[doc(hidden)]
    pub fn prepare_gate_state_for_test(&self) -> (u64, usize, usize, bool) {
        let gates = self.inner.prepare_gates.lock();
        (
            gates.created,
            gates.calls.len(),
            gates.cancelled.len(),
            gates.sealed,
        )
    }

    /// Records a cancellation for a call whose durable prepare has not
    /// happened yet. Never takes a gate, so it cannot wait on durable I/O.
    fn record_prepare_cancellation(&self, call_id: &str) {
        let capacity = usize::try_from(self.inner.limits.max_tool_calls).unwrap_or(usize::MAX);
        let mut gates = self.inner.prepare_gates.lock();
        if gates.sealed || gates.cancelled.contains(call_id) {
            return;
        }
        if gates.cancelled.len() >= capacity {
            // Never forget an accepted cancellation: seal the ledger so every
            // later prepare is refused instead of crossing unproven.
            gates.sealed = true;
            return;
        }
        gates.cancelled.insert(call_id.to_string());
    }

    /// Revalidates an already authorized token immediately before a native
    /// effect. Call-scoped cancellation and deadline are checked alongside the
    /// lifecycle-wide shutdown flag and token generation.
    pub fn ensure_call_active(&self, claims: &TokenClaims) -> Result<(), LifecycleError> {
        if self.inner.clock.now_ms() >= claims.deadline_ms {
            return Err(LifecycleError::DeadlineElapsed);
        }
        if self.inner.cancellation.is_cancelled() {
            return Err(LifecycleError::Cancelled);
        }
        self.check_call_cancellation(&claims.call_id)?;
        if claims.generation != self.inner.generation.load(Ordering::SeqCst) {
            return Err(LifecycleError::Interrupted);
        }
        Ok(())
    }

    /// Serializes a cancellation request with the irreversible publication
    /// point of exactly this call, and with this call's durable prepare
    /// boundary. Nothing here is lifecycle-wide.
    ///
    /// If the call has not crossed its publication fence, the request wins and
    /// every later publication attempt is refused. If the fence is already
    /// `Publishing`/`Published`, the publication has won: the request is still
    /// recorded (so later effects in the same call are cancelled) but the
    /// already published effect keeps its right to settle one receipt.
    /// Returns whether an open token for `call_id` was found.
    ///
    /// A call with no open token has not prepared yet. Its id is recorded in
    /// the shared prepare ledger under the token-map lock that a prepare takes
    /// to publish the call's token, so the two can never miss each other:
    /// either the prepare observes the intent before the token exists and
    /// transfers it to the token's fence, or this recording observes the token
    /// and fences it directly. Recording never takes a gate, so a cancellation
    /// is never blocked by this call's or any other call's durable I/O. The
    /// ledger is bounded by the lifetime call limit and seals (refusing every
    /// later prepare) if it is ever exhausted.
    pub fn request_call_cancellation(&self, call_id: &str) -> bool {
        let fences = {
            let states = self.inner.token_states.lock();
            let mut fences = Vec::new();
            let mut prepared = false;
            for state in states.values() {
                if token_call_id(state) != call_id {
                    continue;
                }
                prepared = true;
                if let TokenState::Open { fence, .. } = state {
                    fences.push(Arc::clone(fence));
                }
            }
            if !prepared {
                // A call without an open token has not handed off yet. The
                // intent is recorded in the shared prepare ledger while the
                // token map is still locked: the prepare that publishes this
                // call's token holds the same lock, so it either observes this
                // intent before the token exists (and transfers it to the
                // fence) or this recording observes that token and fences it
                // directly. There is no window in which both miss it.
                self.record_prepare_cancellation(call_id);
            }
            fences
        };
        let found = !fences.is_empty();
        for fence in fences {
            fence.lock().cancel_requested = true;
        }
        found
    }

    /// Enters the per-call publication fence for `token`.
    ///
    /// Success means no cancellation/deadline/generation refusal can race the
    /// irreversible native effect that follows. The returned permit must be
    /// marked [`PublicationPermit::published`] only after that effect really
    /// happened; dropping it unpublished leaves the call eligible for a later
    /// refusal or for rollback.
    pub fn enter_publication(&self, token: &str) -> Result<PublicationPermit, LifecycleError> {
        let (claims, fence) = {
            let states = self.inner.token_states.lock();
            match states.get(token) {
                Some(TokenState::Open { claims, fence, .. }) => {
                    (claims.as_ref().clone(), Arc::clone(fence))
                }
                Some(TokenState::Committed { .. }) => return Err(LifecycleError::DuplicateClose),
                Some(TokenState::Interrupted { .. }) => return Err(LifecycleError::Interrupted),
                // A terminal write owns the call; no publisher may append to
                // the ledger this token is closing.
                Some(TokenState::PendingWrite(_)) => return Err(LifecycleError::Interrupted),
                None => return Err(LifecycleError::TokenUnknown),
            }
        };
        if claims.owner != self.inner.owner {
            return Err(LifecycleError::OwnerMismatch {
                expected: self.inner.owner.key(),
                actual: claims.owner.key(),
            });
        }
        // Test-only: the fence was copied, but not yet locked. A settlement
        // that holds the fence must decide the phase and close the token
        // before this publisher can acquire it.
        #[cfg(any(test, feature = "workspace-io-fault"))]
        let copy_observer = self.inner.publisher_copy_observer.lock().clone();
        #[cfg(any(test, feature = "workspace-io-fault"))]
        if let Some(observer) = copy_observer {
            observer();
        }
        let mut state = fence.lock();
        if state.closed {
            // The token was settled after this publisher copied the fence.
            // Admission can no longer append to its ledger.
            return Err(LifecycleError::Interrupted);
        }
        if state.cancel_requested {
            return Err(LifecycleError::Cancelled);
        }
        if state.phase == PublicationPhase::Published {
            // An earlier effect in this call already owns the publication
            // point. Further effects remain possible only while the call itself
            // is still admissible: a later effect must pass the same deadline,
            // run/call cancellation and generation checks at its own boundary.
            drop(state);
            self.ensure_call_active(&claims)?;
            #[cfg(any(test, feature = "workspace-io-fault"))]
            {
                let observer = self.inner.admission_recheck_observer.lock().clone();
                if let Some(observer) = observer {
                    observer();
                }
            }
            // Count this later effect as an in-flight publisher until it
            // records its outcome. Recovery must not read a ledger that a
            // still-running insertion is about to extend. The fence was
            // released across `ensure_call_active`, so the exclusive claim and
            // the token generation must be revalidated under it: a recovery
            // claim that was taken and cleared on this fence in that window
            // must not let the old admission resume.
            let mut state = fence.lock();
            if state.closed || claims.generation != self.inner.generation.load(Ordering::SeqCst) {
                return Err(LifecycleError::Interrupted);
            }
            if state.cancel_requested {
                return Err(LifecycleError::Cancelled);
            }
            // Re-check the per-call cancellation while the fence is held. A
            // cancellation recorded after the published phase began must still
            // stop every later effect before it can append to this call's
            // ledger.
            self.check_call_cancellation(&claims.call_id)?;
            state.pending_publishers = state.pending_publishers.saturating_add(1);
            state.ledger_version = state.ledger_version.saturating_add(1);
            drop(state);
            return Ok(PublicationPermit {
                fence,
                active: false,
                counted: true,
            });
        }
        if state.phase == PublicationPhase::Publishing {
            return Err(LifecycleError::Interrupted);
        }
        if self.inner.clock.now_ms() >= claims.deadline_ms {
            return Err(LifecycleError::DeadlineElapsed);
        }
        if self.inner.cancellation.is_cancelled() {
            return Err(LifecycleError::Cancelled);
        }
        // The first effect has the same per-call cancellation boundary as
        // later effects, including a delegated stop not yet seen by its watcher.
        self.check_call_cancellation(&claims.call_id)?;
        if claims.generation != self.inner.generation.load(Ordering::SeqCst) {
            return Err(LifecycleError::Interrupted);
        }
        state.phase = PublicationPhase::Publishing;
        drop(state);
        Ok(PublicationPermit {
            fence,
            active: true,
            counted: false,
        })
    }

    fn token_is_published(&self, token: &str) -> bool {
        let fence = {
            let states = self.inner.token_states.lock();
            match states.get(token) {
                Some(TokenState::Open { fence, .. }) => Some(Arc::clone(fence)),
                Some(TokenState::PendingWrite(pending)) => Some(Arc::clone(&pending.fence)),
                _ => None,
            }
        };
        fence.is_some_and(|fence| fence.lock().phase == PublicationPhase::Published)
    }

    /// Number of execution tokens that are not terminal, plus one reservation
    /// for each call id whose durable start is still in flight. A token whose
    /// durable terminal write is still in flight is retained ownership, so it
    /// counts here until the write resolves; an in-flight start owns the call
    /// before its token exists, so it counts here for the same reason.
    pub fn open_token_count(&self) -> usize {
        let starting = self.inner.preparing_calls.lock().len();
        let open = self
            .inner
            .token_states
            .lock()
            .values()
            .filter(|state| matches!(state, TokenState::Open { .. } | TokenState::PendingWrite(_)))
            .count();
        open.saturating_add(starting)
    }

    /// Test-only: the number of real open token states, excluding in-flight
    /// prepare reservations. This is the exact "a durable boundary has not yet
    /// handed out a token" assertion.
    #[cfg(any(test, feature = "workspace-io-fault"))]
    #[doc(hidden)]
    pub fn open_token_state_count_for_test(&self) -> usize {
        self.inner
            .token_states
            .lock()
            .values()
            .filter(|state| matches!(state, TokenState::Open { .. } | TokenState::PendingWrite(_)))
            .count()
    }

    /// Number of tokens that settled through a canonical committed receipt.
    pub fn committed_token_count(&self) -> usize {
        self.inner
            .token_states
            .lock()
            .values()
            .filter(|state| matches!(state, TokenState::Committed { .. }))
            .count()
    }

    /// Number of tokens that were interrupted without a committed receipt.
    pub fn interrupted_token_count(&self) -> usize {
        self.inner
            .token_states
            .lock()
            .values()
            .filter(|state| matches!(state, TokenState::Interrupted { .. }))
            .count()
    }

    /// Settles every open token belonging to `call_id` with one call-wide
    /// terminal decision.
    ///
    /// The live token set is enumerated under `token_states`, every
    /// contributor's publication fence is locked, and exactly one outcome is
    /// chosen for the whole call: commit one receipt, interrupt, retain, or
    /// no-op. The receipt bytes and the ledger versions they describe are
    /// captured in that same critical section, and every contributing fence is
    /// closed there too. Nothing is written when a contributor is still
    /// crossing its fence or when a prepared receipt no longer matches a live
    /// contributor; the returned disposition is what a later retry reuses.
    /// A call whose durable start is still being persisted has no token yet;
    /// it is likewise retained so a caller never mistakes the pending start
    /// for a call that nothing owns.
    /// At most one durable operation is performed after the locks are
    /// released, and an interrupt is never mixed with a receipt commit.
    pub fn settle_call_terminal(
        &self,
        call_id: &str,
        request: CallTerminalRequest<'_>,
    ) -> Result<CallSettlement, LifecycleError> {
        // Validate raw request bytes in their canonical shape before anything
        // fills optional defaults. Normalizing first would turn a malformed
        // payload such as a success without string `content` into a valid
        // success with empty content that could then be persisted.
        match request {
            CallTerminalRequest::Caller(bytes)
            | CallTerminalRequest::Synthetic(bytes)
            | CallTerminalRequest::GuestCommit(bytes) => validate_canonical_result(bytes)?,
            CallTerminalRequest::Prepared(_) | CallTerminalRequest::Derived => {}
        }
        // Test-only: the decision has not read the live set yet, so a test can
        // publish inside this window and prove the publication is part of the
        // one snapshot the decision then takes.
        #[cfg(any(test, feature = "workspace-io-fault"))]
        {
            let observer = self.inner.settle_snapshot_observer.lock().clone();
            if let Some(observer) = observer {
                observer();
            }
        }
        // A prepare reserves its call id before the durable start is written,
        // so no token exists yet while `commit_started` is parked. That
        // reservation is retained ownership: deciding the call here would
        // report NoOp and let the caller believe nothing owns it. Report it
        // retained instead; the owner retries after the token exists. Reading
        // this set before the token table keeps the same lock order as
        // `prepare` without holding any lock across the durable write.
        if self.inner.preparing_calls.lock().contains(call_id) {
            return Ok(CallSettlement {
                decision: CallTerminalDecision::Retained,
                retained: 1,
                ..CallSettlement::default()
            });
        }
        let mut states = self.inner.token_states.lock();
        let open: Vec<String> = states
            .iter()
            .filter_map(|(token, state)| match state {
                TokenState::Open { claims, .. } if claims.call_id == call_id => Some(token.clone()),
                _ => None,
            })
            .collect();
        // A terminal decision for this call may already be persisting its
        // durable outcome. That token is not terminal: report retained with
        // the exact disposition the retry must reuse, so no caller can treat
        // the call as settled before the durable write acknowledges.
        let pending: Vec<PendingTerminal> = states
            .values()
            .filter_map(|state| match state {
                TokenState::PendingWrite(pending) if pending.call_id == call_id => {
                    Some(pending.as_ref().clone())
                }
                _ => None,
            })
            .collect();
        if !pending.is_empty() {
            // Nothing new is decided here: another owner already took the
            // terminal decision and its durable write is still in flight. Only
            // the disposition that decision stored may be reused. Bytes from
            // this request were never bound by any decision, so promoting them
            // (in particular to `Authoritative`) could later overwrite an
            // effect the pending write never saw; retaining without a receipt
            // keeps the call's retry owned by a live derivation instead.
            let result = pending.iter().find_map(|pending| pending.retry.clone());
            let retained = open.len().saturating_add(pending.len());
            drop(states);
            return Ok(CallSettlement {
                decision: CallTerminalDecision::Retained,
                result,
                retained,
                ..CallSettlement::default()
            });
        }
        if open.is_empty() {
            let committed = states.values().any(|state| {
                matches!(state, TokenState::Committed { call_id: closed, .. } if closed == call_id)
            });
            drop(states);
            let result = if committed {
                self.committed_receipt(call_id)?
            } else {
                // No token can be closed, but the caller may still have
                // synthetic bytes to observe (a call the VM stopped before any
                // effect). They are returned, never written, and never carry
                // ledger authority: a later publication must not be settled by
                // bytes that no decision bound.
                match request {
                    CallTerminalRequest::Synthetic(bytes) => Some(CallReceipt::from_encoded(
                        bytes.clone(),
                        ReceiptBinding::Ledger(Vec::new()),
                    )),
                    CallTerminalRequest::GuestCommit(_) => {
                        // A guest commit with no open token has no ledger to
                        // bind and no durable receipt was read back above.
                        // Returning these bytes would grant authority to a
                        // payload no write ever produced.
                        None
                    }
                    CallTerminalRequest::Caller(bytes) => Some(CallReceipt::from_encoded(
                        bytes.clone(),
                        ReceiptBinding::Ledger(Vec::new()),
                    )),
                    CallTerminalRequest::Prepared(receipt) => Some(receipt.clone()),
                    CallTerminalRequest::Derived => None,
                }
            };
            return Ok(CallSettlement {
                decision: CallTerminalDecision::NoOp,
                result,
                ..CallSettlement::default()
            });
        }
        // Hold the token-state guard and every fence continuously from the
        // live read through the decision and the token closure. A publisher
        // that copied a fence before this point blocks on it and observes the
        // closure; a publisher that arrives later cannot insert a token for
        // this call because `prepare` re-checks the unresolved call id under
        // this same token-state lock.
        let fence_arcs: Vec<Arc<Mutex<PublicationFenceState>>> = open
            .iter()
            .filter_map(|token| match states.get(token) {
                Some(TokenState::Open { fence, .. }) => Some(Arc::clone(fence)),
                _ => None,
            })
            .collect();
        if fence_arcs.len() != open.len() {
            drop(states);
            return Ok(CallSettlement {
                decision: CallTerminalDecision::Retained,
                retained: open.len(),
                ..CallSettlement::default()
            });
        }
        let mut guards: Vec<parking_lot::MutexGuard<'_, PublicationFenceState>> =
            Vec::with_capacity(fence_arcs.len());
        for fence in &fence_arcs {
            guards.push(fence.lock());
        }
        let mut published: Vec<usize> = Vec::new();
        let mut in_flight = false;
        for (index, guard) in guards.iter().enumerate() {
            if guard.closed || guard.pending_publishers != 0 {
                in_flight = true;
                continue;
            }
            match guard.phase {
                PublicationPhase::Unpublished => {}
                PublicationPhase::Publishing => in_flight = true,
                PublicationPhase::Published => published.push(index),
            }
        }
        // A prepared receipt is usable only when every live published
        // contributor still matches the exact version captured with its bytes.
        let mut stale = false;
        if let CallTerminalRequest::Prepared(receipt) = request {
            for &index in &published {
                let version = self.receipt_version_for(&open[index], receipt);
                if !guards[index].receipt_describes(version) {
                    stale = true;
                }
            }
        }
        if in_flight || stale {
            let result = match request {
                CallTerminalRequest::Prepared(receipt) => Some(receipt.clone()),
                CallTerminalRequest::Caller(bytes) | CallTerminalRequest::GuestCommit(bytes) => {
                    Some(self.bind_live_bytes(bytes, &open, &guards, &published))
                }
                CallTerminalRequest::Synthetic(bytes) => {
                    // Synthetic bytes describe no native effect. They may be
                    // the retry disposition only while nothing published;
                    // otherwise the live ledger decides the bytes.
                    if published.is_empty() {
                        Some(self.bind_live_bytes(bytes, &open, &guards, &published))
                    } else {
                        self.live_native_receipt(&states, &open, &guards, &published)
                    }
                }
                CallTerminalRequest::Derived => {
                    self.live_native_receipt(&states, &open, &guards, &published)
                }
            };
            let retained = guards.len();
            drop(guards);
            drop(states);
            return Ok(CallSettlement {
                decision: CallTerminalDecision::Retained,
                result,
                retained,
                ..CallSettlement::default()
            });
        }
        let budget = Self::call_output_budget(&states, &open);
        let guest_commit = matches!(request, CallTerminalRequest::GuestCommit(_));
        if published.is_empty() && !guest_commit {
            // Test-only: the unpublished-arm decision runs while every fence
            // is still held, so a publisher that copied one cannot acquire it
            // until the whole call is already interrupted.
            #[cfg(any(test, feature = "workspace-io-fault"))]
            {
                let observer = self.inner.settle_unpublished_observer.lock().clone();
                if let Some(observer) = observer {
                    observer();
                }
            }
            // Nothing published: the whole call is an explicit interrupt. The
            // caller bytes (if any) stay caller-visible but are never written
            // as a durable result.
            let result = match request {
                CallTerminalRequest::Caller(bytes) => Some(CallReceipt::from_encoded(
                    bytes.clone(),
                    ReceiptBinding::Ledger(Vec::new()),
                )),
                // Nothing published and no decision bound these bytes: they
                // are caller-visible only and never ledger authority.
                CallTerminalRequest::Synthetic(bytes) => Some(CallReceipt::from_encoded(
                    bytes.clone(),
                    ReceiptBinding::Ledger(Vec::new()),
                )),
                CallTerminalRequest::Prepared(receipt) => Some(receipt.clone()),
                // Guest commit never interrupts; it always decides a receipt.
                CallTerminalRequest::GuestCommit(_) => None,
                CallTerminalRequest::Derived => None,
            };
            let mut closing: Vec<(String, PendingTerminal)> = Vec::with_capacity(guards.len());
            for (index, guard) in guards.iter_mut().enumerate() {
                guard.closed = true;
                if let Some(TokenState::Open {
                    claims, resources, ..
                }) = states.remove(&open[index])
                {
                    closing.push((
                        open[index].clone(),
                        PendingTerminal {
                            call_id: call_id.to_string(),
                            retry: result.clone(),
                            claims,
                            resources,
                            fence: Arc::clone(&fence_arcs[index]),
                            published: false,
                        },
                    ));
                }
            }
            // The owner installs the pending state and, on every later exit
            // including a panic, either finishes it or reopens the exact token.
            let owner = PendingTerminalWrite::new(self, closing);
            owner.install(&mut states);
            drop(guards);
            drop(states);
            let interrupted = owner.len();
            // Resources stay owned until the durable interrupt acknowledges: a
            // failed interrupt reopens the token with the resources it had, so
            // its retry still holds what it must release.
            return match self.inner.durable.interrupt(call_id) {
                Ok(()) => {
                    let closing = owner.finish(PendingTerminalState::Interrupted);
                    let mut resources = Vec::new();
                    for (_, pending) in closing {
                        resources.extend(pending.resources);
                    }
                    release_resources(resources);
                    Ok(CallSettlement {
                        decision: CallTerminalDecision::Interrupted,
                        result,
                        interrupted,
                        ..CallSettlement::default()
                    })
                }
                Err(error) => {
                    owner.reopen();
                    Err(error)
                }
            };
        }
        if guest_commit && published.is_empty() {
            // The guest result is authoritative even without a native effect,
            // but the managed commit's unpublished rules and messages still
            // decide whether it may be written. Every fence is held here, so
            // no publisher can slip in between this check and the closure.
            for (index, token) in open.iter().enumerate() {
                let Some(TokenState::Open { claims, .. }) = states.get(token) else {
                    continue;
                };
                if guards[index].cancel_requested {
                    return Err(LifecycleError::Cancelled);
                }
                if self.inner.clock.now_ms() >= claims.deadline_ms {
                    return Err(LifecycleError::DeadlineElapsed);
                }
                if self.inner.cancellation.is_cancelled() {
                    return Err(LifecycleError::Cancelled);
                }
                self.check_call_cancellation(&claims.call_id)?;
            }
        }
        let receipt = match request {
            CallTerminalRequest::Prepared(receipt) => receipt.clone(),
            CallTerminalRequest::Caller(bytes) | CallTerminalRequest::GuestCommit(bytes) => {
                self.bind_live_bytes(bytes, &open, &guards, &published)
            }
            CallTerminalRequest::Synthetic(_) | CallTerminalRequest::Derived => {
                match self.live_native_receipt(&states, &open, &guards, &published) {
                    Some(receipt) => receipt,
                    None => {
                        let versions = self.live_versions(&open, &guards, &published);
                        let result = recovery_failure_result(
                            "effect_outcome_unrecorded",
                            "a published effect was recovered without its guest result",
                            json!({"publication": "published", "recovered": true}),
                            budget,
                        );
                        CallReceipt::new(result, ReceiptBinding::Ledger(versions))
                    }
                }
            }
        };
        if json_size(receipt.encoded()) > budget {
            drop(guards);
            drop(states);
            return Err(LifecycleError::ResultTooLarge);
        }
        if let Err(error) = validate_canonical_result(receipt.encoded()) {
            drop(guards);
            drop(states);
            return Err(error);
        }
        // Test-only: every contributing fence is held here, after validation
        // and before the closure, so a publisher that copied one cannot slip
        // into the commit window.
        #[cfg(any(test, feature = "workspace-io-fault"))]
        {
            let observer = self.inner.settle_commit_observer.lock().clone();
            if let Some(observer) = observer {
                observer();
            }
        }
        let mut closing: Vec<(String, PendingTerminal)> = Vec::with_capacity(guards.len());
        for (index, guard) in guards.iter_mut().enumerate() {
            let was_published = guard.phase == PublicationPhase::Published;
            guard.closed = true;
            if let Some(TokenState::Open {
                claims, resources, ..
            }) = states.remove(&open[index])
            {
                closing.push((
                    open[index].clone(),
                    PendingTerminal {
                        call_id: call_id.to_string(),
                        retry: Some(receipt.clone()),
                        claims,
                        resources,
                        fence: Arc::clone(&fence_arcs[index]),
                        published: was_published,
                    },
                ));
            }
        }
        // The owner is the only writer that may finish this call from here on,
        // including when the durable callback or a release panics.
        let owner = PendingTerminalWrite::new(self, closing);
        owner.install(&mut states);
        drop(guards);
        drop(states);
        let committed = owner.len();
        let encoded = receipt.encoded().clone();
        match self.inner.durable.commit_result(call_id, &encoded) {
            Ok(_) => {
                let closing = owner.finish(PendingTerminalState::Committed);
                // Published objects stay owned by their native capability;
                // resources of an unpublished sibling only guarded an effect
                // that never crossed, so they are released now.
                let mut unbound = Vec::new();
                for (_, pending) in closing {
                    if pending.published {
                        drop(pending.resources);
                    } else {
                        unbound.extend(pending.resources);
                    }
                }
                release_resources(unbound);
                Ok(CallSettlement {
                    decision: CallTerminalDecision::Committed,
                    result: Some(receipt),
                    committed,
                    ..CallSettlement::default()
                })
            }
            Err(error) => {
                owner.reopen();
                Err(error)
            }
        }
    }

    /// Settles every open token belonging to `call_id` without caller bytes.
    pub fn settle_call(&self, call_id: &str) -> Result<CallSettlement, LifecycleError> {
        self.settle_call_terminal(call_id, CallTerminalRequest::Derived)
    }

    /// Settles one call with raw caller bytes. The ledger versions the bytes
    /// describe are captured by the terminal decision itself.
    pub fn settle_call_with_receipt(
        &self,
        call_id: &str,
        receipt: Option<&Value>,
    ) -> Result<CallSettlement, LifecycleError> {
        match receipt {
            Some(receipt) => {
                self.settle_call_terminal(call_id, CallTerminalRequest::Caller(receipt))
            }
            None => self.settle_call_terminal(call_id, CallTerminalRequest::Derived),
        }
    }

    /// Settles one call with a receipt whose bytes and ledger versions were
    /// captured together by [`Self::derive_call_receipt`].
    pub fn settle_call_with_call_receipt(
        &self,
        call_id: &str,
        receipt: &CallReceipt,
    ) -> Result<CallSettlement, LifecycleError> {
        self.settle_call_terminal(call_id, CallTerminalRequest::Prepared(receipt))
    }

    fn receipt_version_for(&self, token: &str, receipt: &CallReceipt) -> ReceiptVersion {
        match &receipt.binding {
            // Durable read-back bytes carry no live ledger version, so they can
            // never describe a published contributor of this call.
            ReceiptBinding::Authoritative => ReceiptVersion::Missing,
            ReceiptBinding::Ledger(versions) => versions
                .iter()
                .find(|(bound, _)| bound == token)
                .map_or(ReceiptVersion::Missing, |(_, version)| {
                    ReceiptVersion::Bound(*version)
                }),
        }
    }

    fn live_versions(
        &self,
        tokens: &[String],
        guards: &[parking_lot::MutexGuard<'_, PublicationFenceState>],
        published: &[usize],
    ) -> Vec<(String, ReceiptLedgerVersion)> {
        published
            .iter()
            .map(|&index| {
                (
                    tokens[index].clone(),
                    ReceiptLedgerVersion {
                        latest_effect: guards[index]
                            .effects
                            .iter()
                            .map(|(sequence, _)| *sequence)
                            .max()
                            .unwrap_or(0),
                        ledger_version: guards[index].ledger_version,
                    },
                )
            })
            .collect()
    }

    fn bind_live_bytes(
        &self,
        bytes: &Value,
        tokens: &[String],
        guards: &[parking_lot::MutexGuard<'_, PublicationFenceState>],
        published: &[usize],
    ) -> CallReceipt {
        CallReceipt::from_encoded(
            bytes.clone(),
            ReceiptBinding::Ledger(self.live_versions(tokens, guards, published)),
        )
    }

    /// Authoritative native receipt for the published contributors of one
    /// call, derived while `token_states` and every contributor fence are
    /// held. Bytes and per-token ledger versions cannot be separated by a
    /// concurrent publisher, extension or amendment.
    fn live_native_receipt(
        &self,
        states: &parking_lot::MutexGuard<'_, HashMap<String, TokenState>>,
        tokens: &[String],
        guards: &[parking_lot::MutexGuard<'_, PublicationFenceState>],
        published: &[usize],
    ) -> Option<CallReceipt> {
        let mut effects = Vec::new();
        let mut cancel_requested = false;
        let mut deadline_elapsed = false;
        let mut budget = self.inner.limits.max_output_bytes;
        for &index in published {
            let fence = &guards[index];
            cancel_requested |= fence.cancel_requested;
            if let Some(TokenState::Open { claims, .. }) = states.get(&tokens[index]) {
                budget = claims.output_budget;
                deadline_elapsed |= self.inner.clock.now_ms() >= claims.deadline_ms
                    || matches!(
                        self.inner.call_cancellation.call_state(&claims.call_id),
                        CallCancellationState::DeadlineElapsed
                    );
            }
            effects.extend(fence.effects.iter().cloned());
        }
        if effects.is_empty() {
            return None;
        }
        effects.sort_by_key(|(sequence, _)| *sequence);
        let ledger = PublicationFenceState {
            phase: PublicationPhase::Published,
            cancel_requested,
            effects,
            ..PublicationFenceState::default()
        };
        let (record, artifacts) = ledger.authoritative()?;
        let outcome = NativeEffectOutcome {
            record,
            artifacts,
            cancel_requested,
            deadline_elapsed,
        };
        Some(CallReceipt::new(
            outcome.to_tool_result(budget),
            ReceiptBinding::Ledger(self.live_versions(tokens, guards, published)),
        ))
    }

    fn call_output_budget(
        states: &parking_lot::MutexGuard<'_, HashMap<String, TokenState>>,
        tokens: &[String],
    ) -> usize {
        tokens
            .iter()
            .find_map(|token| match states.get(token) {
                Some(TokenState::Open { claims, .. }) => Some(claims.output_budget),
                _ => None,
            })
            .unwrap_or(0)
    }

    /// Re-opens every token a failed or unwound terminal write still holds as
    /// pending, so the owner's retained receipt can retry the same decision
    /// instead of losing the call.
    ///
    /// Only a token this owner still owns is restored: a state another owner
    /// already made terminal is never rotated back, and an absent entry (the
    /// write was interrupted between removal and installation) is restored as
    /// the original open token. The fence is reopened before the token becomes
    /// visible again, and both keep the resources the write never released.
    fn reopen_pending_tokens(&self, closing: &[(String, PendingTerminal)]) {
        let mut states = self.inner.token_states.lock();
        for (token, pending) in closing {
            let still_pending = match states.get(token) {
                None => true,
                Some(TokenState::PendingWrite(current)) => current.call_id == pending.call_id,
                Some(
                    TokenState::Open { .. }
                    | TokenState::Committed { .. }
                    | TokenState::Interrupted { .. },
                ) => false,
            };
            if !still_pending {
                continue;
            }
            pending.fence.lock().closed = false;
            states.insert(
                token.clone(),
                TokenState::Open {
                    claims: pending.claims.clone(),
                    resources: pending.resources.clone(),
                    fence: Arc::clone(&pending.fence),
                },
            );
        }
    }

    /// Receipt for a durable guest commit already written for `call_id`.
    fn committed_receipt(&self, call_id: &str) -> Result<Option<CallReceipt>, LifecycleError> {
        let Some(value) = self.committed_result(call_id)? else {
            return Ok(None);
        };
        let result: ToolResult = serde_json::from_value(value.clone()).map_err(|error| {
            LifecycleError::InvalidMetadata(format!(
                "committed canonical result is invalid: {error}"
            ))
        })?;
        Ok(Some(CallReceipt::new(
            result,
            ReceiptBinding::Authoritative,
        )))
    }

    /// Reads the exact durable payload committed by the guest for `call_id`.
    ///
    /// A call whose guest reached `tool_commit` before the VM stopped must be
    /// returned by the owner as the committed content, never as a synthetic
    /// cancellation. The lookup uses the durable replay boundary and the tool
    /// identity retained on the committed token.
    pub fn committed_result(&self, call_id: &str) -> Result<Option<Value>, LifecycleError> {
        let tool_name = {
            let states = self.inner.token_states.lock();
            states.iter().find_map(|(_, state)| match state {
                TokenState::Committed {
                    call_id: committed,
                    tool_name,
                } if committed.as_str() == call_id => Some(tool_name.clone()),
                _ => None,
            })
        };
        let Some(tool_name) = tool_name else {
            return Ok(None);
        };
        self.inner
            .durable
            .replay_result(self.inner.owner.run(), call_id, &tool_name)
    }

    /// Returns the authoritative typed native outcome of `call_id` that
    /// published without a guest commit.
    ///
    /// The ledger of every token belonging to the call is read; a failed,
    /// indeterminate or restored terminal record always outranks an OK record,
    /// and artifact identities stored later in the same call are merged into
    /// the returned record. Returns `None` when the call has no published
    /// effect or when only a guest commit describes it.
    pub fn call_native_outcome(&self, call_id: &str) -> Option<NativeEffectOutcome> {
        let mut effects: Vec<(u64, NativeEffectRecord)> = Vec::new();
        let mut cancel_requested = false;
        let mut deadline_elapsed = false;
        {
            let states = self.inner.token_states.lock();
            for state in states.values() {
                let Some((claims, fence)) = token_live_parts(state) else {
                    continue;
                };
                if claims.call_id.as_str() != call_id {
                    continue;
                }
                let fence = fence.lock();
                cancel_requested |= fence.cancel_requested;
                deadline_elapsed |= self.inner.clock.now_ms() >= claims.deadline_ms
                    || matches!(
                        self.inner.call_cancellation.call_state(&claims.call_id),
                        CallCancellationState::DeadlineElapsed
                    );
                if fence.phase == PublicationPhase::Published {
                    effects.extend(fence.effects.iter().cloned());
                }
            }
        }
        effects.sort_by_key(|(sequence, _)| *sequence);
        let fence = PublicationFenceState {
            phase: PublicationPhase::Published,
            cancel_requested,
            effects,
            ..PublicationFenceState::default()
        };
        let (record, artifacts) = fence.authoritative()?;
        Some(NativeEffectOutcome {
            record,
            artifacts,
            cancel_requested,
            deadline_elapsed,
        })
    }

    /// Records the latest observed process state for an OS spawn already in the
    /// call's ledger. It never creates a second record for the same primitive.
    pub(crate) fn note_process_state(&self, token: &str, pid: u32, state: NativeProcessState) {
        self.update_process_record(token, pid, None, Some(state));
    }

    /// Marks the recorded OS spawn as a failed terminal outcome. The process
    /// state is enriched when it is already known, but a failed record is never
    /// downgraded back to OK by a later artifact store.
    pub(crate) fn note_process_failure(
        &self,
        token: &str,
        pid: u32,
        code: &str,
        message: Option<&str>,
        state: Option<NativeProcessState>,
    ) {
        self.update_process_record(token, pid, Some((code, message)), state);
    }

    fn update_process_record(
        &self,
        token: &str,
        pid: u32,
        failure: Option<(&str, Option<&str>)>,
        state: Option<NativeProcessState>,
    ) {
        let fence = {
            let states = self.inner.token_states.lock();
            match states.get(token) {
                Some(TokenState::Open { fence, .. }) => Arc::clone(fence),
                _ => return,
            }
        };
        let mut fence = fence.lock();
        let mut changed = false;
        for (_, record) in fence.effects.iter_mut().rev() {
            if record.effect != NativeEffectKind::ProcessSpawn {
                continue;
            }
            let Some(process) = record.process.as_mut() else {
                continue;
            };
            if process.pid != pid {
                continue;
            }
            if let Some(state) = state {
                record.observe_process(state);
                changed = true;
            }
            if let Some((code, message)) = failure {
                record.mark_failed(code, message);
                changed = true;
            }
            break;
        }
        if changed {
            // An in-place amendment is still a ledger change: a settlement
            // receipt derived before it no longer describes this call.
            fence.ledger_version = fence.ledger_version.saturating_add(1);
        }
    }

    /// Typed canonical result for a call whose guest never committed.
    ///
    /// The result is built from the native effect record and compacted at the
    /// typed byte boundary against the call's configured output budget. Returns
    /// `None` when no published native effect exists.
    pub fn native_effect_result(&self, call_id: &str) -> Option<ToolResult> {
        let outcome = self.call_native_outcome(call_id)?;
        let budget = {
            let states = self.inner.token_states.lock();
            states
                .values()
                .find_map(|state| match token_live_parts(state) {
                    Some((claims, _)) if claims.call_id == call_id => Some(claims.output_budget),
                    _ => None,
                })
                .unwrap_or(self.inner.limits.max_output_bytes)
        };
        Some(outcome.to_tool_result(budget))
    }

    /// Derives the caller-visible receipt and the exact ledger versions its
    /// bytes describe in one token-state/fence critical section.
    ///
    /// A guest commit already froze the payload; otherwise the authoritative
    /// native record of every published effect is chosen and compacted while
    /// each contributing token's `latest_effect`/`ledger_version` pair is
    /// sampled under the same fence lock. Bytes and versions can therefore
    /// never be separated by a concurrent publisher, extension, or amendment.
    pub fn derive_call_receipt(
        &self,
        call_id: &str,
    ) -> Result<Option<CallReceipt>, LifecycleError> {
        if let Some(committed) = self.committed_receipt(call_id)? {
            return Ok(Some(committed));
        }
        Ok(self.native_call_receipt(call_id))
    }

    /// Binds a guest-produced caller result to the ledger versions visible
    /// when it was captured. A later admission or recorded effect changes the
    /// version, so settlement retains the token instead of committing bytes
    /// that no longer describe the whole call.
    pub fn bind_caller_receipt(&self, call_id: &str, result: ToolResult) -> CallReceipt {
        let versions = self.published_versions(call_id);
        // An empty binding still refuses any published token that appears
        // later: only the exact versions captured here may close one.
        CallReceipt::new(result, ReceiptBinding::Ledger(versions))
    }

    /// Binds a synthetic caller result (cancellation, deadline, internal
    /// fallback) to the published ledger versions visible when it was
    /// created. When the receipt was derived from an empty read this binding
    /// is empty, so a publication that finishes afterwards can never be
    /// settled with synthetic bytes; the owner must re-derive the canonical
    /// receipt from the advanced ledger instead.
    pub fn bind_synthetic_result(&self, call_id: &str, result: ToolResult) -> CallReceipt {
        self.bind_caller_receipt(call_id, result)
    }

    /// One-read native receipt: bytes and per-token ledger versions under the
    /// same `token_states` guard and each contributing fence lock.
    fn native_call_receipt(&self, call_id: &str) -> Option<CallReceipt> {
        let mut effects = Vec::new();
        let mut cancel_requested = false;
        let mut deadline_elapsed = false;
        let mut versions = Vec::new();
        let mut budget = self.inner.limits.max_output_bytes;
        {
            let states = self.inner.token_states.lock();
            for (token, state) in states.iter() {
                let Some((claims, fence)) = token_live_parts(state) else {
                    continue;
                };
                if claims.call_id.as_str() != call_id {
                    continue;
                }
                budget = claims.output_budget;
                let fence = fence.lock();
                cancel_requested |= fence.cancel_requested;
                deadline_elapsed |= self.inner.clock.now_ms() >= claims.deadline_ms
                    || matches!(
                        self.inner.call_cancellation.call_state(&claims.call_id),
                        CallCancellationState::DeadlineElapsed
                    );
                if fence.phase != PublicationPhase::Published {
                    continue;
                }
                let latest_effect = fence
                    .effects
                    .iter()
                    .map(|(sequence, _)| *sequence)
                    .max()
                    .unwrap_or(0);
                versions.push((
                    token.clone(),
                    ReceiptLedgerVersion {
                        latest_effect,
                        ledger_version: fence.ledger_version,
                    },
                ));
                effects.extend(fence.effects.iter().cloned());
            }
        }
        if effects.is_empty() {
            return None;
        }
        effects.sort_by_key(|(sequence, _)| *sequence);
        let ledger = PublicationFenceState {
            phase: PublicationPhase::Published,
            cancel_requested,
            effects,
            ..PublicationFenceState::default()
        };
        let (record, artifacts) = ledger.authoritative()?;
        let outcome = NativeEffectOutcome {
            record,
            artifacts,
            cancel_requested,
            deadline_elapsed,
        };
        Some(CallReceipt::new(
            outcome.to_tool_result(budget),
            ReceiptBinding::Ledger(versions),
        ))
    }

    /// Ledger versions of every published open token of `call_id`, read under
    /// one token-state guard and per-token fence lock.
    fn published_versions(&self, call_id: &str) -> Vec<(String, ReceiptLedgerVersion)> {
        let mut versions = Vec::new();
        let states = self.inner.token_states.lock();
        for (token, state) in states.iter() {
            let Some((claims, fence)) = token_live_parts(state) else {
                continue;
            };
            if claims.call_id.as_str() != call_id {
                continue;
            }
            let fence = fence.lock();
            if fence.phase != PublicationPhase::Published {
                continue;
            }
            let latest_effect = fence
                .effects
                .iter()
                .map(|(sequence, _)| *sequence)
                .max()
                .unwrap_or(0);
            versions.push((
                token.clone(),
                ReceiptLedgerVersion {
                    latest_effect,
                    ledger_version: fence.ledger_version,
                },
            ));
        }
        versions
    }

    pub(crate) fn parent_arguments(
        &self,
        owner: &CapabilityOwner,
        call_id: &str,
        tool_name: &str,
    ) -> Result<Option<Value>, LifecycleError> {
        if owner != &self.inner.owner {
            return Err(LifecycleError::MissingParent);
        }
        self.inner
            .durable
            .parent_arguments(owner.run(), call_id, tool_name)
    }

    /// Monotonic milliseconds from the admitted clock. Callers cannot forge
    /// this value; they must present an authorized execution token via the
    /// generic host primitive.
    pub fn now_ms(&self) -> u64 {
        self.inner.clock.now_ms()
    }

    /// Check the durable canonical result before RSS starts a Guardian review.
    /// A completed result is replayed by the ordinary tool path without a new
    /// review, started record, or native effect.
    pub fn replay_completed(
        &self,
        owner: &CapabilityOwner,
        metadata: &PrepareMetadata,
    ) -> Result<bool, LifecycleError> {
        self.validate_approval_facts(owner, metadata)?;
        Ok(self
            .inner
            .durable
            .replay_result(&metadata.run_id, &metadata.call_id, &metadata.tool_name)?
            .is_some())
    }

    /// Store a one-use native fact-checking attestation after RSS has completed
    /// its Guardian policy. No execution token or durable started record is
    /// issued here.
    pub fn attest_approval(
        &self,
        owner: &CapabilityOwner,
        metadata: PrepareMetadata,
    ) -> Result<(), LifecycleError> {
        self.validate_approval_facts(owner, &metadata)?;
        if self
            .inner
            .durable
            .replay_result(&metadata.run_id, &metadata.call_id, &metadata.tool_name)?
            .is_some()
        {
            return Err(LifecycleError::ApprovalDenied {
                reason: "completed tool call cannot receive a new approval".to_string(),
            });
        }
        let unresolved = self
            .inner
            .token_states
            .lock()
            .values()
            .any(|state| token_call_id(state) == metadata.call_id);
        if unresolved {
            return Err(LifecycleError::UnresolvedCall);
        }
        let generation = self.inner.generation.load(Ordering::SeqCst);
        let now_ms = self.inner.clock.now_ms();
        self.inner
            .approval
            .attest(owner, &metadata, generation, now_ms, self.inner.deadline_ms)
    }

    fn validate_approval_facts(
        &self,
        owner: &CapabilityOwner,
        metadata: &PrepareMetadata,
    ) -> Result<(), LifecycleError> {
        if owner != &self.inner.owner || metadata.run_id != self.inner.owner.run() {
            return Err(LifecycleError::OwnerMismatch {
                expected: self.inner.owner.key(),
                actual: owner.key(),
            });
        }
        // A cancelled call must not cross the durable prepare boundary. The
        // per-call source is consulted before `prepare_parent`, not only at
        // the later validation, so "prepare never ran" is literally true.
        self.check_call_cancellation(&metadata.call_id)?;
        self.inner.durable.assert_active_run(&metadata.run_id)?;
        // The durable prepare boundary is crossed under the call-scoped gate,
        // so a cancellation that arrived after `assert_active_run` still
        // refuses before any parent record is written. The lease retires the
        // gate at the end of this validation.
        let _gate =
            self.prepare_parent_for_call(&metadata.run_id, &metadata.call_id, &metadata.tool_name)?;
        if metadata.registry_identity != self.inner.registry_identity {
            return Err(LifecycleError::RegistryMismatch);
        }
        if metadata.call_id.is_empty() || metadata.tool_name.is_empty() {
            return Err(LifecycleError::InvalidMetadata(
                "call_id and tool name are required".to_string(),
            ));
        }
        if metadata.summary.len() > self.inner.limits.max_summary_bytes {
            return Err(LifecycleError::InvalidMetadata(
                "summary exceeds the configured bound".to_string(),
            ));
        }
        if self.inner.clock.now_ms() >= self.inner.deadline_ms {
            return Err(LifecycleError::DeadlineElapsed);
        }
        if self.inner.cancellation.is_cancelled() {
            return Err(LifecycleError::Cancelled);
        }
        self.check_call_cancellation(&metadata.call_id)?;
        Ok(())
    }

    /// Admits one call and issues exactly one execution token for it.
    ///
    /// The unresolved-call check and the token insertion share one
    /// `token_states` critical section, so two prepares of the same call id
    /// can never both publish: the later one is refused with
    /// [`LifecycleError::UnresolvedCall`] before it can cross any fence. A
    /// call id therefore names at most one live token for the lifetime of this
    /// lifecycle, and managed recovery/settlement may rely on that invariant
    /// instead of interrupting duplicate tokens of one call.
    pub fn prepare(
        &self,
        owner: &CapabilityOwner,
        metadata: PrepareMetadata,
    ) -> Result<PrepareOutcome, LifecycleError> {
        if owner != &self.inner.owner {
            return Err(LifecycleError::OwnerMismatch {
                expected: self.inner.owner.key(),
                actual: owner.key(),
            });
        }
        if metadata.run_id != self.inner.owner.run() {
            return Err(LifecycleError::OwnerMismatch {
                expected: self.inner.owner.key(),
                actual: self.inner.owner.with_run(&metadata.run_id),
            });
        }
        // Refuse a cancelled call before the durable prepare boundary. The
        // same check is repeated below after replay/unresolved validation, but
        // this one guarantees the prepare itself never starts.
        self.check_call_cancellation(&metadata.call_id)?;
        self.inner.durable.assert_active_run(&metadata.run_id)?;
        // One call id is reserved before the durable write and released only
        // after the token exists. The reservation is taken before the gate is
        // looked up, so a concurrent or late prepare of the same call id can
        // neither create a second admission gate nor cross the durable
        // boundary again. It is call-scoped, not the shared token table, so
        // another call's token operations never wait behind this persistence.
        let start = self.begin_prepare_call(&metadata.call_id)?;
        // The boundary itself runs under the call-scoped gate: a cancellation
        // for this call that lands after `assert_active_run` cannot enter the
        // durable prepare. The lease keeps this call's one gate in the map
        // until the token below owns the call, so a cancellation that arrives
        // while `commit_started` runs is recorded in the same ledger this
        // prepare reads at the handoff.
        let gate =
            self.prepare_parent_for_call(&metadata.run_id, &metadata.call_id, &metadata.tool_name)?;
        if let Some(result) = self.inner.durable.replay_result(
            &metadata.run_id,
            &metadata.call_id,
            &metadata.tool_name,
        )? {
            return Ok(PrepareOutcome::Replay { result });
        }
        {
            let unresolved = self
                .inner
                .token_states
                .lock()
                .values()
                .any(|state| token_call_id(state) == metadata.call_id);
            if unresolved {
                return Err(LifecycleError::UnresolvedCall);
            }
        }
        if self.inner.clock.now_ms() >= self.inner.deadline_ms {
            return Err(LifecycleError::DeadlineElapsed);
        }
        if self.inner.cancellation.is_cancelled() {
            return Err(LifecycleError::Cancelled);
        }
        self.check_call_cancellation(&metadata.call_id)?;
        if metadata.registry_identity != self.inner.registry_identity {
            return Err(LifecycleError::RegistryMismatch);
        }
        if metadata.call_id.is_empty() || metadata.tool_name.is_empty() {
            return Err(LifecycleError::InvalidMetadata(
                "call_id and tool name are required".to_string(),
            ));
        }
        if metadata.summary.len() > self.inner.limits.max_summary_bytes {
            return Err(LifecycleError::InvalidMetadata(
                "summary exceeds the configured bound".to_string(),
            ));
        }
        // Reserve the hard lifetime slot atomically before approval or any
        // effect preparation. A failed approval/started commit releases it.
        let delegated = self.delegated_call(&metadata.call_id);
        let reservation = if delegated.is_none() {
            Some(CallSlotReservation::reserve(&self.inner)?)
        } else {
            None // Already charged before the host registered Requested.
        };
        let deadline_ms = delegated.map_or(self.inner.deadline_ms, |bound| bound.deadline_ms);
        let generation = self.inner.generation.load(Ordering::SeqCst);
        let ceiling =
            self.inner
                .approval
                .authorize_at(&metadata, generation, self.inner.clock.now_ms())?;
        if generation != self.inner.generation.load(Ordering::SeqCst) {
            return Err(LifecycleError::ApprovalDenied {
                reason: "approval context changed during authorization".to_string(),
            });
        }
        let record = DurableStarted {
            run_id: metadata.run_id.clone(),
            call_id: metadata.call_id.clone(),
            tool_name: metadata.tool_name.clone(),
            argument_digest: metadata.argument_digest.clone(),
            registry_identity: metadata.registry_identity.clone(),
            risk_class: metadata.risk_class,
            summary: metadata.summary.clone(),
            generation,
        };
        let remaining_ms = deadline_ms.saturating_sub(self.inner.clock.now_ms());
        let deadline = self
            .inner
            .clock
            .now()
            .checked_add(std::time::Duration::from_millis(remaining_ms))
            .unwrap_or_else(|| self.inner.clock.now());
        // Persist the start without holding the token-state lock: a stalled
        // durable write delays only this call id, never another token
        // operation. The call-id reservation (and its Drop) makes a failed or
        // panicking start retryable.
        self.inner.durable.commit_started(&record)?;
        // Base ordering: the unforgeable token exists only after the durable
        // start has acknowledged.
        let execution_token = self.inner.tokens.issue();
        {
            let mut states = self.inner.token_states.lock();
            // The cancellation read and the token publication share this
            // critical section with `request_call_cancellation`: a cancellation
            // that lost the token race is read here and becomes the token's own
            // publication cancellation below, and one that arrives later
            // observes the token this section publishes and fences it directly.
            // Either way the intent is never dropped with a retired gate. A
            // sealed ledger cannot prove this call's intent was recorded, so
            // it fails closed here exactly like an explicit cancellation.
            let prepare_cancelled = {
                let gates = self.inner.prepare_gates.lock();
                gates.sealed || gates.cancelled.contains(&metadata.call_id)
            };
            states.insert(
                execution_token.clone(),
                TokenState::Open {
                    claims: Box::new(TokenClaims {
                        owner: self.inner.owner.clone(),
                        call_id: metadata.call_id,
                        tool_name: metadata.tool_name,
                        argument_digest: metadata.argument_digest,
                        registry_identity: metadata.registry_identity,
                        risk_ceiling: ceiling,
                        output_budget: self.inner.limits.max_output_bytes,
                        generation,
                        deadline,
                        deadline_ms,
                        workspace: self.inner.workspace.clone(),
                    }),
                    resources: Vec::new(),
                    fence: Arc::new(Mutex::new(PublicationFenceState {
                        cancel_requested: prepare_cancelled,
                        ..PublicationFenceState::default()
                    })),
                },
            );
        }
        // The token owns the call now; the prepare gate is retired with this
        // lease (exactly after the handoff).
        gate.retire();
        // The token is visible before the reservation is released, so a later
        // prepare either blocks on the reservation or observes the token.
        start.commit();
        if let Some(reservation) = reservation {
            reservation.commit();
        }
        Ok(PrepareOutcome::Execute {
            execution_token,
            deadline_ms,
        })
    }

    fn delegated_call(&self, id: &str) -> Option<DelegatedCallBoundary> {
        self.inner.delegated_calls.lock().get(id).cloned()
    }

    /// Charge one exact forwarded call, including denials before prepare. The
    /// same bound is consulted at native authorization and publication, not
    /// just when an async cancellation watcher next gets scheduled.
    #[cfg(target_os = "linux")]
    pub(crate) fn bind_delegated_call(
        &self,
        id: &str,
        deadline_ms: u64,
        cancelled: Arc<dyn Fn() -> bool + Send + Sync>,
    ) -> Result<DelegatedCallGuard, LifecycleError> {
        let deadline_ms = deadline_ms.min(self.inner.deadline_ms);
        if cancelled() || self.inner.cancellation.is_cancelled() {
            return Err(LifecycleError::Cancelled);
        }
        if self.inner.clock.now_ms() >= deadline_ms {
            return Err(LifecycleError::DeadlineElapsed);
        }
        let reservation = CallSlotReservation::reserve(&self.inner)?;
        let mut calls = self.inner.delegated_calls.lock();
        if calls.contains_key(id) {
            return Err(LifecycleError::UnresolvedCall);
        }
        calls.insert(
            id.to_string(),
            DelegatedCallBoundary {
                deadline_ms,
                cancelled,
            },
        );
        reservation.commit();
        Ok(DelegatedCallGuard {
            inner: Arc::clone(&self.inner),
            id: id.to_string(),
        })
    }

    /// Debit a nested read from the same lifetime quota as ordinary run tools.
    #[cfg(target_os = "linux")]
    pub(crate) fn charge_delegated_read(&self) -> Result<(), LifecycleError> {
        if self.inner.cancellation.is_cancelled() {
            return Err(LifecycleError::Cancelled);
        }
        if self.inner.clock.now_ms() >= self.inner.deadline_ms {
            return Err(LifecycleError::DeadlineElapsed);
        }
        CallSlotReservation::reserve(&self.inner)?.commit();
        Ok(())
    }

    pub fn monotonic_ms(&self) -> Option<u64> {
        self.inner.clock.monotonic_ms()
    }

    pub(crate) fn original_deadline_ms(&self) -> u64 {
        self.inner.deadline_ms
    }
    pub(crate) fn ensure_generation(&self, generation: u64) -> Result<(), LifecycleError> {
        if self.inner.generation.load(Ordering::SeqCst) != generation {
            return Err(LifecycleError::Interrupted);
        }
        Ok(())
    }

    pub fn commit(
        &self,
        owner: &CapabilityOwner,
        token: &str,
        result: Value,
    ) -> Result<CommitOutcome, LifecycleError> {
        match self.commit_inner(owner, token, result) {
            Ok(outcome) => Ok(outcome),
            Err(error) => {
                // Base behavior for the managed path retracts a result artifact
                // even when its insertion already crossed the fence; only the
                // MCP retention mode keeps a published artifact for settlement.
                if should_rollback_unpublished(&error)
                    && (!self.token_is_published(token) || !self.retains_published_tokens())
                {
                    self.rollback_unpublished(token);
                }
                Err(error)
            }
        }
    }

    fn commit_inner(
        &self,
        owner: &CapabilityOwner,
        token: &str,
        result: Value,
    ) -> Result<CommitOutcome, LifecycleError> {
        // The MCP retention mode commits through the same call-wide terminal
        // decision that settles every other path. The managed/default mode
        // keeps the base single-token closure below exactly as before.
        if self.retains_published_tokens() {
            return self.commit_retained(owner, token, result);
        }
        match self.commit_inner_settled(owner, token, result, None)? {
            Some(outcome) => Ok(outcome),
            // The receipt-ordered variant is the only caller that can observe
            // a superseded commit; a plain guest commit never passes a mark.
            None => Err(LifecycleError::Interrupted),
        }
    }

    /// Guest `tool_commit` in the MCP retention mode.
    ///
    /// The decision is the same call-wide terminal one the owner and the guard
    /// use. It freezes the guest bytes only when no publisher still holds a
    /// permit; otherwise it retains the token and the owner's later settlement
    /// derives the true receipt from the completed ledger.
    fn commit_retained(
        &self,
        owner: &CapabilityOwner,
        token: &str,
        result: Value,
    ) -> Result<CommitOutcome, LifecycleError> {
        if owner != &self.inner.owner {
            return Err(LifecycleError::OwnerMismatch {
                expected: self.inner.owner.key(),
                actual: owner.key(),
            });
        }
        // Test-only: the guest is about to ask the lifecycle to freeze its
        // bytes. A test can hold a publisher permit here and prove the refusal
        // travels through the real dispatch path.
        #[cfg(any(test, feature = "workspace-io-fault"))]
        {
            let observer = self.inner.commit_attempt_observer.lock().clone();
            if let Some(observer) = observer {
                observer(token);
            }
        }
        let call_id = {
            let states = self.inner.token_states.lock();
            match states.get(token) {
                Some(TokenState::Open { claims, .. }) => {
                    if &claims.owner != owner {
                        return Err(LifecycleError::OwnerMismatch {
                            expected: claims.owner.key(),
                            actual: owner.key(),
                        });
                    }
                    claims.call_id.clone()
                }
                Some(TokenState::PendingWrite(pending)) => {
                    if &pending.claims.owner != owner {
                        return Err(LifecycleError::OwnerMismatch {
                            expected: pending.claims.owner.key(),
                            actual: owner.key(),
                        });
                    }
                    return Err(LifecycleError::Interrupted);
                }
                Some(TokenState::Committed { .. }) => return Err(LifecycleError::DuplicateClose),
                Some(TokenState::Interrupted { .. }) => return Err(LifecycleError::Interrupted),
                None => return Err(LifecycleError::TokenUnknown),
            }
        };
        let settlement =
            self.settle_call_terminal(&call_id, CallTerminalRequest::GuestCommit(&result));
        // Test-only: the decision is taken and the guest has not received its
        // envelope yet.
        #[cfg(any(test, feature = "workspace-io-fault"))]
        {
            let observer = self.inner.commit_decision_observer.lock().clone();
            if let Some(observer) = observer {
                observer(token);
            }
        }
        let settlement = settlement?;
        match settlement.decision {
            CallTerminalDecision::Committed => {
                let receipt = settlement.result.ok_or(LifecycleError::Interrupted)?;
                Ok(CommitOutcome {
                    envelope: json!({
                        "ok": true,
                        "kind": "committed",
                        "call_id": call_id,
                        "result": receipt.encoded(),
                    }),
                })
            }
            // The decision refused to freeze while a publisher was still in
            // flight. The token stays open; the owner's later settlement
            // commits the true receipt. The dedicated code is a host
            // disposition, so neither the guest nor the dispatch layer can
            // mistake the refusal for a terminal interrupted result.
            CallTerminalDecision::Retained => Err(LifecycleError::CommitRetained),
            CallTerminalDecision::Interrupted => Err(LifecycleError::Interrupted),
            CallTerminalDecision::NoOp => {
                let states = self.inner.token_states.lock();
                match states.get(token) {
                    Some(TokenState::Committed { .. }) => Err(LifecycleError::DuplicateClose),
                    Some(TokenState::Open { .. })
                    | Some(TokenState::PendingWrite(_))
                    | Some(TokenState::Interrupted { .. }) => Err(LifecycleError::Interrupted),
                    None => Err(LifecycleError::TokenUnknown),
                }
            }
        }
    }

    /// Commits one token, optionally validating a settlement receipt against
    /// the ledger snapshot it was derived from.
    ///
    /// `receipt_snapshot` carries the highest effect sequence and ledger
    /// version visible when the settlement took its snapshot. The final
    /// validation and the token closure run under the same fence critical
    /// section, so an admission that copied this fence before the transition
    /// cannot slip into the gap between the check and the closure. Returning
    /// `Ok(None)` means the snapshot was superseded, so the token stays open
    /// for the owner's next settlement instead of committing a receipt that
    /// omits a later effect.
    fn commit_inner_settled(
        &self,
        owner: &CapabilityOwner,
        token: &str,
        result: Value,
        receipt_snapshot: Option<ReceiptLedgerVersion>,
    ) -> Result<Option<CommitOutcome>, LifecycleError> {
        if owner != &self.inner.owner {
            return Err(LifecycleError::OwnerMismatch {
                expected: self.inner.owner.key(),
                actual: owner.key(),
            });
        }
        let mut states = self.inner.token_states.lock();
        let (claims, fence) = match states.get(token) {
            Some(TokenState::Open { claims, fence, .. }) => (claims.clone(), Arc::clone(fence)),
            Some(TokenState::Committed { .. }) => return Err(LifecycleError::DuplicateClose),
            Some(TokenState::Interrupted { .. }) => return Err(LifecycleError::Interrupted),
            // A call-wide terminal write owns this token; a second commit must
            // not write another durable result.
            Some(TokenState::PendingWrite(_)) => return Err(LifecycleError::Interrupted),
            None => return Err(LifecycleError::TokenUnknown),
        };
        if &claims.owner != owner {
            return Err(LifecycleError::OwnerMismatch {
                expected: claims.owner.key(),
                actual: owner.key(),
            });
        }
        // Hold the fence from validation through the token transition. A
        // publisher that copied this fence before the closure is blocked on
        // it until the token is already Committed, then observes `closed`.
        let mut fence_state = fence.lock();
        if fence_state.closed {
            return Err(LifecycleError::Interrupted);
        }
        let published = fence_state.phase == PublicationPhase::Published;
        let cancel_requested = fence_state.cancel_requested;
        if let Some(snapshot) = receipt_snapshot {
            // The snapshot was taken while the fence was held, then released
            // before this commit. A later publisher admitted in that window
            // either left the ledger unchanged, is still in flight, amended a
            // record in place, or has already appended an effect. Only the
            // first case may commit the snapshot receipt, so the receipt is
            // bound to the exact ledger version it was derived from.
            if !fence_state.receipt_describes(ReceiptVersion::Bound(snapshot)) {
                return Ok(None);
            }
        }
        #[cfg(any(test, feature = "workspace-io-fault"))]
        {
            let observer = self.inner.settle_commit_observer.lock().clone();
            if let Some(observer) = observer {
                observer();
            }
        }
        if json_size(&result) > claims.output_budget {
            return Err(LifecycleError::ResultTooLarge);
        }
        // Base behavior applies to the managed path: an elapsed deadline or a
        // lifecycle-wide cancellation rejects the commit even after
        // publication, and the caller retracts the result artifact. The MCP
        // retention mode alone lets a published effect settle its canonical
        // receipt. A call-scoped cancellation still refuses later effects at
        // their own boundary, but it never rewrites the base outcome of an
        // effect that already crossed the OS/publication boundary.
        if !published {
            // The fence records a cancellation that won before publication,
            // including one that already refused this token's effect. Such a
            // call can never commit a result afterwards.
            if cancel_requested {
                return Err(LifecycleError::Cancelled);
            }
            if self.inner.clock.now_ms() >= claims.deadline_ms {
                return Err(LifecycleError::DeadlineElapsed);
            }
            if self.inner.cancellation.is_cancelled() {
                return Err(LifecycleError::Cancelled);
            }
            self.check_call_cancellation(&claims.call_id)?;
        } else if !self.retains_published_tokens() {
            if self.inner.clock.now_ms() >= claims.deadline_ms {
                return Err(LifecycleError::DeadlineElapsed);
            }
            if self.inner.cancellation.is_cancelled() {
                return Err(LifecycleError::Cancelled);
            }
        }
        validate_canonical_result(&result)?;
        let resources = match states.remove(token) {
            Some(TokenState::Open { resources, .. }) => resources,
            other => {
                if let Some(state) = other {
                    states.insert(token.to_string(), state);
                }
                return Err(LifecycleError::TokenUnknown);
            }
        };
        states.insert(
            token.to_string(),
            TokenState::Committed {
                call_id: claims.call_id.clone(),
                tool_name: claims.tool_name.clone(),
            },
        );
        fence_state.closed = true;
        drop(fence_state);
        drop(states);
        // Test-only: the token is already `Committed` and every lock is
        // released, but the durable result write has not started. This is the
        // exact window a stop can land in while recovery only looks at `Open`.
        #[cfg(any(test, feature = "workspace-io-fault"))]
        {
            let observer = self.inner.settle_prepublish_observer.lock().clone();
            if let Some(observer) = observer {
                observer();
            }
        }
        match self.inner.durable.commit_result(&claims.call_id, &result) {
            Ok(committed) => {
                drop(resources);
                Ok(Some(CommitOutcome {
                    envelope: json!({
                        "ok": true,
                        "kind": "committed",
                        "call_id": claims.call_id,
                        "result": committed,
                    }),
                }))
            }
            Err(error) => {
                if matches!(error, LifecycleError::Cancelled) {
                    // The durable result writer refused under the commit gate
                    // because the run already accepted a stop (or its deadline
                    // elapsed). The token was transitioned to `Committed` before
                    // that durable write, so restore it to `Interrupted`; a later
                    // settlement must not read a committed receipt that no durable
                    // write produced.
                    let mut states = self.inner.token_states.lock();
                    if matches!(states.get(token), Some(TokenState::Committed { .. })) {
                        states.insert(
                            token.to_string(),
                            TokenState::Interrupted {
                                call_id: claims.call_id.clone(),
                            },
                        );
                    }
                }
                // The managed path restores base retraction on a commit-storage
                // failure even after publication; the MCP retention mode keeps
                // the published object and only rolls back unpublished ones.
                if !published || !self.retains_published_tokens() {
                    for resource in resources {
                        resource.rollback_unpublished_side_effects();
                    }
                }
                Err(error)
            }
        }
    }

    fn rollback_unpublished(&self, token: &str) {
        let resources = {
            let states = self.inner.token_states.lock();
            match states.get(token) {
                Some(TokenState::Open { resources, .. }) => resources.clone(),
                _ => return,
            }
        };
        for resource in resources {
            resource.rollback_unpublished_side_effects();
        }
    }

    pub fn lease(&self, token: &str) -> Result<ExecutionLease, LifecycleError> {
        match self.inner.token_states.lock().get(token) {
            Some(TokenState::Open { .. }) => Ok(ExecutionLease {
                lifecycle: self.clone(),
                token: token.to_string(),
                closed: false,
            }),
            Some(TokenState::PendingWrite(_)) => Err(LifecycleError::Interrupted),
            Some(TokenState::Committed { .. }) => Err(LifecycleError::DuplicateClose),
            Some(TokenState::Interrupted { .. }) => Err(LifecycleError::Interrupted),
            None => Err(LifecycleError::TokenUnknown),
        }
    }

    /// Lookup and authorize an open execution token before a future `cap::*` effect.
    pub fn authorize(
        &self,
        owner: &CapabilityOwner,
        token: &str,
        requested: CapabilityRisk,
    ) -> Result<TokenClaims, LifecycleError> {
        if owner != &self.inner.owner {
            return Err(LifecycleError::OwnerMismatch {
                expected: self.inner.owner.key(),
                actual: owner.key(),
            });
        }
        if self.inner.cancellation.is_cancelled() {
            return Err(LifecycleError::Cancelled);
        }
        let states = self.inner.token_states.lock();
        let claims = match states.get(token) {
            Some(TokenState::Open { claims, .. }) => claims.as_ref().clone(),
            Some(TokenState::PendingWrite(_)) => return Err(LifecycleError::Interrupted),
            Some(TokenState::Committed { .. }) => return Err(LifecycleError::DuplicateClose),
            Some(TokenState::Interrupted { .. }) => return Err(LifecycleError::Interrupted),
            None => return Err(LifecycleError::TokenUnknown),
        };
        drop(states);
        if &claims.owner != owner {
            return Err(LifecycleError::OwnerMismatch {
                expected: claims.owner.key(),
                actual: owner.key(),
            });
        }
        if self.inner.clock.now_ms() >= claims.deadline_ms {
            return Err(LifecycleError::DeadlineElapsed);
        }
        self.check_call_cancellation(&claims.call_id)?;
        if claims.generation != self.inner.generation.load(Ordering::SeqCst) {
            return Err(LifecycleError::Interrupted);
        }
        if requested > claims.risk_ceiling {
            return Err(LifecycleError::ApprovalCeiling {
                requested,
                ceiling: claims.risk_ceiling,
            });
        }
        Ok(claims)
    }

    pub(crate) fn register_resource(
        &self,
        token: &str,
        resource: Arc<dyn TokenOwnedResource>,
    ) -> Result<(), LifecycleError> {
        let mut states = self.inner.token_states.lock();
        match states.get_mut(token) {
            Some(TokenState::Open { resources, .. }) => {
                resources.push(resource);
                Ok(())
            }
            Some(TokenState::PendingWrite(_)) => {
                drop(states);
                resource.release();
                Err(LifecycleError::Interrupted)
            }
            Some(TokenState::Committed { .. }) => Err(LifecycleError::DuplicateClose),
            Some(TokenState::Interrupted { .. }) => {
                drop(states);
                resource.release();
                Err(LifecycleError::Interrupted)
            }
            None => {
                drop(states);
                resource.release();
                Err(LifecycleError::TokenUnknown)
            }
        }
    }

    /// Base `e9da5dc` batch recovery for the managed/default policy.
    ///
    /// Every open token is transitioned to `Interrupted` and every owned
    /// resource released under one token-state critical section, before the
    /// first durable interrupt. A durable interrupt failure is returned after
    /// that batch, so no later call is left open for a close to retry.
    fn recover_open_tokens_managed(&self) -> Result<Vec<String>, LifecycleError> {
        let starting_at_entry = self.pending_start_calls();
        let (resources, calls) = {
            let mut states = self.inner.token_states.lock();
            let tokens: Vec<String> = states
                .iter()
                .filter_map(|(token, state)| match state {
                    TokenState::Open { .. } => Some(token.clone()),
                    _ => None,
                })
                .collect();
            let mut resources = Vec::new();
            let mut calls: Vec<String> = Vec::new();
            for token in tokens {
                let call_id = match states.get(&token) {
                    Some(TokenState::Open { claims, .. }) => claims.call_id.clone(),
                    _ => continue,
                };
                // Close the fence under the token-state lock so an admission
                // that copied it observes `closed` instead of appending to a
                // call the batch already interrupted.
                if let Some(TokenState::Open { fence, .. }) = states.get(&token) {
                    fence.lock().closed = true;
                }
                if let Some(TokenState::Open {
                    resources: owned, ..
                }) = states.insert(
                    token,
                    TokenState::Interrupted {
                        call_id: call_id.clone(),
                    },
                ) {
                    resources.extend(owned);
                }
                if !calls.contains(&call_id) {
                    calls.push(call_id);
                }
            }
            (resources, calls)
        };
        self.inner.recovery_pending.lock().clear();
        release_resources(resources);
        let mut recovered = Vec::with_capacity(calls.len());
        for call_id in calls {
            self.inner.durable.interrupt(&call_id)?;
            recovered.push(call_id);
        }
        // A start that was parked at entry has no token in `calls`; a start
        // that finished during the batch may have inserted its token after the
        // table snapshot. Report both as pending unless this batch recovered
        // their call through an already visible token.
        let mut pending_starts = starting_at_entry;
        pending_starts.extend(self.pending_start_calls());
        pending_starts.sort();
        pending_starts.dedup();
        {
            let mut pending = self.inner.recovery_pending.lock();
            for call_id in pending_starts {
                if !recovered.contains(&call_id) && !pending.contains(&call_id) {
                    pending.push(call_id);
                }
            }
            pending.sort();
        }
        #[cfg(any(test, feature = "workspace-io-fault"))]
        {
            let observer = self.inner.recovery_pre_generation_observer.lock().clone();
            if let Some(observer) = observer {
                observer();
            }
        }
        self.inner.generation.fetch_add(1, Ordering::SeqCst);
        Ok(recovered)
    }

    /// Recovers every token that a stopping run left open.
    ///
    /// Each call is settled by the same call-wide terminal decision the owner
    /// and the guard use: a call with an in-flight later publisher is left
    /// untouched and reported through [`Self::pending_recovery_calls`] so the
    /// owner retries; its ledger is never read while an insertion can still
    /// extend it. A call whose durable start is still parked has no token yet
    /// and is likewise reported pending, so the token it later inserts is not
    /// missed. A duplicate call id cannot exist after the atomic prepare
    /// admission, so one decision covers the whole call. In the MCP retention
    /// mode a call whose effect worker is still inside the fence
    /// (`Publishing`) is likewise left for its own worker. The managed base
    /// mode interrupts a `Publishing` token exactly as `e9da5dc` did through
    /// the batch path above.
    ///
    /// In the MCP retention mode an unpublished token is interrupted, while a
    /// token that already crossed the fence is settled with the authoritative
    /// typed native outcome (compacted to the token's configured output
    /// budget), or with an explicit `effect_outcome_unrecorded` record when
    /// the ledger is empty. The workspace effect itself is never rolled back
    /// by recovery.
    pub fn recover_open_tokens(&self) -> Result<Vec<String>, LifecycleError> {
        #[cfg(any(test, feature = "workspace-io-fault"))]
        {
            let observer = self.inner.recovery_entry_observer.lock().clone();
            if let Some(observer) = observer {
                observer();
            }
        }
        // The managed/default policy keeps the base `e9da5dc` batch ordering:
        // every open token is transitioned and every resource is released
        // before the first durable interrupt. A durable failure therefore
        // leaves no later call open for a retry, exactly as base. Only the MCP
        // retention policy settles per call and keeps published tokens open.
        if !self.retains_published_tokens() {
            return self.recover_open_tokens_managed();
        }
        // Every distinct call is settled by the same call-wide terminal
        // decision the owner and the guard use. A call whose publisher is
        // still crossing its fence is left untouched and reported pending so
        // the owner retries it instead of reading a partial ledger.
        let starting_at_entry = self.pending_start_calls();
        let mut calls: Vec<String> = {
            let states = self.inner.token_states.lock();
            states
                .values()
                .filter_map(|state| match state {
                    TokenState::Open { .. } | TokenState::PendingWrite(_) => {
                        Some(token_call_id(state).to_string())
                    }
                    _ => None,
                })
                .collect()
        };
        calls.sort();
        calls.dedup();
        self.inner.recovery_pending.lock().clear();
        let mut recovered = Vec::new();
        for call_id in calls {
            match self.settle_call_terminal(&call_id, CallTerminalRequest::Derived)? {
                settlement if settlement.decision == CallTerminalDecision::Retained => {
                    self.inner.recovery_pending.lock().push(call_id);
                }
                _ => recovered.push(call_id),
            }
        }
        recovered.sort();
        // A call whose durable start is still parked owns no token yet, so the
        // table above cannot show it. A start that finished during this pass
        // may likewise have inserted its token after the table snapshot.
        // Report both as pending so the owner's next recovery covers the token
        // the start inserts instead of treating a partial pass as complete.
        let mut pending_starts = starting_at_entry;
        pending_starts.extend(self.pending_start_calls());
        pending_starts.sort();
        pending_starts.dedup();
        {
            let mut pending = self.inner.recovery_pending.lock();
            for call_id in pending_starts {
                if !recovered.contains(&call_id) && !pending.contains(&call_id) {
                    pending.push(call_id);
                }
            }
            pending.sort();
        }
        // The tokens are already closed here. A publisher that copied a
        // settled fence cannot resume admission because the decision closed
        // it; this observation point lets a test prove the window between the
        // terminal decision and the generation advance.
        #[cfg(any(test, feature = "workspace-io-fault"))]
        {
            let observer = self.inner.recovery_pre_generation_observer.lock().clone();
            if let Some(observer) = observer {
                observer();
            }
        }
        self.inner.generation.fetch_add(1, Ordering::SeqCst);
        Ok(recovered)
    }

    /// Calls whose durable start is still being persisted. They own their call
    /// id before a token exists, so recovery reports them as pending instead of
    /// advancing past a call it could not see.
    fn pending_start_calls(&self) -> Vec<String> {
        let mut starting: Vec<String> = self.inner.preparing_calls.lock().iter().cloned().collect();
        starting.sort();
        starting.dedup();
        starting
    }

    /// Calls the last [`Self::recover_open_tokens`] attempt left alone because
    /// a later publisher was still extending their ledger, or because their
    /// durable start had not inserted a token yet. The owner observes this as
    /// pending work and retries instead of reporting the call settled.
    pub fn pending_recovery_calls(&self) -> Vec<String> {
        let mut pending = self.inner.recovery_pending.lock().clone();
        pending.sort();
        pending
    }

    /// Test-only observation at the entry of the call-wide terminal decision.
    /// A test can park here, publish a later effect, and prove the single
    /// decision either takes that publication into its snapshot or refuses the
    /// now-stale receipt.
    #[cfg(any(test, feature = "workspace-io-fault"))]
    pub fn inject_settle_snapshot_observer_for_test(&self, observer: Arc<dyn Fn() + Send + Sync>) {
        *self.inner.settle_snapshot_observer.lock() = Some(observer);
    }

    /// Test-only observation between a later effect's active-call validation
    /// and its final in-flight publisher count on the fence.
    #[cfg(any(test, feature = "workspace-io-fault"))]
    pub fn inject_admission_recheck_observer_for_test(
        &self,
        observer: Arc<dyn Fn() + Send + Sync>,
    ) {
        *self.inner.admission_recheck_observer.lock() = Some(observer);
    }

    /// Test-only observation after recovery released its per-call claims and
    /// before it advances the generation.
    #[cfg(any(test, feature = "workspace-io-fault"))]
    pub fn inject_recovery_pre_generation_observer_for_test(
        &self,
        observer: Arc<dyn Fn() + Send + Sync>,
    ) {
        *self.inner.recovery_pre_generation_observer.lock() = Some(observer);
    }

    /// Test-only observation at the entry of a recovery attempt, before any
    /// token state is read.
    #[cfg(any(test, feature = "workspace-io-fault"))]
    pub fn inject_recovery_entry_observer_for_test(&self, observer: Arc<dyn Fn() + Send + Sync>) {
        *self.inner.recovery_entry_observer.lock() = Some(observer);
    }

    /// Test-only observation of a settlement commit while it holds the
    /// publication fence, after the ledger validation and before the token
    /// closure. A test can park here and prove admission is refused atomically.
    #[cfg(any(test, feature = "workspace-io-fault"))]
    pub fn inject_settle_commit_observer_for_test(&self, observer: Arc<dyn Fn() + Send + Sync>) {
        *self.inner.settle_commit_observer.lock() = Some(observer);
    }

    /// Test-only observation after the settlement transitioned its token to
    /// `Committed` and released every lock, but before the durable result
    /// write. A test can accept a stop here and prove the publication gate
    /// refuses the late result instead of persisting it. The callback runs
    /// outside every lifecycle lock.
    #[cfg(any(test, feature = "workspace-io-fault"))]
    pub fn inject_settle_prepublish_observer_for_test(
        &self,
        observer: Arc<dyn Fn() + Send + Sync>,
    ) {
        *self.inner.settle_prepublish_observer.lock() = Some(observer);
    }

    /// Test-only observation of the unpublished-arm decision. The fence is
    /// still held here, so a publisher that copied it cannot acquire it until
    /// the token is already interrupted.
    #[cfg(any(test, feature = "workspace-io-fault"))]
    pub fn inject_settle_unpublished_observer_for_test(
        &self,
        observer: Arc<dyn Fn() + Send + Sync>,
    ) {
        *self.inner.settle_unpublished_observer.lock() = Some(observer);
    }

    /// Test-only observation after a publisher copied its fence and before it
    /// locks it.
    #[cfg(any(test, feature = "workspace-io-fault"))]
    pub fn inject_publisher_copy_observer_for_test(&self, observer: Arc<dyn Fn() + Send + Sync>) {
        *self.inner.publisher_copy_observer.lock() = Some(observer);
    }

    /// Observe the next delegated watcher seeing a stop, without letting it
    /// record cancellation on the fence. The worker aborts the parked watcher.
    #[cfg(all(target_os = "linux", feature = "workspace-io-fault"))]
    pub fn arm_delegated_cancel_gate_for_test(&self) -> tokio::sync::oneshot::Receiver<()> {
        let (seen, receiver) = tokio::sync::oneshot::channel();
        assert!(
            self.inner
                .delegated_cancel_gate
                .lock()
                .replace(seen)
                .is_none()
        );
        receiver
    }

    #[cfg(all(target_os = "linux", feature = "workspace-io-fault"))]
    pub(crate) async fn park_delegated_cancellation_for_test(&self) {
        let gate = self.inner.delegated_cancel_gate.lock().take();
        if let Some(seen) = gate
            && seen.send(()).is_ok()
        {
            std::future::pending::<()>().await;
        }
    }

    /// Test-only observation at the entry of a retention-mode guest commit,
    /// before the token state is read. A test can hold a publisher permit on
    /// the exact token while the guest reaches `tool_commit`.
    #[cfg(any(test, feature = "workspace-io-fault"))]
    pub fn inject_commit_attempt_observer_for_test(
        &self,
        observer: Arc<dyn Fn(&str) + Send + Sync>,
    ) {
        *self.inner.commit_attempt_observer.lock() = Some(observer);
    }

    /// Test-only observation immediately after a retention-mode guest commit
    /// is decided and before the guest receives its envelope.
    #[cfg(any(test, feature = "workspace-io-fault"))]
    pub fn inject_commit_decision_observer_for_test(
        &self,
        observer: Arc<dyn Fn(&str) + Send + Sync>,
    ) {
        *self.inner.commit_decision_observer.lock() = Some(observer);
    }

    /// Explicit RAII abort of one open token.
    ///
    /// This is the managed/pinned call's abort primitive, not a cancellation
    /// or settlement signal. In the default/base mode every open token is
    /// interrupted and its resources are released, exactly as before. Only the
    /// MCP retention mode keeps an already published or publishing token open
    /// for the owner's canonical settlement; recovery and publication also
    /// observe the exclusive recovery claim so an abort can never race them.
    fn interrupt_token(&self, token: &str) -> Result<(), LifecycleError> {
        let mut states = self.inner.token_states.lock();
        let (call_id, fence) = match states.get(token) {
            Some(TokenState::Open { claims, fence, .. }) => {
                (claims.call_id.clone(), Arc::clone(fence))
            }
            // A terminal write already owns this token; an abort cannot undo
            // or interrupt the decision in progress.
            Some(TokenState::PendingWrite(_)) => return Ok(()),
            Some(TokenState::Interrupted { .. } | TokenState::Committed { .. }) => return Ok(()),
            None => return Err(LifecycleError::TokenUnknown),
        };
        // Serialize the phase decision with the publication fence. A
        // retention-mode effect that already crossed (or is crossing) the
        // fence keeps its right to settle.
        let mut fence_state = fence.lock();
        if self.retains_published_tokens() && fence_state.phase != PublicationPhase::Unpublished {
            return Ok(());
        }
        fence_state.closed = true;
        drop(fence_state);
        let Some(TokenState::Open {
            claims,
            resources,
            fence,
        }) = states.remove(token)
        else {
            return Ok(());
        };
        // The abort is a real terminal write: it takes the same pending state
        // as a call-wide decision instead of marking the token terminal before
        // durable I/O. A concurrent settler therefore observes retained
        // ownership (never a premature NoOp), and a failed abort reopens the
        // token with its resources so the lease owner still owes the retry.
        let owner = PendingTerminalWrite::new(
            self,
            vec![(
                token.to_string(),
                PendingTerminal {
                    call_id: call_id.clone(),
                    retry: None,
                    claims,
                    resources,
                    fence,
                    published: false,
                },
            )],
        );
        owner.install(&mut states);
        drop(states);
        match self.inner.durable.interrupt(&call_id) {
            Ok(()) => {
                let mut resources = Vec::new();
                for (_, pending) in owner.finish(PendingTerminalState::Interrupted) {
                    resources.extend(pending.resources);
                }
                release_resources(resources);
                Ok(())
            }
            Err(error) => {
                owner.reopen();
                Err(error)
            }
        }
    }
}

/// RAII lease: Drop interrupts an still-open token (panic/unwind cleanup).
pub struct ExecutionLease {
    lifecycle: CapabilityLifecycle,
    token: String,
    closed: bool,
}

impl ExecutionLease {
    pub fn token(&self) -> &str {
        &self.token
    }

    /// Disarm the lease after a successful commit so Drop does not interrupt.
    pub fn disarm(&mut self) {
        self.closed = true;
    }
}

impl Drop for ExecutionLease {
    fn drop(&mut self) {
        if !self.closed {
            self.closed = true;
            let _ = self.lifecycle.interrupt_token(&self.token);
        }
    }
}

fn json_size(value: &Value) -> usize {
    serde_json::to_vec(value)
        .map(|bytes| bytes.len())
        .unwrap_or(usize::MAX)
}

fn recovery_failure_result(
    code: &str,
    message: &str,
    data: Value,
    output_budget: usize,
) -> ToolResult {
    ToolResult::failure_with(code, message, "", data, false).compact_to_bytes(output_budget)
}

fn should_rollback_unpublished(error: &LifecycleError) -> bool {
    matches!(
        error,
        LifecycleError::Cancelled
            | LifecycleError::DeadlineElapsed
            | LifecycleError::ResultTooLarge
            | LifecycleError::ResultCommitFailed(_)
    )
}

pub(crate) fn validate_canonical_result(result: &Value) -> Result<(), LifecycleError> {
    let object = result
        .as_object()
        .ok_or_else(|| LifecycleError::InvalidMetadata("tool result must be a map".to_string()))?;
    let ok = match object.get("ok") {
        Some(Value::Bool(ok)) => *ok,
        Some(_) => {
            return Err(LifecycleError::InvalidMetadata(
                "`ok` must be a boolean".to_string(),
            ));
        }
        None => {
            return Err(LifecycleError::InvalidMetadata(
                "`ok` is required".to_string(),
            ));
        }
    };
    if ok {
        match object.get("content") {
            Some(Value::String(_)) => {}
            _ => {
                return Err(LifecycleError::InvalidMetadata(
                    "success result requires string `content`".to_string(),
                ));
            }
        }
        // A success carrying a typed error is contradictory. Normalizing it
        // (either dropping the error or keeping a success with an error) would
        // persist a payload that a strict typed replay cannot round-trip as it
        // was accepted, so reject the raw shape instead.
        if object.get("error").is_some_and(|error| !error.is_null()) {
            return Err(LifecycleError::InvalidMetadata(
                "success result must not carry an `error`".to_string(),
            ));
        }
    } else {
        let error = object.get("error").and_then(Value::as_object);
        match error.and_then(|error| error.get("code")) {
            Some(Value::String(code)) if !code.is_empty() => {}
            _ => {
                return Err(LifecycleError::InvalidMetadata(
                    "failure result requires string `error.code`".to_string(),
                ));
            }
        }
        if let Some(error) = error
            && let Some(message) = error.get("message")
            && !message.is_string()
        {
            return Err(LifecycleError::InvalidMetadata(
                "`error.message` must be a string".to_string(),
            ));
        }
        if let Some(content) = object.get("content")
            && !content.is_string()
        {
            return Err(LifecycleError::InvalidMetadata(
                "failure `content` must be a string".to_string(),
            ));
        }
    }
    validate_optional_result_fields(object)
}

fn validate_optional_result_fields(
    object: &serde_json::Map<String, Value>,
) -> Result<(), LifecycleError> {
    if let Some(truncated) = object.get("truncated")
        && !truncated.is_boolean()
    {
        return Err(LifecycleError::InvalidMetadata(
            "`truncated` must be a boolean".to_string(),
        ));
    }
    if let Some(data) = object.get("data")
        && !data.is_object()
    {
        return Err(LifecycleError::InvalidMetadata(
            "`data` must be a map".to_string(),
        ));
    }
    if let Some(artifacts) = object.get("artifacts") {
        let Some(items) = artifacts.as_array() else {
            return Err(LifecycleError::InvalidMetadata(
                "`artifacts` must be an array of strings".to_string(),
            ));
        };
        if items.iter().any(|item| !item.is_string()) {
            return Err(LifecycleError::InvalidMetadata(
                "`artifacts` must be an array of strings".to_string(),
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "lifecycle_settlement_tests.rs"]
mod lifecycle_settlement_tests;
