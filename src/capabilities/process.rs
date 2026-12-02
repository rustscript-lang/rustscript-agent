//! Run-scoped bounded process primitives.
//!
//! Handles are opaque and isolated by owner/run/generation. Capability code
//! does not embed terminal or process public-tool dispatch policy.

use std::{
    collections::{HashMap, VecDeque},
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        mpsc::{self, RecvTimeoutError},
    },
    thread,
    time::{Duration, Instant},
};

use crate::capabilities::vm_io::{
    BoundedProcess, BoundedProcessError, BoundedProcessHandle, BoundedProcessRequest,
    CancellationToken as ProcessCancel, ConfinedFsLimits, ConfinedFsRoot, LogSnapshot,
    MAX_COMPONENT_BYTES, MAX_ENUM_ENTRIES, MAX_READ_BYTES, MAX_WRITE_BYTES, ProcessStatus,
};

use super::{
    lifecycle::{CapabilityLifecycle, NativeEffectRecord, NativeProcessState, TokenOwnedResource},
    types::{CapabilityError, CapabilityOwner, CapabilityRisk, TokenClaims},
};

const ALLOWED_ENV: &[&str] = &["PATH", "HOME", "LANG", "TZ", "USER", "TERM"];
const WAIT_POLL_SLICE: Duration = Duration::from_millis(5);
const WRITE_POLL_SLICE: Duration = Duration::from_millis(5);
const WRITE_CLEANUP_TIMEOUT: Duration = Duration::from_secs(2);

type ProcessOpHook = Arc<dyn Fn() + Send + Sync>;

/// Per-spawn resource ceilings. Host values are admitted ceilings; caller
/// arguments may only reduce them.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProcessLimits {
    pub timeout_ms: u64,
    pub stdout_limit: usize,
    pub stderr_limit: usize,
    pub total_limit: usize,
    pub stdin_limit: usize,
    pub log_limit: usize,
    /// Foreground spawns wait for the initial stdin payload, then close.
    /// Background spawns keep native `with_stdin` semantics (stdin stays open).
    pub close_after_initial: bool,
}

impl Default for ProcessLimits {
    fn default() -> Self {
        Self {
            timeout_ms: 30_000,
            stdout_limit: 64 * 1024,
            stderr_limit: 64 * 1024,
            total_limit: 64 * 1024,
            stdin_limit: 64 * 1024,
            log_limit: 64 * 1024,
            close_after_initial: false,
        }
    }
}

/// Retained process-record and cleanup bounds.
///
/// These extend the per-spawn [`ProcessLimits`] with the table-wide admission
/// and teardown ceilings that the terminal/process tools already configure via
/// `ProcessToolConfig`. Legacy constructors default to no table cap.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProcessTableLimits {
    /// Maximum retained process records in one table.
    pub max_processes: usize,
    /// Maximum retained records for one owner key.
    pub max_processes_per_owner: usize,
    /// One shared deadline for shutdown/drop cleanup.
    pub cleanup_timeout: Duration,
}

impl Default for ProcessTableLimits {
    fn default() -> Self {
        Self {
            max_processes: usize::MAX,
            max_processes_per_owner: usize::MAX,
            cleanup_timeout: Duration::from_secs(2),
        }
    }
}

impl ProcessTableLimits {
    pub fn new(
        max_processes: usize,
        max_processes_per_owner: usize,
        cleanup_timeout: Duration,
    ) -> Result<Self, CapabilityError> {
        if max_processes == 0
            || max_processes_per_owner == 0
            || max_processes_per_owner > max_processes
            || cleanup_timeout.is_zero()
        {
            return Err(CapabilityError::new(
                "invalid_configuration",
                "process table limits must be positive and per-owner must not exceed the table cap",
            ));
        }
        Ok(Self {
            max_processes,
            max_processes_per_owner,
            cleanup_timeout,
        })
    }
}

/// Opaque handle returned by spawn.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProcessSpawn {
    pub handle: String,
    pub pid: u32,
}

/// Result of one bounded, proof-carrying process-table teardown.
///
/// `Clean` is reported only when every owned child was confirmed terminal,
/// reaped, drain-joined and its stdin worker joined under the caller's single
/// absolute cutoff. `TimedOut`/`Failed` retain ownership for a retry; they are
/// never a false Clean.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ProcessCleanupProof {
    Clean,
    TimedOut { retained: usize },
    Failed { retained: usize, code: String },
}

impl ProcessCleanupProof {
    pub fn is_clean(&self) -> bool {
        matches!(self, Self::Clean)
    }

    pub fn retained(&self) -> usize {
        match self {
            Self::Clean => 0,
            Self::TimedOut { retained } | Self::Failed { retained, .. } => *retained,
        }
    }
}

/// Result of one bounded managed reaping pass.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ManagedReapProof {
    /// Not all handles were proven within the cutoff; nothing was invalidated.
    Pending,
    /// A reap/drain/worker failure occurred; owner handles stay reachable.
    Failed,
    /// Every child is terminal, reaped, drained and stdin workers are zero.
    Quiescent,
}

/// Cursor metadata for one captured stream.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProcessLogCursor {
    pub offset: u64,
    pub next_offset: u64,
    pub truncated: bool,
    pub gap: bool,
    pub eof: bool,
}

/// Bounded process snapshot used by poll/wait/log.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProcessSnapshot {
    pub handle: String,
    pub running: bool,
    pub exit_code: Option<i32>,
    pub signal: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub stdout_bytes: Vec<u8>,
    pub stderr_bytes: Vec<u8>,
    pub truncated: bool,
    pub stdout_cursor: ProcessLogCursor,
    pub stderr_cursor: ProcessLogCursor,
    pub signaled: bool,
    pub unknown: bool,
    pub deadline_elapsed: bool,
    pub cancelled: bool,
}

struct OwnedProcess {
    spawn_call: String,
    owner_key: String,
    generation: u64,
    handle: BoundedProcessHandle,
    cancel: ProcessCancel,
    /// True for records whose public receipt exposes a process handle. Such
    /// records stay addressable until the bounded table cleanup; foreground
    /// records whose receipt exposes no handle are retired at their final
    /// terminal snapshot.
    background: bool,
}

/// Atomic capacity accounting for one process table.
///
/// Reservations consume capacity before the OS spawn and are converted to a
/// record exactly once on success. A losing concurrent spawn therefore never
/// executes a child, and every failure/cancel path releases its reservation
/// through RAII.
#[derive(Default)]
struct ProcessTable {
    records: HashMap<String, OwnedProcess>,
    reservations: HashMap<String, String>,
}

impl ProcessTable {
    fn owner_record_count(&self, owner_key: &str) -> usize {
        self.records
            .values()
            .filter(|process| process.owner_key == owner_key)
            .count()
            + self
                .reservations
                .values()
                .filter(|owner| owner.as_str() == owner_key)
                .count()
    }

    fn capacity_exhausted(&self, limits: ProcessTableLimits, owner_key: &str) -> bool {
        self.records.len() + self.reservations.len() >= limits.max_processes
            || self.owner_record_count(owner_key) >= limits.max_processes_per_owner
    }
}

/// Reserved table capacity. Exactly one success may convert it into a record;
/// every other exit removes the placeholder.
struct SpawnReservation<'a> {
    capability: &'a ProcessCapability,
    id: Option<String>,
}

struct SpawnConversion {
    id: String,
    closing: bool,
}

impl SpawnReservation<'_> {
    /// Converts the reservation into the exact record once.
    ///
    /// The record insert and the reservation removal share one table lock, so
    /// a concurrent cleanup always observes at least one owned entry: it can
    /// never see an empty table between the reservation and the child record.
    /// When the table is closing the record is still inserted (the cleanup
    /// loop owns it from then on), but its ID is for internal ownership only:
    /// the caller must refuse the spawn and terminate the child promptly.
    /// The record receives its own cleanup grace measured from conversion,
    /// bounded by any teardown cutoff that is still live. An elapsed cutoff
    /// from teardown that waited for this spawn does not shorten that grace.
    fn convert(mut self, record: OwnedProcess) -> SpawnConversion {
        let id = self.id.take().expect("reservation converted once");
        let now = Instant::now();
        let conversion_cutoff = now
            .checked_add(self.capability.inner.table_limits.cleanup_timeout)
            .unwrap_or(now);
        let closing_cutoff = self
            .capability
            .cleanup_cutoff()
            .filter(|stored| *stored > now)
            .map_or(conversion_cutoff, |stored| stored.min(conversion_cutoff));
        let mut table = self
            .capability
            .inner
            .table
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let closing = self.capability.is_closing();
        if closing {
            record.handle.note_cleanup_cutoff(closing_cutoff);
        }
        table.records.insert(id.clone(), record);
        table.reservations.remove(&id);
        SpawnConversion { id, closing }
    }
}

impl Drop for SpawnReservation<'_> {
    fn drop(&mut self) {
        let Some(id) = self.id.take() else {
            return;
        };
        self.capability
            .inner
            .table
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .reservations
            .remove(&id);
    }
}

struct ProcessReaper {
    inner: Weak<ProcessInner>,
    id: String,
    generation: u64,
    handle: BoundedProcessHandle,
    cancel: ProcessCancel,
    released: AtomicBool,
}

impl ProcessReaper {
    fn shutdown_and_forget(&self) {
        if self.released.swap(true, Ordering::SeqCst) {
            return;
        }
        self.cancel.cancel();
        if let Some(inner) = self.inner.upgrade() {
            // A closing table has already performed (or is retaining) its own
            // bounded cleanup proof. A token-resource release must not remove
            // a record whose reap was never proven, or the cleanup result
            // would be silently upgraded to Clean by an emptied table.
            if !inner.closing.load(Ordering::SeqCst) {
                let cutoff = Instant::now()
                    .checked_add(inner.table_limits.cleanup_timeout)
                    .unwrap_or_else(Instant::now);
                if matches!(self.handle.shutdown_within(cutoff), Ok(Some(_))) {
                    let mut table = inner
                        .table
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    let matches_generation = table
                        .records
                        .get(&self.id)
                        .is_some_and(|owned| owned.generation == self.generation);
                    if matches_generation {
                        table.records.remove(&self.id);
                    }
                }
                return;
            }
        }
        let _ = self.handle.shutdown_within(
            // A closing table fixes one absolute cutoff before it acquires its
            // teardown mutex. That cutoff is stored on the table and on every
            // retained handle; a release racing the shutdown therefore never
            // starts a fresh ordinary grace.
            self.handle
                .cleanup_cutoff()
                .or_else(|| {
                    self.inner
                        .upgrade()
                        .and_then(|inner| inner.cleanup_cutoff())
                })
                .unwrap_or_else(|| {
                    Instant::now()
                        .checked_add(self.inner.upgrade().map_or(WRITE_CLEANUP_TIMEOUT, |inner| {
                            inner.table_limits.cleanup_timeout
                        }))
                        .unwrap_or_else(Instant::now)
                }),
        );
    }
}

impl TokenOwnedResource for ProcessReaper {
    fn release(&self) {
        self.shutdown_and_forget();
    }

    fn rollback_unpublished_side_effects(&self) {
        self.shutdown_and_forget();
    }
}

#[derive(Default)]
struct CallProcessLedger {
    attempts: usize,
    handles: Vec<(String, BoundedProcessHandle)>,
    settled: bool,
    /// A live background child was handed to the run registry instead of being
    /// reaped with this call's token.
    transferred: bool,
    /// Per-call close fence: the call's own writer obligation is settled, so no
    /// further native operation may be admitted through its facade. The run
    /// registry stays open for later same-run calls.
    closed: bool,
}

struct ProcessInner {
    lifecycle: CapabilityLifecycle,
    owner: CapabilityOwner,
    host_limits: ProcessLimits,
    table_limits: ProcessTableLimits,
    root: ConfinedFsRoot,
    workspace: Option<Arc<crate::auth::host::workspace::WorkspaceGrant>>,
    table: Mutex<ProcessTable>,
    closing: AtomicBool,
    generation: AtomicU64,
    /// Actual OS spawn attempts for this run, cumulative across calls and never
    /// refunded: an attempt that failed after the syscall still counts.
    spawn_attempts: AtomicUsize,
    /// Test-only count of real kill signals, so a repeated kill can prove it
    /// sent none.
    #[cfg(test)]
    kill_signals: AtomicUsize,
    /// Test-only one-shot: the next managed cleanup reap proof is withheld.
    #[cfg(test)]
    reject_reap_proof: AtomicBool,
    after_running_poll_hook: Mutex<Option<ProcessOpHook>>,
    write_blocked_hook: Mutex<Option<ProcessOpHook>>,
    before_write_cycle_hook: Mutex<Option<ProcessOpHook>>,
    before_os_spawn_hook: Mutex<Option<ProcessOpHook>>,
    /// Fires inside the per-call publication fence immediately before the OS
    /// spawn. A cancellation requested while it blocks loses to the already
    /// started publication.
    before_publication_hook: Mutex<Option<ProcessOpHook>>,
    /// Fires when a completed OS spawn converts its reservation into the
    /// table after the table began closing. The record is already visible at
    /// this point; the hook only lets a test hold that transition open.
    after_closing_conversion_hook: Mutex<Option<ProcessOpHook>>,
    /// Persistent observation point immediately before the OS spawn syscall.
    os_spawn_observer: Mutex<Option<ProcessOpHook>>,
    after_os_spawn_hook: Mutex<Option<ProcessOpHook>>,
    stdin_workers: AtomicUsize,
    /// Test-only deterministic withholding of the reap proof so a short cleanup
    /// cutoff can be exercised without a permissive wall-clock window.
    cleanup_proof_withheld: AtomicBool,
    /// Test-only: every subsequent spawn keeps its tree-cleanup proof pending
    /// after the real kill, so one absolute cutoff can be measured through the
    /// teardown and the destructor.
    stall_tree_cleanup: AtomicBool,
    /// Linux-only: spawn through the pre-exec gate. Set once during packaged
    /// server construction, before the capability is shared.
    exec_gate: AtomicBool,
    /// Test-only observation point for an ordinary drain join already in
    /// progress on an owned handle.
    drain_join_observer: Mutex<Option<ProcessOpHook>>,
    /// The single absolute cutoff used by the last/bounded teardown. Drop uses
    /// this same instant instead of starting a fresh ordinary reap grace.
    final_cutoff: Mutex<Option<Instant>>,
    /// Observation of the cutoff each stdin worker actually waited against.
    /// Kept by handle id after the table record is proven and removed so a
    /// teardown assertion can inspect the worker, not only the table clock.
    /// The retention is bounded: production must not accumulate one entry per
    /// handle it ever observed.
    stdin_close_cutoffs: Mutex<StdinCloseObservations>,
}

impl ProcessInner {
    fn cleanup_cutoff(&self) -> Option<Instant> {
        *self
            .final_cutoff
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

/// Bounded observation record for stdin-worker cutoffs.
///
/// The per-handle observation exists for teardown assertions, but it outlives
/// the table record. Keeping one entry per handle ever spawned would grow
/// without bound in a long-lived production process, so only the newest
/// [`MAX_STDIN_CLOSE_OBSERVATIONS`] handles are retained.
const MAX_STDIN_CLOSE_OBSERVATIONS: usize = 64;

#[derive(Default)]
struct StdinCloseObservations {
    order: VecDeque<String>,
    cutoffs: HashMap<String, Instant>,
}

impl StdinCloseObservations {
    fn record(&mut self, handle: String, cutoff: Instant) {
        if !self.cutoffs.contains_key(&handle) {
            while self.order.len() >= MAX_STDIN_CLOSE_OBSERVATIONS {
                let Some(oldest) = self.order.pop_front() else {
                    break;
                };
                self.cutoffs.remove(&oldest);
            }
            self.order.push_back(handle.clone());
        }
        self.cutoffs.insert(handle, cutoff);
    }

    fn get(&self, handle: &str) -> Option<Instant> {
        self.cutoffs.get(handle).copied()
    }
}

impl Drop for ProcessInner {
    fn drop(&mut self) {
        let stored = *self
            .final_cutoff
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let cutoff = stored.unwrap_or_else(|| {
            Instant::now()
                .checked_add(self.table_limits.cleanup_timeout)
                .unwrap_or_else(Instant::now)
        });
        let records: Vec<OwnedProcess> = {
            let mut table = self
                .table
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            table.reservations.clear();
            table.records.drain().map(|(_, process)| process).collect()
        };
        for owned in records {
            owned.cancel.cancel();
            let _ = owned.handle.shutdown_within(cutoff);
        }
    }
}

/// Bounded process table bound to one lifecycle owner.
#[derive(Clone)]
pub struct ProcessCapability {
    inner: Arc<ProcessInner>,
    /// The immutable Native call this facade belongs to. A facade never adopts
    /// another call's sealed policy, handles or closing state.
    call: Option<Weak<crate::effects::broker::ManagedCallContext>>,
    ledger: Arc<Mutex<CallProcessLedger>>,
}

impl ProcessCapability {
    /// Constructs an empty run-scoped process table with admitted host ceilings.
    pub fn new(
        lifecycle: CapabilityLifecycle,
        owner: CapabilityOwner,
        host_limits: ProcessLimits,
    ) -> Result<Self, CapabilityError> {
        if host_limits.timeout_ms == 0
            || host_limits.stdout_limit == 0
            || host_limits.stderr_limit == 0
            || host_limits.total_limit == 0
            || host_limits.stdin_limit == 0
            || host_limits.log_limit == 0
        {
            return Err(CapabilityError::new(
                "invalid_configuration",
                "process limits must be positive",
            ));
        }
        let root = ConfinedFsRoot::with_limits(
            lifecycle.workspace(),
            ConfinedFsLimits {
                max_read_bytes: MAX_READ_BYTES,
                max_write_bytes: MAX_WRITE_BYTES,
                max_entries: MAX_ENUM_ENTRIES,
                max_entry_name_bytes: MAX_COMPONENT_BYTES,
                max_temp_attempts: 32,
            },
        )
        .map_err(|error| CapabilityError::new("path_denied", error.to_string()))?;
        Ok(Self {
            inner: Arc::new(ProcessInner {
                lifecycle,
                owner,
                host_limits,
                table_limits: ProcessTableLimits::default(),
                root,
                workspace: None,
                table: Mutex::new(ProcessTable::default()),
                closing: AtomicBool::new(false),
                generation: AtomicU64::new(1),
                spawn_attempts: AtomicUsize::new(0),
                #[cfg(test)]
                kill_signals: AtomicUsize::new(0),
                #[cfg(test)]
                reject_reap_proof: AtomicBool::new(false),
                after_running_poll_hook: Mutex::new(None),
                write_blocked_hook: Mutex::new(None),
                before_write_cycle_hook: Mutex::new(None),
                before_os_spawn_hook: Mutex::new(None),
                before_publication_hook: Mutex::new(None),
                after_closing_conversion_hook: Mutex::new(None),
                os_spawn_observer: Mutex::new(None),
                after_os_spawn_hook: Mutex::new(None),
                stdin_workers: AtomicUsize::new(0),
                cleanup_proof_withheld: AtomicBool::new(false),
                stall_tree_cleanup: AtomicBool::new(false),
                exec_gate: AtomicBool::new(false),
                drain_join_observer: Mutex::new(None),
                final_cutoff: Mutex::new(None),
                stdin_close_cutoffs: Mutex::new(StdinCloseObservations::default()),
            }),
            call: None,
            ledger: Arc::new(Mutex::new(CallProcessLedger::default())),
        })
    }

    /// Constructs a run-scoped process table with retained-record and shared
    /// cleanup bounds derived from the validated process-tool configuration.
    pub fn new_with_table_limits(
        lifecycle: CapabilityLifecycle,
        owner: CapabilityOwner,
        host_limits: ProcessLimits,
        table_limits: ProcessTableLimits,
    ) -> Result<Self, CapabilityError> {
        if table_limits.max_processes == 0
            || table_limits.max_processes_per_owner == 0
            || table_limits.max_processes_per_owner > table_limits.max_processes
            || table_limits.cleanup_timeout.is_zero()
        {
            return Err(CapabilityError::new(
                "invalid_configuration",
                "process table limits must be positive and per-owner must not exceed the table cap",
            ));
        }
        let mut capability = Self::new(lifecycle, owner, host_limits)?;
        let inner = Arc::get_mut(&mut capability.inner).ok_or_else(|| {
            CapabilityError::new(
                "invalid_configuration",
                "new process capability unexpectedly shared",
            )
        })?;
        inner.table_limits = table_limits;
        Ok(capability)
    }

    /// Constructs a run-scoped process table from one already-admitted
    /// retained workspace root. The root is adopted, never reopened from the
    /// lifecycle workspace pathname, so a concurrent pathname replacement
    /// cannot give filesystem and process capabilities different identities.
    pub(crate) fn new_with_table_limits_and_root(
        lifecycle: CapabilityLifecycle,
        owner: CapabilityOwner,
        host_limits: ProcessLimits,
        table_limits: ProcessTableLimits,
        root: &Arc<ConfinedFsRoot>,
    ) -> Result<Self, CapabilityError> {
        if host_limits.timeout_ms == 0
            || host_limits.stdout_limit == 0
            || host_limits.stderr_limit == 0
            || host_limits.total_limit == 0
            || host_limits.stdin_limit == 0
            || host_limits.log_limit == 0
        {
            return Err(CapabilityError::new(
                "invalid_configuration",
                "process limits must be positive",
            ));
        }
        if table_limits.max_processes == 0
            || table_limits.max_processes_per_owner == 0
            || table_limits.max_processes_per_owner > table_limits.max_processes
            || table_limits.cleanup_timeout.is_zero()
        {
            return Err(CapabilityError::new(
                "invalid_configuration",
                "process table limits must be positive and per-owner must not exceed the table cap",
            ));
        }
        let root = root
            .adopt(root.limits())
            .map_err(|error| CapabilityError::new("workspace_denied", error.to_string()))?;
        Ok(Self {
            inner: Arc::new(ProcessInner {
                lifecycle,
                owner,
                host_limits,
                table_limits,
                root,
                workspace: None,
                table: Mutex::new(ProcessTable::default()),
                closing: AtomicBool::new(false),
                generation: AtomicU64::new(1),
                spawn_attempts: AtomicUsize::new(0),
                #[cfg(test)]
                kill_signals: AtomicUsize::new(0),
                #[cfg(test)]
                reject_reap_proof: AtomicBool::new(false),
                after_running_poll_hook: Mutex::new(None),
                write_blocked_hook: Mutex::new(None),
                before_write_cycle_hook: Mutex::new(None),
                before_os_spawn_hook: Mutex::new(None),
                before_publication_hook: Mutex::new(None),
                after_closing_conversion_hook: Mutex::new(None),
                os_spawn_observer: Mutex::new(None),
                after_os_spawn_hook: Mutex::new(None),
                stdin_workers: AtomicUsize::new(0),
                cleanup_proof_withheld: AtomicBool::new(false),
                stall_tree_cleanup: AtomicBool::new(false),
                exec_gate: AtomicBool::new(false),
                drain_join_observer: Mutex::new(None),
                final_cutoff: Mutex::new(None),
                stdin_close_cutoffs: Mutex::new(StdinCloseObservations::default()),
            }),
            call: None,
            ledger: Arc::new(Mutex::new(CallProcessLedger::default())),
        })
    }

    /// Enables the Linux pre-exec gate for every spawn this capability makes.
    ///
    /// Used only by the packaged `tools serve` server, whose hard exit cannot
    /// join a worker parked between the OS spawn and the pid record. It is a
    /// no-op on non-Linux builds, and managed/agent callers never enable it.
    #[doc(hidden)]
    pub fn enable_exec_gate(&self) {
        self.inner.exec_gate.store(true, Ordering::Relaxed);
    }

    pub(crate) fn new_adopted(
        lifecycle: CapabilityLifecycle,
        owner: CapabilityOwner,
        host_limits: ProcessLimits,
        workspace: Arc<crate::auth::host::workspace::WorkspaceGrant>,
    ) -> Result<Self, CapabilityError> {
        if host_limits.timeout_ms == 0
            || host_limits.stdout_limit == 0
            || host_limits.stderr_limit == 0
            || host_limits.total_limit == 0
            || host_limits.stdin_limit == 0
            || host_limits.log_limit == 0
        {
            return Err(CapabilityError::new(
                "invalid_configuration",
                "process limits must be positive",
            ));
        }
        workspace
            .check()
            .map_err(|_| CapabilityError::new("workspace_denied", "workspace is unavailable"))?;
        let root = workspace
            .held()
            .root()
            .adopt(ConfinedFsLimits {
                max_read_bytes: MAX_READ_BYTES,
                max_write_bytes: MAX_WRITE_BYTES,
                max_entries: MAX_ENUM_ENTRIES,
                max_entry_name_bytes: MAX_COMPONENT_BYTES,
                max_temp_attempts: 32,
            })
            .map_err(|_| CapabilityError::new("workspace_denied", "workspace is unavailable"))?;
        Ok(Self {
            inner: Arc::new(ProcessInner {
                lifecycle,
                owner,
                host_limits,
                table_limits: ProcessTableLimits::default(),
                root,
                workspace: Some(workspace),
                table: Mutex::new(ProcessTable::default()),
                closing: AtomicBool::new(false),
                generation: AtomicU64::new(1),
                spawn_attempts: AtomicUsize::new(0),
                #[cfg(test)]
                kill_signals: AtomicUsize::new(0),
                #[cfg(test)]
                reject_reap_proof: AtomicBool::new(false),
                after_running_poll_hook: Mutex::new(None),
                write_blocked_hook: Mutex::new(None),
                before_write_cycle_hook: Mutex::new(None),
                before_os_spawn_hook: Mutex::new(None),
                before_publication_hook: Mutex::new(None),
                after_closing_conversion_hook: Mutex::new(None),
                os_spawn_observer: Mutex::new(None),
                after_os_spawn_hook: Mutex::new(None),
                stdin_workers: AtomicUsize::new(0),
                cleanup_proof_withheld: AtomicBool::new(false),
                stall_tree_cleanup: AtomicBool::new(false),
                exec_gate: AtomicBool::new(false),
                drain_join_observer: Mutex::new(None),
                final_cutoff: Mutex::new(None),
                stdin_close_cutoffs: Mutex::new(StdinCloseObservations::default()),
            }),
            call: None,
            ledger: Arc::new(Mutex::new(CallProcessLedger::default())),
        })
    }

    pub(crate) fn new_managed(
        lifecycle: CapabilityLifecycle,
        owner: CapabilityOwner,
        limits: ProcessLimits,
        view: Arc<ConfinedFsRoot>,
        workspace: Arc<crate::auth::host::workspace::WorkspaceGrant>,
        managed: std::sync::Weak<crate::effects::broker::ManagedCallContext>,
    ) -> Result<Self, CapabilityError> {
        let mut capability = Self::new_adopted(lifecycle, owner, limits, workspace)?;
        let inner = Arc::get_mut(&mut capability.inner).ok_or_else(|| {
            CapabilityError::new(
                "managed_view_unavailable",
                "new process owner unexpectedly shared",
            )
        })?;
        inner.root = view
            .adopt(view.limits())
            .map_err(|e| CapabilityError::new("managed_view_unavailable", e.to_string()))?;
        capability.call = Some(managed);
        Ok(capability)
    }

    /// A fresh per-call facade over the same run-owned process resources. The
    /// run table, spawn budget, counters and shutdown fence are shared; the
    /// Native authorization context, spawn ledger and close fence are not.
    pub(crate) fn managed_facade(
        &self,
        managed: std::sync::Weak<crate::effects::broker::ManagedCallContext>,
    ) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
            call: Some(managed),
            ledger: Arc::new(Mutex::new(CallProcessLedger::default())),
        }
    }

    /// The immutable Native call bound to this facade, if it is managed.
    pub(crate) fn managed_call(&self) -> Option<Arc<crate::effects::broker::ManagedCallContext>> {
        self.call.as_ref().and_then(|call| call.upgrade())
    }

    #[cfg(test)]
    pub(crate) fn bound_call_id(&self) -> Option<String> {
        self.managed_call()
            .map(|call| call.identity.call_id.clone())
    }

    /// Actual OS spawn attempts charged to this run so far, cumulative across
    /// calls and never refunded.
    pub fn spawn_attempts(&self) -> usize {
        self.inner.spawn_attempts.load(Ordering::SeqCst)
    }

    pub(crate) fn settle_managed_call(
        &self,
        token: &str,
    ) -> Result<crate::effects::ManagedWriterState, CapabilityError> {
        use crate::capabilities::vm_io::ProcessStatus;
        self.inner
            .lifecycle
            .authorize(&self.inner.owner, token, CapabilityRisk::Read)
            .map_err(CapabilityError::from)?;
        let Some(call) = self.managed_call() else {
            return Err(CapabilityError::new(
                "managed_writer_required",
                "managed writer owner required",
            ));
        };
        let _ = &call;
        let (attempts, owned, settled, transferred) = {
            let ledger = self.ledger.lock().unwrap_or_else(|p| p.into_inner());
            (
                ledger.attempts,
                ledger.handles.clone(),
                ledger.settled,
                ledger.transferred,
            )
        };
        if settled {
            return Ok(crate::effects::ManagedWriterState::Settled);
        }
        if transferred {
            // The producing call transferred a live child to the run registry.
            // Its own writer obligation is discharged without reaping, closing
            // or advancing this run's lifecycle generation.
            let mut ledger = self.ledger.lock().unwrap_or_else(|p| p.into_inner());
            ledger.settled = true;
            ledger.closed = true;
            return Ok(crate::effects::ManagedWriterState::Settled);
        }
        // Close this call, never the run: later same-run control calls must
        // still consume the same owned handles.
        {
            let mut ledger = self.ledger.lock().unwrap_or_else(|p| p.into_inner());
            ledger.closed = true;
        }
        if attempts != owned.len() {
            return Err(CapabilityError::new(
                "managed_writer_indeterminate",
                "Native spawn attempt has no positively settled owned handle",
            ));
        }
        for (id, handle) in &owned {
            if !matches!(
                handle.terminal_status(),
                Some(ProcessStatus::Exited { .. } | ProcessStatus::Signaled { .. })
            ) {
                return Err(CapabilityError::new(
                    "managed_writer_indeterminate",
                    "owned child has no known terminal status",
                ));
            }
            #[cfg(feature = "workspace-io-fault")]
            if self.managed_settle_fault(crate::effects::ManagedEffectFault::WriterReap) {
                return Err(CapabilityError::new(
                    "managed_writer_indeterminate",
                    "managed owned child reap: EIO",
                ));
            }
            handle.reap().map_err(map_process_error)?;
            #[cfg(feature = "workspace-io-fault")]
            if self.managed_settle_fault(crate::effects::ManagedEffectFault::WriterDrain) {
                return Err(CapabilityError::new(
                    "managed_writer_indeterminate",
                    "managed owned child drain: EIO",
                ));
            }
            handle.shutdown().map_err(map_process_error)?;
            // Remove only this call's own entries: a sibling call's handle in
            // the shared run table is not this call's to destroy.
            self.inner
                .table
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .records
                .remove(id);
        }
        if self.active_stdin_workers() != 0 {
            return Err(CapabilityError::new(
                "managed_writer_indeterminate",
                "owned stdin workers remain",
            ));
        }
        let retired = {
            let mut ledger = self.ledger.lock().unwrap_or_else(|p| p.into_inner());
            ledger.settled = attempts > 0;
            std::mem::take(&mut ledger.handles)
        };
        drop(retired);
        Ok(if attempts == 0 {
            crate::effects::ManagedWriterState::NoProcess
        } else {
            crate::effects::ManagedWriterState::Settled
        })
    }

    /// Terminal quiescence of the run's owned children without destroying the
    /// table: a publisher needs every child reaped and every stdin worker
    /// finished, while later control calls must still observe the final entry.
    pub(crate) fn run_quiescence(
        &self,
        token: &str,
    ) -> Result<crate::effects::ManagedWriterState, CapabilityError> {
        use crate::capabilities::vm_io::ProcessStatus;
        self.inner
            .lifecycle
            .authorize(&self.inner.owner, token, CapabilityRisk::Read)
            .map_err(CapabilityError::from)?;
        let Some(call) = self.managed_call() else {
            return Err(CapabilityError::new(
                "managed_writer_required",
                "managed writer owner required",
            ));
        };
        let _ = &call;
        if self.is_closing() {
            return Err(closing_error());
        }
        let owned: Vec<OwnedProcess> = self
            .inner
            .table
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .records
            .values()
            .map(|owned| OwnedProcess {
                spawn_call: owned.spawn_call.clone(),
                owner_key: owned.owner_key.clone(),
                generation: owned.generation,
                handle: owned.handle.clone(),
                cancel: owned.cancel.clone(),
                background: owned.background,
            })
            .collect();
        if owned.is_empty() {
            return Ok(crate::effects::ManagedWriterState::NoProcess);
        }
        for process in &owned {
            if !matches!(
                process.handle.terminal_status(),
                Some(ProcessStatus::Exited { .. } | ProcessStatus::Signaled { .. })
            ) {
                return Err(CapabilityError::new(
                    "managed_writer_busy",
                    "a live child still holds the run writer view",
                ));
            }
            process.handle.reap().map_err(map_process_error)?;
        }
        if self.active_stdin_workers() != 0 {
            return Err(CapabilityError::new(
                "managed_writer_indeterminate",
                "owned stdin workers remain",
            ));
        }
        Ok(crate::effects::ManagedWriterState::Settled)
    }

    /// Phase-independent completion proof over the run's existing owned table.
    ///
    /// It only observes: a non-reaping exit observation of each owned root and,
    /// once that root was seen exited, the natural EOF completion of that
    /// handle's exact output drainers (a `DrainFailed` recorded by a real
    /// drainer is propagated and keeps priority, while a drainer that stopped
    /// reading at its own deadline is pending, never completion) plus zero
    /// owned stdin workers. A live child, undrained or abandoned output,
    /// a closing table, an empty table or the caller's remaining deadline are
    /// not proof. It removes no entry, advances no generation, retires no view,
    /// closes no stdin, reaps no exited root and signals no process, so the
    /// retained zombie and group identity stay available to the authorized
    /// cleanup. The caller's original `deadline` bounds every wait and join;
    /// zero remaining time returns `managed_completion_busy` without starting a
    /// fresh cleanup grace.
    pub(crate) fn probe_completion_quiescence(
        &self,
        deadline: Instant,
    ) -> Result<(), CapabilityError> {
        let busy = |message: &str| CapabilityError::new("managed_completion_busy", message);
        if self.is_closing() {
            // Cleanup already began: this table is no longer an observable run
            // writer proof.
            return Err(busy("managed process table is closing"));
        }
        let owned: Vec<BoundedProcessHandle> = self
            .inner
            .table
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .records
            .values()
            .map(|process| process.handle.clone())
            .collect();
        if owned.is_empty() {
            // An empty registry is not a proof of an owned group.
            return Err(busy("no owned process group to prove"));
        }
        for handle in &owned {
            if Instant::now() >= deadline {
                return Err(busy("managed completion deadline elapsed"));
            }
            match handle
                .completion_proof_terminal(deadline)
                .map_err(map_process_error)?
            {
                Some(_terminal) => {}
                None => {
                    return Err(busy("an owned child or its output is still pending"));
                }
            }
        }
        if Instant::now() >= deadline {
            return Err(busy("managed completion deadline elapsed"));
        }
        if self.active_stdin_workers() != 0 {
            return Err(busy("owned stdin workers remain"));
        }
        Ok(())
    }

    #[cfg(feature = "workspace-io-fault")]
    fn managed_settle_fault(&self, fault: crate::effects::ManagedEffectFault) -> bool {
        self.managed_call()
            .and_then(|call| call.binding().ok())
            .is_some_and(|binding| binding.runtime.take_fault(fault))
    }

    /// Spawns argv with a confined workspace cwd.
    pub fn spawn(
        &self,
        token: &str,
        argv: &[String],
        cwd: &str,
        env_names: &[String],
        limits: ProcessLimits,
    ) -> Result<ProcessSpawn, CapabilityError> {
        self.spawn_with(token, argv, cwd, env_names, limits, None)
    }

    /// Spawns argv with optional stdin bytes attached at start.
    pub fn spawn_with(
        &self,
        token: &str,
        argv: &[String],
        cwd: &str,
        env_names: &[String],
        limits: ProcessLimits,
        stdin: Option<&[u8]>,
    ) -> Result<ProcessSpawn, CapabilityError> {
        self.spawn_inner(token, argv, cwd, env_names, limits, stdin, false, false)
    }

    /// Test-only entry point that forces a native setup failure after the OS
    /// spawn succeeded. It exercises the real post-spawn abort path and the
    /// real publication boundary; production callers use [`Self::spawn`].
    #[doc(hidden)]
    pub fn spawn_with_post_spawn_failure_for_test(
        &self,
        token: &str,
        argv: &[String],
        cwd: &str,
        env_names: &[String],
        limits: ProcessLimits,
    ) -> Result<ProcessSpawn, CapabilityError> {
        self.spawn_inner(token, argv, cwd, env_names, limits, None, true, false)
    }

    /// Test-only entry point that forces a real stderr-drainer setup failure
    /// after the OS spawn and the stdout drainer succeeded.
    #[doc(hidden)]
    pub fn spawn_with_stderr_drainer_failure_for_test(
        &self,
        token: &str,
        argv: &[String],
        cwd: &str,
        env_names: &[String],
        limits: ProcessLimits,
    ) -> Result<ProcessSpawn, CapabilityError> {
        self.spawn_inner(token, argv, cwd, env_names, limits, None, false, true)
    }

    #[allow(clippy::too_many_arguments)]
    fn spawn_inner(
        &self,
        token: &str,
        argv: &[String],
        cwd: &str,
        env_names: &[String],
        limits: ProcessLimits,
        stdin: Option<&[u8]>,
        post_spawn_failure: bool,
        stderr_drainer_failure: bool,
    ) -> Result<ProcessSpawn, CapabilityError> {
        let claims = self.authorize(token, CapabilityRisk::Execute)?;
        let _operation = self.enter_managed_operation(
            token,
            crate::effects::authority::ManagedNativeOperation::ProcessSpawn,
        )?;
        let managed_call = self.managed_call();
        let managed_background = managed_call.is_some() && !limits.close_after_initial;
        if managed_background
            && !managed_call
                .as_ref()
                .is_some_and(|call| call.allows_open_process())
        {
            return Err(CapabilityError::new(
                "managed_open_effect_unsupported",
                "managed process must close after initial foreground execution",
            ));
        }
        if self.ledger.lock().unwrap_or_else(|p| p.into_inner()).closed {
            return Err(CapabilityError::new(
                "managed_writer_closed",
                "this call already settled its managed writer obligation",
            ));
        }
        if self.is_closing() {
            return Err(closing_error());
        }
        if argv.is_empty() {
            return Err(CapabilityError::new(
                "invalid_request",
                "argv must not be empty",
            ));
        }
        let limits = self.clamp_limits(limits, &claims);
        if stdin.is_some_and(|stdin| stdin.len() > limits.stdin_limit) {
            return Err(CapabilityError::new(
                "budget_exceeded",
                "stdin exceeds the configured bound",
            ));
        }
        let directory = self
            .inner
            .root
            .open_directory(cwd)
            .map_err(|error| CapabilityError::new("path_denied", error.to_string()))?;
        let cancel = ProcessCancel::new();
        let mut request = BoundedProcessRequest::new(argv.to_vec())
            .with_confined_cwd(directory)
            .with_deadline(claims.deadline)
            .with_timeout(Duration::from_millis(limits.timeout_ms.max(1)))
            .with_output_limits(limits.stdout_limit, limits.stderr_limit, limits.total_limit)
            .with_cancellation_token(cancel.clone());
        if self.inner.exec_gate.load(Ordering::Relaxed) {
            // Packaged hard-exit servers gate the direct child before exec so
            // no tool code can run before the pid is recorded. Legacy managed
            // callers leave this off.
            request = request.with_exec_gate();
        }
        if self.inner.stall_tree_cleanup.load(Ordering::SeqCst) {
            request = request.with_tree_cleanup_stall_for_test();
        }
        for name in env_names {
            if !ALLOWED_ENV.contains(&name.as_str()) {
                return Err(CapabilityError::new(
                    "invalid_request",
                    "environment name is not allowlisted",
                ));
            }
            if let Ok(value) = std::env::var(name) {
                request = request.with_env(name.clone(), value);
            }
        }
        if !limits.close_after_initial
            && let Some(stdin) = stdin
            && !stdin.is_empty()
        {
            request = request.with_stdin(stdin.to_vec());
        }
        if self.is_closing() {
            return Err(closing_error());
        }
        fire_hook(&self.inner.before_os_spawn_hook);
        if self.is_closing() {
            return Err(closing_error());
        }
        // Reserve table and per-owner capacity atomically before the OS spawn.
        // A losing concurrent caller never reaches the syscall, and every
        // failure/cancel path releases the placeholder through RAII.
        let reservation = self.reserve_spawn_slot(&claims.owner.key())?;
        if managed_call.is_some() {
            // The run's spawn budget is cumulative across every call and an
            // attempt is charged before the syscall, never refunded.
            let attempted = self.inner.spawn_attempts.try_update(
                Ordering::SeqCst,
                Ordering::SeqCst,
                |attempts| (attempts < 32).then_some(attempts + 1),
            );
            if attempted.is_err() {
                return Err(CapabilityError::new(
                    "budget_exceeded",
                    "managed owned spawn bound exceeded",
                ));
            }
            self.ledger
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .attempts += 1;
        }
        if post_spawn_failure {
            request = request.with_post_spawn_failure_for_test();
        }
        if stderr_drainer_failure {
            request = request.with_stderr_drainer_failure_for_test();
        }
        // The fence is entered by a one-shot hook that runs inside
        // `BoundedProcess::spawn` after every fallible validation and cwd/env
        // setup, immediately before the OS spawn syscall. A refused fence
        // therefore cannot strand a token whose spawn never became possible.
        let permit_slot: Arc<Mutex<Option<crate::capabilities::PublicationPermit>>> =
            Arc::new(Mutex::new(None));
        let before_slot = Arc::clone(&permit_slot);
        let spawned_slot = Arc::clone(&permit_slot);
        let pid_slot: Arc<Mutex<Option<u32>>> = Arc::new(Mutex::new(None));
        let pid_record_slot = Arc::clone(&pid_slot);
        let lifecycle = self.inner.lifecycle.clone();
        let token_owned = token.to_string();
        let inner = Arc::clone(&self.inner);
        let background = !limits.close_after_initial;
        request = request.with_before_spawn(Arc::new(move || {
            fire_hook(&inner.before_publication_hook);
            fire_observer(&inner.os_spawn_observer);
            let permit = lifecycle
                .enter_publication(&token_owned)
                .map_err(BoundedProcessError::Publication)?;
            *before_slot
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(permit);
            Ok(())
        }));
        request = request.with_on_spawned(Arc::new(move |pid| {
            *pid_record_slot
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(pid);
            if let Some(permit) = spawned_slot
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .take()
            {
                permit.published_effect(NativeEffectRecord::process_spawn(pid, background));
            }
        }));
        // The setup-failure sink keeps the real OS child owned by the table
        // until a bounded reap and worker exit are independently proven.
        let retain_sink: Arc<Mutex<Option<BoundedProcessHandle>>> = Arc::new(Mutex::new(None));
        request = request.with_setup_failure_sink(Arc::clone(&retain_sink));
        let process = match BoundedProcess::spawn(request) {
            Ok(process) => process,
            Err(error) => {
                if let Some(handle) = retain_sink
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .take()
                {
                    let SpawnConversion { id, closing } = reservation.convert(OwnedProcess {
                        spawn_call: claims.call_id.clone(),
                        owner_key: claims.owner.key(),
                        generation: claims.generation,
                        handle: handle.clone(),
                        cancel: cancel.clone(),
                        background: !limits.close_after_initial,
                    });
                    if !closing {
                        let cutoff = Instant::now()
                            .checked_add(self.inner.table_limits.cleanup_timeout)
                            .unwrap_or_else(Instant::now);
                        let proven = !self.inner.cleanup_proof_withheld.load(Ordering::SeqCst)
                            && matches!(handle.shutdown_within(cutoff), Ok(Some(_)));
                        if proven {
                            let mut table = self
                                .inner
                                .table
                                .lock()
                                .unwrap_or_else(|poisoned| poisoned.into_inner());
                            let matches_generation = table
                                .records
                                .get(&id)
                                .is_some_and(|record| record.generation == claims.generation);
                            if matches_generation {
                                table.records.remove(&id);
                            }
                        }
                    }
                }
                let mapped = map_process_error(error);
                if let Some(pid) = *pid_slot
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                {
                    self.inner.lifecycle.note_process_failure(
                        token,
                        pid,
                        mapped.code(),
                        Some(mapped.message()),
                        None,
                    );
                }
                return Err(mapped);
            }
        };
        fire_hook(&self.inner.after_os_spawn_hook);
        if let Some(observer) = self
            .inner
            .drain_join_observer
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
        {
            process.set_drain_join_observer_for_test(observer);
        }
        fire_hook(&self.inner.after_os_spawn_hook);
        let handle = process.lifecycle_handle();
        let write_handle = handle.clone();
        let pid = handle.pid();
        let SpawnConversion { id, closing } = reservation.convert(OwnedProcess {
            spawn_call: claims.call_id.clone(),
            owner_key: claims.owner.key(),
            generation: claims.generation,
            handle: handle.clone(),
            cancel: cancel.clone(),
            background: !limits.close_after_initial,
        });
        if managed_call.is_some() {
            // A closing refusal still owes settlement for the child that
            // actually started. Only a usable background spawn is handed off.
            let mut ledger = self.ledger.lock().unwrap_or_else(|p| p.into_inner());
            ledger.handles.push((id.clone(), handle.clone()));
            ledger.transferred |= managed_background && !closing;
        }
        if closing {
            // The record remains owned by the table for cleanup proof. Use
            // its conversion grace, not an already elapsed table cutoff.
            fire_hook(&self.inner.after_closing_conversion_hook);
            let cutoff = write_handle.cleanup_cutoff().unwrap_or_else(|| {
                Instant::now()
                    .checked_add(self.inner.table_limits.cleanup_timeout)
                    .unwrap_or_else(Instant::now)
            });
            let _ = write_handle.shutdown_within(cutoff);
            return Err(closing_error());
        }
        // Observe the actual cutoff this handle's stdin worker waits against.
        // The observation outlives the table record so a bounded teardown can
        // prove the worker used the same absolute instant as the table.
        {
            let inner = Arc::downgrade(&self.inner);
            let observed_id = id.clone();
            write_handle.set_stdin_close_observer(Arc::new(move |cutoff| {
                if let Some(inner) = inner.upgrade() {
                    inner
                        .stdin_close_cutoffs
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .record(observed_id.clone(), cutoff);
                }
            }));
        }

        // A managed background child outlives this call's token: the run
        // registry (this capability) owns termination, so no token-scoped
        // reaper may kill it when the producing call's lease is released.
        if !managed_background {
            let reaper = Arc::new(ProcessReaper {
                inner: Arc::downgrade(&self.inner),
                id: id.clone(),
                generation: claims.generation,
                handle,
                cancel,
                released: AtomicBool::new(false),
            });
            if let Err(error) = self.inner.lifecycle.register_resource(token, reaper) {
                self.remove_and_terminate(&id);
                return Err(CapabilityError::from(error));
            }
        }
        if limits.close_after_initial {
            if let Some(bytes) = stdin.filter(|bytes| !bytes.is_empty()) {
                let mut deadline = claims.deadline;
                if let Some(bound) =
                    Instant::now().checked_add(Duration::from_millis(limits.timeout_ms))
                    && bound < deadline
                {
                    deadline = bound;
                }
                match self.write_stdin_until(token, &write_handle, bytes, deadline) {
                    Ok(_) => {}
                    Err(error)
                        if error.code() == "stdin_closed" || error.code() == "process_failed" => {}
                    Err(error) => {
                        self.remove_and_terminate(&id);
                        return Err(error);
                    }
                }
            }
            match write_handle.close_stdin() {
                Ok(())
                | Err(BoundedProcessError::StdinClosed)
                | Err(BoundedProcessError::StdinWriteFailed { .. }) => {}
                Err(error) => {
                    self.remove_and_terminate(&id);
                    return Err(map_process_error(error));
                }
            }
        }
        #[cfg(feature = "workspace-io-fault")]
        if managed_background
            && self.managed_settle_fault(
                crate::effects::ManagedEffectFault::ObserveProcessExitBeforeSpawnReply,
            )
            && let Err(error) = write_handle.wait_until(write_handle.deadline())
        {
            self.remove_and_terminate(&id);
            return Err(map_process_error(error));
        }
        Ok(ProcessSpawn { handle: id, pid })
    }

    /// Non-blocking status and bounded logs.
    pub fn poll(
        &self,
        token: &str,
        handle: &str,
        cursor: u64,
        limit: usize,
    ) -> Result<ProcessSnapshot, CapabilityError> {
        let _operation = self.enter_managed_operation(
            token,
            crate::effects::authority::ManagedNativeOperation::OwnedProcessUse,
        )?;
        if limit == 0 {
            return Err(CapabilityError::new(
                "invalid_request",
                "limit must be positive",
            ));
        }
        let _ = cursor;
        let owned = self.lookup(token, handle)?;
        let poll_result = owned.handle.poll();
        let mut snap = snapshot(&owned.handle, handle, None, None);
        match poll_result {
            Ok(_) => {
                self.inner.lifecycle.note_process_state(
                    token,
                    owned.handle.pid(),
                    native_process_state(&snap),
                );
            }
            Err(BoundedProcessError::DeadlineElapsed) => {
                snap.deadline_elapsed = true;
                self.inner.lifecycle.note_process_failure(
                    token,
                    owned.handle.pid(),
                    "deadline_elapsed",
                    Some("process deadline elapsed"),
                    Some(native_process_state(&snap)),
                );
            }
            Err(BoundedProcessError::Cancelled) => {
                snap.cancelled = true;
                self.inner.lifecycle.note_process_failure(
                    token,
                    owned.handle.pid(),
                    "cancelled",
                    Some("process was cancelled"),
                    Some(native_process_state(&snap)),
                );
            }
            Err(error) => return Err(map_process_error(error)),
        }
        if snap.running {
            fire_hook(&self.inner.after_running_poll_hook);
        } else {
            self.retire_terminal_record(&owned, handle);
        }
        Ok(snap)
    }

    /// Waits until exit, caller timeout, deadline, or cancellation.
    ///
    /// A wait-own timeout sets `deadline_elapsed` and preserves a running
    /// snapshot. It does not kill the child. Process-deadline and cancel stay
    /// distinct: process deadline also sets the flag after the child is reaped;
    /// cancel still surfaces as an error.
    pub fn wait(
        &self,
        token: &str,
        handle: &str,
        timeout_ms: Option<u64>,
    ) -> Result<ProcessSnapshot, CapabilityError> {
        let _operation = self.enter_managed_operation(
            token,
            crate::effects::authority::ManagedNativeOperation::OwnedProcessUse,
        )?;
        let timeout_ms = timeout_ms.map(|ms| ms.min(self.inner.host_limits.timeout_ms));
        let wait_deadline = timeout_ms.map(|ms| Instant::now() + Duration::from_millis(ms));
        loop {
            let owned = self.lookup(token, handle)?;
            match owned.handle.poll() {
                Ok(_) => {
                    let mut snap = snapshot(&owned.handle, handle, None, None);
                    self.inner.lifecycle.note_process_state(
                        token,
                        owned.handle.pid(),
                        native_process_state(&snap),
                    );
                    if !snap.running {
                        self.retire_terminal_record(&owned, handle);
                        return Ok(snap);
                    }
                    if wait_deadline.is_some_and(|deadline| Instant::now() >= deadline) {
                        snap.deadline_elapsed = true;
                        return Ok(snap);
                    }
                    thread::sleep(WAIT_POLL_SLICE);
                }
                Err(BoundedProcessError::DeadlineElapsed) => {
                    let mut snap = snapshot(&owned.handle, handle, None, None);
                    snap.deadline_elapsed = true;
                    self.inner.lifecycle.note_process_failure(
                        token,
                        owned.handle.pid(),
                        "deadline_elapsed",
                        Some("process deadline elapsed"),
                        Some(native_process_state(&snap)),
                    );
                    if !snap.running {
                        self.retire_terminal_record(&owned, handle);
                    }
                    return Ok(snap);
                }
                Err(BoundedProcessError::Cancelled) => {
                    let snap = snapshot(&owned.handle, handle, None, None);
                    self.inner.lifecycle.note_process_failure(
                        token,
                        owned.handle.pid(),
                        "cancelled",
                        Some("process was cancelled"),
                        Some(native_process_state(&snap)),
                    );
                    return Err(map_process_error(BoundedProcessError::Cancelled));
                }
                Err(error) => return Err(map_process_error(error)),
            }
        }
    }

    /// Count currently tracked handles. Used by lifecycle tests.
    pub fn table_len(&self) -> usize {
        self.inner
            .table
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .records
            .len()
    }

    /// Atomically reserves one table slot and one per-owner slot before the OS
    /// spawn. The returned reservation either converts into the exact record
    /// once or releases its placeholder on drop.
    fn reserve_spawn_slot(&self, owner_key: &str) -> Result<SpawnReservation<'_>, CapabilityError> {
        let mut table = self
            .inner
            .table
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if table.capacity_exhausted(self.inner.table_limits, owner_key) {
            return Err(CapabilityError::new(
                "process_limit",
                "process table or per-owner capacity is exhausted",
            ));
        }
        let id = uuid::Uuid::new_v4().simple().to_string();
        table.reservations.insert(id.clone(), owner_key.to_string());
        drop(table);
        Ok(SpawnReservation {
            capability: self,
            id: Some(id),
        })
    }

    /// Test-only count of stdin write workers spawned but not joined.
    pub fn active_stdin_workers(&self) -> usize {
        self.inner.stdin_workers.load(Ordering::SeqCst)
    }

    /// Test-only count of handles whose initial-stdin writer is still stalled.
    #[doc(hidden)]
    pub fn pending_initial_stdin_writers_for_test(&self) -> usize {
        self.inner
            .table
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .records
            .values()
            .filter(|owned| owned.handle.initial_stdin_pending_for_test())
            .count()
    }

    /// Test-only view of the exact owned handles, so a producer-level
    /// observation can inspect the real group it already owns.
    #[cfg(all(test, unix))]
    pub(crate) fn handles_for_test(&self) -> Vec<BoundedProcessHandle> {
        self.inner
            .table
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .records
            .values()
            .map(|process| process.handle.clone())
            .collect()
    }

    /// Test-only deterministic drain failure for the real owned handles of
    /// this group. The failure is produced by each handle's own drainer.
    #[cfg(all(test, unix))]
    pub(crate) fn force_drain_error_for_test(&self) {
        for handle in self.handles_for_test() {
            handle.force_drain_error_for_test();
        }
    }

    /// PIDs currently recorded in the process table. Used by lifecycle tests.
    pub fn live_pids(&self) -> Vec<u32> {
        self.inner
            .table
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .records
            .values()
            .map(|owned| owned.handle.pid())
            .collect()
    }

    /// Test-only: handle ids currently recorded in the process table.
    #[cfg(any(test, feature = "workspace-io-fault"))]
    #[doc(hidden)]
    pub fn handle_ids_for_test(&self) -> Vec<String> {
        self.inner
            .table
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .records
            .keys()
            .cloned()
            .collect()
    }

    /// Test-only: run the ordinary non-blocking reap path of one recorded
    /// handle without managed authorization.
    ///
    /// This is the exact `harvest` path a normal `poll`/`wait` uses, including
    /// its tree cleanup and final `try_wait`. A test uses it to race an exit
    /// sweep against a real ordinary reap of the same root.
    #[cfg(any(test, feature = "workspace-io-fault"))]
    #[doc(hidden)]
    pub fn reap_handle_for_test(&self, handle: &str) -> bool {
        let handle = self
            .inner
            .table
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .records
            .get(handle)
            .map(|owned| owned.handle.clone());
        match handle {
            Some(handle) => handle.try_wait().is_ok_and(|status| status.is_some()),
            None => false,
        }
    }

    /// Test barrier: fires once after a successful poll of a still-running child.
    pub fn set_after_running_poll_hook(&self, hook: Arc<dyn Fn() + Send + Sync>) {
        *self
            .inner
            .after_running_poll_hook
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(hook);
    }

    /// Test barrier: fires once after a timed write observes a full pipe / EAGAIN.
    pub fn set_write_blocked_hook(&self, hook: Arc<dyn Fn() + Send + Sync>) {
        *self
            .inner
            .write_blocked_hook
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(hook);
    }

    /// Test barrier: fires once at the start of the timed-write observation loop.
    pub fn set_before_write_cycle_hook(&self, hook: Arc<dyn Fn() + Send + Sync>) {
        *self
            .inner
            .before_write_cycle_hook
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(hook);
    }

    /// Test barrier: fires immediately before the OS spawn syscall.
    pub fn set_before_os_spawn_hook(&self, hook: Arc<dyn Fn() + Send + Sync>) {
        *self
            .inner
            .before_os_spawn_hook
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(hook);
    }

    /// Test barrier: fires after a closing table received the converted child
    /// record and before the caller terminates that child.
    pub fn set_after_closing_conversion_hook(&self, hook: Arc<dyn Fn() + Send + Sync>) {
        *self
            .inner
            .after_closing_conversion_hook
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(hook);
    }

    /// Test barrier: fires after OS spawn and before table insert.
    pub fn set_after_os_spawn_hook(&self, hook: Arc<dyn Fn() + Send + Sync>) {
        *self
            .inner
            .after_os_spawn_hook
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(hook);
    }

    /// Test barrier: fires inside the per-call publication fence, immediately
    /// before the OS spawn syscall. A cancellation requested while it blocks
    /// loses to the already-started publication.
    pub fn set_before_publication_hook(&self, hook: Arc<dyn Fn() + Send + Sync>) {
        *self
            .inner
            .before_publication_hook
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(hook);
    }

    /// Persistent observation point that fires for every admitted OS spawn
    /// immediately before the syscall, after capacity was reserved and the
    /// publication fence was crossed. Concurrent admission tests count it to
    /// prove no child beyond the configured slots ever executes.
    pub fn set_os_spawn_observer(&self, hook: Arc<dyn Fn() + Send + Sync>) {
        *self
            .inner
            .os_spawn_observer
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(hook);
    }

    /// Test-only deterministic withholding of the bounded cleanup proof. The
    /// child is still killed, but the reaping proof is not reported until the
    /// flag is cleared, so a short cutoff can be exercised exactly.
    pub fn withhold_cleanup_proof_for_test(&self) {
        self.inner
            .cleanup_proof_withheld
            .store(true, Ordering::SeqCst);
    }

    /// Test-only: allow the bounded cleanup proof again for a retry.
    pub fn allow_cleanup_proof_for_test(&self) {
        self.inner
            .cleanup_proof_withheld
            .store(false, Ordering::SeqCst);
    }

    /// Test-only: keep every subsequent child's tree-cleanup proof pending
    /// after the real kill.
    #[doc(hidden)]
    pub fn stall_tree_cleanup_for_test(&self) {
        self.inner.stall_tree_cleanup.store(true, Ordering::SeqCst);
    }

    /// Test-only: removes one record from the table and returns its owned
    /// handle, so a handle destructor can be exercised without the table
    /// teardown reaping the child first.
    #[cfg(any(test, feature = "workspace-io-fault"))]
    #[doc(hidden)]
    pub fn take_handle_for_test(&self, pid: u32) -> Option<BoundedProcessHandle> {
        let mut table = self
            .inner
            .table
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let id = table
            .records
            .iter()
            .find(|(_, owned)| owned.handle.pid() == pid)
            .map(|(id, _)| id.clone())?;
        table.records.remove(&id).map(|owned| owned.handle)
    }

    /// Test-only: observe the ordinary drain join of every subsequent child.
    #[doc(hidden)]
    pub fn set_drain_join_observer_for_test(&self, observer: ProcessOpHook) {
        *self
            .inner
            .drain_join_observer
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(observer);
    }

    /// Returns a bounded log window.
    pub fn log(
        &self,
        token: &str,
        handle: &str,
        cursor: u64,
        limit: usize,
    ) -> Result<ProcessSnapshot, CapabilityError> {
        let _operation = self.enter_managed_operation(
            token,
            crate::effects::authority::ManagedNativeOperation::OwnedProcessUse,
        )?;
        if limit == 0 {
            return Err(CapabilityError::new(
                "invalid_request",
                "limit must be positive",
            ));
        }
        let owned = self.lookup(token, handle)?;
        Ok(snapshot(&owned.handle, handle, Some(cursor), Some(limit)))
    }

    /// Writes bytes to child stdin, honoring caller timeout, cancel, and deadline.
    pub fn write_stdin(
        &self,
        token: &str,
        handle: &str,
        bytes: &[u8],
        timeout_ms: Option<u64>,
    ) -> Result<usize, CapabilityError> {
        let _operation = self.enter_managed_operation(
            token,
            crate::effects::authority::ManagedNativeOperation::OwnedProcessUse,
        )?;
        let owned = self.lookup(token, handle)?;
        if bytes.len() > self.inner.host_limits.stdin_limit {
            return Err(CapabilityError::new(
                "budget_exceeded",
                "stdin write exceeds the configured bound",
            ));
        }
        let mut deadline = owned.handle.deadline();
        if let Some(ms) = timeout_ms {
            match Instant::now().checked_add(Duration::from_millis(ms)) {
                Some(bound) if bound < deadline => deadline = bound,
                None => deadline = Instant::now(),
                Some(_) => {}
            }
        }
        self.write_stdin_until(token, &owned.handle, bytes, deadline)
    }

    /// Closes child stdin.
    pub fn close_stdin(&self, token: &str, handle: &str) -> Result<(), CapabilityError> {
        let _operation = self.enter_managed_operation(
            token,
            crate::effects::authority::ManagedNativeOperation::OwnedProcessUse,
        )?;
        let owned = self.lookup(token, handle)?;
        match owned.handle.close_stdin() {
            Ok(())
            | Err(BoundedProcessError::StdinClosed)
            | Err(BoundedProcessError::StdinWriteFailed { .. }) => Ok(()),
            Err(error) => Err(map_process_error(error)),
        }
    }

    /// Kills the process tree bound to `handle`.
    ///
    /// A repeated kill observes the already-terminal entry and sends no second
    /// signal; only an entry without a known terminal status is terminated.
    pub fn kill(&self, token: &str, handle: &str) -> Result<(), CapabilityError> {
        use crate::capabilities::vm_io::ProcessStatus;
        let _operation = self.enter_managed_operation(
            token,
            crate::effects::authority::ManagedNativeOperation::OwnedProcessUse,
        )?;
        let owned = self.lookup(token, handle)?;
        if matches!(
            owned.handle.terminal_status(),
            Some(ProcessStatus::Exited { .. } | ProcessStatus::Signaled { .. })
        ) {
            self.retire_terminal_record(&owned, handle);
            return Ok(());
        }
        #[cfg(test)]
        self.inner.kill_signals.fetch_add(1, Ordering::SeqCst);
        terminate_owned(&owned);
        Ok(())
    }

    /// Test-only count of real kill signals this run actually sent. A repeated
    /// kill must not increase it.
    #[cfg(test)]
    pub fn kill_signals(&self) -> usize {
        self.inner.kill_signals.load(Ordering::SeqCst)
    }

    /// Test-only reap-proof suppression for the bounded cleanup path. It
    /// stays active until the fixture explicitly allows the proof again.
    #[cfg(test)]
    pub(crate) fn reject_next_reap_proof_for_test(&self) {
        self.inner.reject_reap_proof.store(true, Ordering::SeqCst);
    }

    /// Test-only: allow the bounded cleanup proof again for a retry.
    #[cfg(test)]
    pub(crate) fn allow_reap_proof_for_test(&self) {
        self.inner.reject_reap_proof.store(false, Ordering::SeqCst);
    }

    /// Test-only owner generation for cleanup fence assertions.
    #[cfg(test)]
    pub(crate) fn generation_for_test(&self) -> u64 {
        self.inner.generation.load(Ordering::SeqCst)
    }

    /// Cancels every owned child with the same process-tree path as [`Self::kill`].
    pub fn cancel_all(&self) {
        let owned: Vec<OwnedProcess> = self
            .inner
            .table
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .records
            .values()
            .map(|owned| OwnedProcess {
                spawn_call: owned.spawn_call.clone(),
                owner_key: owned.owner_key.clone(),
                generation: owned.generation,
                handle: owned.handle.clone(),
                cancel: owned.cancel.clone(),
                background: owned.background,
            })
            .collect();
        for process in owned {
            terminate_owned(&process);
        }
    }

    /// Terminates every owned child and drops table entries.
    ///
    /// Closing is irreversible: later spawns refuse insert and terminate any
    /// OS process created after the fence. Run cleanup must drain committed
    /// background residue; `cancel_all` kills the process tree but leaves
    /// handles observable in the table.
    /// Begins the irreversible closing fence and installs one absolute cutoff
    /// on the table and on every already-retained handle while that instant is
    /// still live. A child converted after the fence gets its own grace at
    /// conversion, so an expired table instant never strands it.
    ///
    /// The executor calls this before it acquires its own teardown mutex, so a
    /// stdin writer close, a token-resource release, and the destructor all
    /// observe the same deadline instead of starting a fresh ordinary grace.
    pub(crate) fn begin_shutdown_with(&self, cutoff: Instant) {
        // Store the absolute cutoff before exposing `closing`. A spawn that
        // observes the closing fence must never find `closing = true` with no
        // cutoff installed and fall back to an ordinary grace.
        {
            let mut stored = self
                .inner
                .final_cutoff
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if stored.is_none_or(|existing| cutoff < existing) {
                *stored = Some(cutoff);
            }
        }
        let effective = self.cleanup_cutoff().unwrap_or(cutoff);
        let now = Instant::now();
        self.inner.closing.store(true, Ordering::SeqCst);
        let handles: Vec<BoundedProcessHandle> = self
            .inner
            .table
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .records
            .values()
            .map(|owned| owned.handle.clone())
            .collect();
        // An already-elapsed instant cannot bound any wait. Propagating it
        // would overwrite the later per-record deadline of a child that was
        // converted after the fence, leaving that child unprovable. Only a
        // live teardown instant is installed on the retained handles.
        if effective > now {
            for handle in handles {
                handle.note_cleanup_cutoff(effective);
            }
        }
    }

    /// Absolute cutoff installed by [`Self::begin_shutdown_with`], if any.
    pub(crate) fn cleanup_cutoff(&self) -> Option<Instant> {
        *self
            .inner
            .final_cutoff
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Test-only: absolute cleanup cutoff visible to every participant.
    #[doc(hidden)]
    pub fn cleanup_cutoff_for_test(&self) -> Option<Instant> {
        self.cleanup_cutoff()
    }

    /// Test-only: install the absolute teardown cutoff without starting the
    /// kill/close loop, so a concurrent foreground writer can be observed
    /// against exactly that instant.
    #[doc(hidden)]
    pub fn begin_shutdown_for_test(&self, cutoff: Instant) {
        self.begin_shutdown_with(cutoff);
    }

    /// Test-only: the absolute cutoff the stdin worker of `handle` actually
    /// waited against during its last bounded close.
    #[doc(hidden)]
    pub fn stdin_close_cutoff_for_test(&self, handle: &str) -> Option<Instant> {
        self.inner
            .stdin_close_cutoffs
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(handle)
    }

    /// Test-only: make the next `count` pidfd acquisitions fail, including the
    /// original spawn attempt and the retained handle's lazy retry.
    #[doc(hidden)]
    pub fn fail_pidfd_opens_for_test(&self, count: usize) {
        crate::capabilities::vm_io::fail_next_pidfd_opens_for_test(count);
    }

    /// Managed cleanup calls this first, then proves each child reap and
    /// output drain under its own grace bound.
    pub(crate) fn begin_managed_shutdown(&self) {
        self.inner.closing.store(true, Ordering::SeqCst);
    }

    /// One bounded managed reaping pass. Each owned handle is killed and must
    /// present its reaped, drain-joined terminal status before its table entry
    /// is removed. `None` status within the cutoff keeps the handle reachable
    /// and reports `Pending`; a drain/reap error reports `Failed`. Generation
    /// and table are untouched here.
    pub(crate) fn reap_managed_within(&self, cutoff: Instant) -> ManagedReapProof {
        #[cfg(test)]
        if self.inner.reject_reap_proof.load(Ordering::SeqCst) {
            return ManagedReapProof::Pending;
        }
        let reservations = self.reservation_count();
        if reservations != 0 {
            return ManagedReapProof::Pending;
        }
        let owned: Vec<(String, u64, BoundedProcessHandle)> = self
            .inner
            .table
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .records
            .iter()
            .map(|(id, process)| (id.clone(), process.generation, process.handle.clone()))
            .collect();
        let mut failed = false;
        for (id, generation, handle) in owned {
            match handle.shutdown_within(cutoff) {
                Ok(Some(_)) => {
                    let mut table = self
                        .inner
                        .table
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    let matches = table
                        .records
                        .get(&id)
                        .is_some_and(|owned| owned.generation == generation);
                    if matches {
                        table.records.remove(&id);
                    }
                }
                Ok(None) => return ManagedReapProof::Pending,
                Err(_) => failed = true,
            }
        }
        if failed {
            return ManagedReapProof::Failed;
        }
        if self.table_len() != 0 || self.active_stdin_workers() != 0 {
            return ManagedReapProof::Pending;
        }
        ManagedReapProof::Quiescent
    }

    /// Advance the owner generation only after every handle was reaped, both
    /// output streams joined and all stdin workers returned.
    pub(crate) fn complete_managed_shutdown(&self) -> bool {
        if self.table_len() == 0
            && self.reservation_count() == 0
            && self.active_stdin_workers() == 0
        {
            self.inner.closing.store(true, Ordering::SeqCst);
            self.inner.generation.fetch_add(1, Ordering::SeqCst);
            true
        } else {
            false
        }
    }

    fn reservation_count(&self) -> usize {
        self.inner
            .table
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .reservations
            .len()
    }

    pub fn shutdown_all(&self) -> ProcessCleanupProof {
        let cutoff = Instant::now()
            .checked_add(self.inner.table_limits.cleanup_timeout)
            .unwrap_or_else(Instant::now);
        self.shutdown_all_within(cutoff)
    }

    /// Terminates every owned child under one executor-wide cleanup deadline.
    ///
    /// Ownership is retained until each record is confirmed reaped and its
    /// output/stdin workers are joined, or until the same absolute `cutoff`
    /// expires. Tree kill, stdin close, drainer joins and the final reap all
    /// receive that one cutoff; the destructor later reuses it instead of
    /// starting a fresh ordinary reap grace. A record that was converted after
    /// the table's fence already expired carries its own grace measured from
    /// that conversion, bounded by this call's `cutoff`; the expired table
    /// instant never shortens it.
    pub fn shutdown_all_within(&self, cutoff: Instant) -> ProcessCleanupProof {
        // This call's own budget. It bounds every record below, including one
        // that carries a later conversion deadline.
        let call_cutoff = cutoff;
        self.begin_shutdown_with(cutoff);
        // The table stores the earliest absolute cutoff of every teardown in
        // progress; a later argument must not replace it for the kill, close,
        // reap or drain participants.
        let cutoff = self.cleanup_cutoff().unwrap_or(cutoff);
        self.inner.generation.fetch_add(1, Ordering::SeqCst);
        loop {
            let (owned, reservations) = {
                let table = self
                    .inner
                    .table
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let owned: Vec<(String, OwnedProcess)> = table
                    .records
                    .iter()
                    .map(|(id, owned)| {
                        (
                            id.clone(),
                            OwnedProcess {
                                spawn_call: owned.spawn_call.clone(),
                                owner_key: owned.owner_key.clone(),
                                generation: owned.generation,
                                handle: owned.handle.clone(),
                                cancel: owned.cancel.clone(),
                                background: owned.background,
                            },
                        )
                    })
                    .collect();
                (owned, table.reservations.len())
            };
            if owned.is_empty() && reservations == 0 && self.active_stdin_workers() == 0 {
                return ProcessCleanupProof::Clean;
            }
            let mut failed: Option<String> = None;
            for (id, process) in &owned {
                process.cancel.cancel();
                // A child converted after the table's fence already expired
                // was never covered by that budget: it carries its own full
                // grace measured from conversion. The expired table instant
                // must not shorten it, while a still-live teardown instant
                // still bounds this call, as does the caller's own cutoff.
                let now = Instant::now();
                let live_table_cutoff = (cutoff > now).then_some(cutoff);
                let record_cutoff = [
                    Some(call_cutoff),
                    process.handle.cleanup_cutoff(),
                    live_table_cutoff,
                ]
                .into_iter()
                .flatten()
                .min()
                .unwrap_or(call_cutoff);
                let result = process.handle.shutdown_within(record_cutoff);
                if self.inner.cleanup_proof_withheld.load(Ordering::SeqCst) {
                    // The child was still terminated, but the proof is
                    // deliberately withheld so the caller observes a typed
                    // timeout instead of a false clean.
                    let _ = result;
                    continue;
                }
                match result {
                    Ok(Some(_)) => {
                        let mut table = self
                            .inner
                            .table
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                        let matches = table
                            .records
                            .get(id)
                            .is_some_and(|record| record.generation == process.generation);
                        if matches {
                            table.records.remove(id);
                        }
                    }
                    Ok(None) => {}
                    Err(error) => failed = Some(map_process_error(error).code().to_string()),
                }
            }
            let retained = self.table_len() + reservations + self.active_stdin_workers();
            if let Some(code) = failed {
                return ProcessCleanupProof::Failed { retained, code };
            }
            if self.table_len() == 0 && reservations == 0 && self.active_stdin_workers() == 0 {
                return ProcessCleanupProof::Clean;
            }
            let now = Instant::now();
            if now >= cutoff {
                return ProcessCleanupProof::TimedOut { retained };
            }
            thread::sleep(WAIT_POLL_SLICE.min(cutoff.saturating_duration_since(now)));
        }
    }

    /// True after [`Self::shutdown_all`] has started. The fence is irreversible.
    pub fn is_closing(&self) -> bool {
        self.inner.closing.load(Ordering::SeqCst)
    }

    fn enter_managed_operation(
        &self,
        token: &str,
        operation: crate::effects::authority::ManagedNativeOperation,
    ) -> Result<Option<crate::effects::broker::ManagedOperationEvidence>, CapabilityError> {
        self.call
            .as_ref()
            .map(|_| {
                let claims = self
                    .inner
                    .lifecycle
                    .authorize(&self.inner.owner, token, operation.required_risk())
                    .map_err(CapabilityError::from)?;
                // Resolve only this facade's own call context. A sibling
                // same-run call can never lend its sealed authority here.
                self.managed_call()
                    .ok_or_else(|| {
                        CapabilityError::new("managed_call_unavailable", "managed call unavailable")
                    })?
                    .enter_operation(&claims, operation)
                    .map_err(|error| CapabilityError::new("managed_operation_denied", error))
            })
            .transpose()
    }
    fn authorize(&self, token: &str, risk: CapabilityRisk) -> Result<TokenClaims, CapabilityError> {
        if let Some(workspace) = &self.inner.workspace {
            workspace.check().map_err(|_| {
                CapabilityError::new("workspace_denied", "workspace is unavailable")
            })?;
        }
        match self
            .inner
            .lifecycle
            .authorize(&self.inner.owner, token, risk)
        {
            Ok(claims) => {
                if self.call.is_some() {
                    self.managed_call()
                        .ok_or_else(|| {
                            CapabilityError::new(
                                "managed_call_unavailable",
                                "managed call unavailable",
                            )
                        })?
                        .authorize(&claims, risk)
                        .map_err(|e| CapabilityError::new("managed_operation_denied", e))?;
                }
                Ok(claims)
            }
            Err(error) => Err(CapabilityError::from(error)),
        }
    }

    /// Retires a terminal record whose public receipt never exposed a handle.
    ///
    /// Foreground `terminal` receipts carry only output/status, so keeping the
    /// record would consume the bounded table forever. Background handles stay
    /// addressable until the bounded table cleanup because the public process
    /// API exposes them.
    fn retire_terminal_record(&self, owned: &OwnedProcess, handle: &str) {
        if owned.background {
            return;
        }
        let terminal = matches!(
            owned.handle.terminal_status(),
            Some(
                crate::capabilities::vm_io::ProcessStatus::Exited { .. }
                    | crate::capabilities::vm_io::ProcessStatus::Signaled { .. }
            )
        );
        if !terminal {
            return;
        }
        if self.inner.cleanup_proof_withheld.load(Ordering::SeqCst) {
            // The test seam holds the proof exactly like a stalled real
            // drainer; ownership must stay visible for the cleanup retry.
            return;
        }
        let cutoff = Instant::now()
            .checked_add(self.inner.table_limits.cleanup_timeout)
            .unwrap_or_else(Instant::now);
        let proven = matches!(owned.handle.shutdown_within(cutoff), Ok(Some(_)));
        if !proven {
            // A terminal child whose drain/stdin proof could not be completed
            // stays owned. Removing it here would let a later shutdown report
            // `Clean` over an unproven record.
            return;
        }
        let removed = self
            .inner
            .table
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .records
            .remove(handle);
        if let Some(removed) = removed {
            removed.cancel.cancel();
        }
    }

    fn lookup(&self, token: &str, handle: &str) -> Result<OwnedProcess, CapabilityError> {
        if self.is_closing() {
            return Err(closing_error());
        }
        let claims = self.authorize(token, CapabilityRisk::Execute)?;
        let table = self
            .inner
            .table
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let owned = table.records.get(handle).ok_or_else(|| {
            CapabilityError::new("process_not_found", "process handle is unknown")
        })?;
        if owned.owner_key != claims.owner.key() || owned.generation != claims.generation {
            return Err(CapabilityError::new(
                "process_not_found",
                "process handle is unknown",
            ));
        }
        Ok(OwnedProcess {
            spawn_call: owned.spawn_call.clone(),
            owner_key: owned.owner_key.clone(),
            generation: owned.generation,
            handle: owned.handle.clone(),
            cancel: owned.cancel.clone(),
            background: owned.background,
        })
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn delegated_handle(
        &self,
        handle: &str,
        calls: &std::collections::HashSet<String>,
    ) -> bool {
        self.inner
            .table
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .records
            .get(handle)
            .is_some_and(|owned| calls.contains(&owned.spawn_call))
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn close_delegated(
        &self,
        calls: &std::collections::HashSet<String>,
        cutoff: Instant,
    ) -> bool {
        let records = self
            .inner
            .table
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .records
            .iter()
            .filter(|(_, owned)| calls.contains(&owned.spawn_call))
            .map(|(id, owned)| (id.clone(), owned.handle.clone(), owned.cancel.clone()))
            .collect::<Vec<_>>();
        for (_, _, cancel) in &records {
            cancel.cancel();
        }
        let mut clean = true;
        for (id, process, _) in records {
            let cutoff = process
                .cleanup_cutoff()
                .map_or(cutoff, |previous| previous.min(cutoff));
            if matches!(process.shutdown_within(cutoff), Ok(Some(_)))
                && !self.inner.cleanup_proof_withheld.load(Ordering::SeqCst)
            {
                self.inner
                    .table
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .records
                    .remove(&id);
            } else {
                clean = false;
            }
        }
        clean
    }

    fn remove_and_terminate(&self, handle: &str) {
        let owned = self
            .inner
            .table
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .records
            .get(handle)
            .map(|owned| OwnedProcess {
                spawn_call: owned.spawn_call.clone(),
                owner_key: owned.owner_key.clone(),
                generation: owned.generation,
                handle: owned.handle.clone(),
                cancel: owned.cancel.clone(),
                background: owned.background,
            });
        let Some(owned) = owned else {
            return;
        };
        owned.cancel.cancel();
        // Reuse the one absolute cutoff installed by a teardown. Starting a
        // fresh ordinary grace here would let an interrupted stdin worker
        // outlive the shutdown budget it belongs to.
        let cutoff = self.inner.cleanup_cutoff().unwrap_or_else(|| {
            Instant::now()
                .checked_add(self.inner.table_limits.cleanup_timeout)
                .unwrap_or_else(Instant::now)
        });
        let proven = matches!(owned.handle.shutdown_within(cutoff), Ok(Some(_)));
        if proven {
            let mut table = self
                .inner
                .table
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let matches_generation = table
                .records
                .get(handle)
                .is_some_and(|record| record.generation == owned.generation);
            if matches_generation {
                table.records.remove(handle);
            }
        }
    }

    fn write_stdin_until(
        &self,
        token: &str,
        handle: &BoundedProcessHandle,
        bytes: &[u8],
        deadline: Instant,
    ) -> Result<usize, CapabilityError> {
        if bytes.is_empty() {
            self.authorize(token, CapabilityRisk::Execute)?;
            return Ok(0);
        }
        let (tx, rx) = mpsc::sync_channel(1);
        let writer = handle.clone();
        let payload = bytes.to_vec();
        // The worker itself releases its ownership count when it really
        // returns. A stalled worker therefore stays visible to shutdown even
        // when its join is abandoned at the cutoff.
        self.inner.stdin_workers.fetch_add(1, Ordering::SeqCst);
        let inner = Arc::clone(&self.inner);
        let worker = match thread::Builder::new()
            .name("process-cap-write".to_string())
            .spawn(move || {
                let result = writer.write_stdin(&payload);
                let _ = tx.send(result);
                inner.stdin_workers.fetch_sub(1, Ordering::SeqCst);
            }) {
            Ok(worker) => worker,
            Err(_) => {
                self.inner.stdin_workers.fetch_sub(1, Ordering::SeqCst);
                return Err(CapabilityError::new(
                    "process_failed",
                    "stdin write worker failed to start",
                ));
            }
        };
        loop {
            fire_hook(&self.inner.before_write_cycle_hook);
            if let Err(error) = self.authorize(token, CapabilityRisk::Execute) {
                return interrupt_write_worker(
                    handle,
                    worker,
                    &rx,
                    error,
                    self.stdin_cleanup_cutoff(),
                );
            }
            let now = Instant::now();
            if now >= deadline {
                return interrupt_write_worker(
                    handle,
                    worker,
                    &rx,
                    CapabilityError::new("deadline_elapsed", "process deadline elapsed"),
                    self.stdin_cleanup_cutoff(),
                );
            }
            let slice = WRITE_POLL_SLICE.min(deadline.saturating_duration_since(now));
            match rx.recv_timeout(slice) {
                Ok(Ok(wrote)) => {
                    join_write_worker(worker);
                    return Ok(wrote);
                }
                Ok(Err(error)) => {
                    join_write_worker(worker);
                    return Err(map_process_error(error));
                }
                Err(RecvTimeoutError::Timeout) => {
                    fire_hook(&self.inner.write_blocked_hook);
                }
                Err(RecvTimeoutError::Disconnected) => {
                    join_write_worker(worker);
                    return Err(CapabilityError::new(
                        "process_failed",
                        "stdin write worker ended",
                    ));
                }
            }
        }
    }

    /// The single absolute cutoff for this call's stdin-worker cleanup: the
    /// teardown cutoff when one is already stored, otherwise one bounded
    /// ordinary write grace. A stored cutoff is never shortened by a local
    /// floor, so every participant waits on the same instant.
    fn stdin_cleanup_cutoff(&self) -> Instant {
        match *self
            .inner
            .final_cutoff
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
        {
            Some(cutoff) => cutoff,
            None => Instant::now()
                .checked_add(WRITE_CLEANUP_TIMEOUT)
                .unwrap_or_else(Instant::now),
        }
    }

    fn clamp_limits(&self, caller: ProcessLimits, claims: &TokenClaims) -> ProcessLimits {
        let host = self.inner.host_limits;
        let remaining_ms = u64::try_from(
            claims
                .deadline
                .saturating_duration_since(Instant::now())
                .as_millis(),
        )
        .unwrap_or(u64::MAX);
        let timeout_ms = caller
            .timeout_ms
            .min(host.timeout_ms)
            .min(remaining_ms)
            .max(1);
        ProcessLimits {
            timeout_ms,
            stdout_limit: caller.stdout_limit.min(host.stdout_limit).max(1),
            stderr_limit: caller.stderr_limit.min(host.stderr_limit).max(1),
            total_limit: caller.total_limit.min(host.total_limit).max(1),
            stdin_limit: caller.stdin_limit.min(host.stdin_limit).max(1),
            log_limit: caller.log_limit.min(host.log_limit).max(1),
            close_after_initial: caller.close_after_initial,
        }
    }
}

fn fire_hook(slot: &Mutex<Option<ProcessOpHook>>) {
    if let Some(hook) = slot
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .take()
    {
        hook();
    }
}

/// Persistent observation point: unlike [`fire_hook`], the installed callback
/// is retained and runs for every admitted operation.
fn fire_observer(slot: &Mutex<Option<ProcessOpHook>>) {
    let hook = slot
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone();
    if let Some(hook) = hook {
        hook();
    }
}

/// Signals and reaps every OS child this process spawned that is still
/// registered, including a child whose worker is parked before converting its
/// spawn reservation into a process-table record. The parent binary calls this
/// immediately before exiting, because exit removes the only worker that could
/// otherwise convert and kill that child.
///
/// Returns the number of children whose disappearance could not be proven
/// before `deadline`.
pub fn sweep_spawned_children(deadline: Instant) -> usize {
    crate::capabilities::vm_io::bounded_process::sweep_spawned_children(deadline)
}

/// Test-only: signals and reaps one registered child by pid, leaving children
/// owned by concurrent tests untouched.
#[cfg(any(test, feature = "workspace-io-fault"))]
#[doc(hidden)]
pub fn sweep_registered_child_for_test(pid: u32, deadline: Instant) -> bool {
    crate::capabilities::vm_io::bounded_process::sweep_registered_child_for_test(pid, deadline)
}

/// Test-only: whether `pid` still has a live exit-sweep registration.
#[cfg(any(test, feature = "workspace-io-fault"))]
#[doc(hidden)]
pub fn registered_child_for_test(pid: u32) -> bool {
    crate::capabilities::vm_io::bounded_process::registered_child_for_test(pid)
}

/// Test-only: observe the exit sweep while it holds the reap serialization
/// lock, after its `WNOWAIT` check and before its numeric group signal.
#[cfg(any(test, feature = "workspace-io-fault"))]
#[doc(hidden)]
pub fn set_sweep_group_observer_for_test(observer: Arc<dyn Fn(u32) + Send + Sync>) {
    crate::capabilities::vm_io::bounded_process::set_sweep_group_observer_for_test(Some(observer));
}

/// Test-only: remove the exit-sweep group observer.
#[cfg(any(test, feature = "workspace-io-fault"))]
#[doc(hidden)]
pub fn clear_sweep_group_observer_for_test() {
    crate::capabilities::vm_io::bounded_process::set_sweep_group_observer_for_test(None);
}

/// Test-only: hold the process-wide reap serialization lock.
///
/// A test holds this to model a concurrent reaper that owns the group
/// decision while an ordinary cleanup runs against a short cutoff. The
/// cleanup must then leave the tree pending instead of reporting it clean.
#[cfg(all(unix, any(test, feature = "workspace-io-fault")))]
#[doc(hidden)]
pub fn hold_reap_serial_for_test() -> std::sync::MutexGuard<'static, ()> {
    crate::capabilities::vm_io::bounded_process::hold_reap_serial_for_test()
}

fn closing_error() -> CapabilityError {
    CapabilityError::new("capability_unavailable", "process capability is closing")
}

fn interrupt_write_worker(
    handle: &BoundedProcessHandle,
    worker: thread::JoinHandle<()>,
    rx: &mpsc::Receiver<Result<usize, BoundedProcessError>>,
    interrupt: CapabilityError,
    cutoff: Instant,
) -> Result<usize, CapabilityError> {
    let _ = handle.close_stdin_within(cutoff);
    let now = Instant::now();
    let remaining = cutoff.saturating_duration_since(now);
    let (outcome, finished) = if remaining.is_zero() {
        (Err(interrupt), false)
    } else {
        match rx.recv_timeout(remaining) {
            Ok(Ok(wrote)) => (Ok(wrote), true),
            Ok(Err(_)) => (Err(interrupt), true),
            Err(_) => (Err(interrupt), false),
        }
    };
    if finished {
        // The worker signalled completion before the cutoff; joining it now is
        // an immediate no-op. A worker that missed the cutoff is left owned by
        // its own counter instead of an unbounded join here.
        join_write_worker(worker);
    }
    outcome
}

fn join_write_worker(worker: thread::JoinHandle<()>) {
    let _ = worker.join();
}

fn terminate_owned(owned: &OwnedProcess) {
    owned.cancel.cancel();
    let _ = owned.handle.shutdown();
}

fn native_process_state(snap: &ProcessSnapshot) -> NativeProcessState {
    if snap.running {
        NativeProcessState::Running
    } else if snap.signaled {
        NativeProcessState::Signaled {
            signal: snap.signal.unwrap_or(0),
        }
    } else if snap.unknown {
        NativeProcessState::Unknown
    } else {
        NativeProcessState::Exited {
            code: snap.exit_code,
        }
    }
}

fn snapshot(
    handle: &BoundedProcessHandle,
    id: &str,
    offset: Option<u64>,
    limit: Option<usize>,
) -> ProcessSnapshot {
    let mut stdout = match offset {
        Some(offset) => handle.stdout_snapshot_from(offset),
        None => handle.stdout_snapshot(),
    };
    let mut stderr = match offset {
        Some(offset) => handle.stderr_snapshot_from(offset),
        None => handle.stderr_snapshot(),
    };
    if let Some(limit) = limit {
        stdout = truncate_log_snapshot(stdout, limit);
        stderr = truncate_log_snapshot(stderr, limit);
    }
    let status = handle.terminal_status();
    let running = status.is_none();
    let signaled = matches!(status, Some(ProcessStatus::Signaled { .. }));
    let unknown = matches!(status, Some(ProcessStatus::Unknown));
    ProcessSnapshot {
        handle: id.to_string(),
        running,
        exit_code: status.and_then(ProcessStatus::exit_code),
        signal: status.and_then(ProcessStatus::signal),
        stdout: String::from_utf8_lossy(&stdout.bytes).into_owned(),
        stderr: String::from_utf8_lossy(&stderr.bytes).into_owned(),
        stdout_bytes: stdout.bytes.clone(),
        stderr_bytes: stderr.bytes.clone(),
        truncated: stdout.truncated || stderr.truncated,
        stdout_cursor: ProcessLogCursor {
            offset: stdout.offset,
            next_offset: stdout.next_offset,
            truncated: stdout.truncated,
            gap: stdout.gap,
            eof: stdout.eof,
        },
        stderr_cursor: ProcessLogCursor {
            offset: stderr.offset,
            next_offset: stderr.next_offset,
            truncated: stderr.truncated,
            gap: stderr.gap,
            eof: stderr.eof,
        },
        signaled,
        unknown,
        deadline_elapsed: false,
        cancelled: false,
    }
}

fn truncate_log_snapshot(snapshot: LogSnapshot, limit: usize) -> LogSnapshot {
    if snapshot.bytes.len() <= limit {
        return snapshot;
    }
    let mut bytes = snapshot.bytes;
    bytes.truncate(limit);
    LogSnapshot {
        bytes,
        offset: snapshot.offset,
        next_offset: snapshot.offset.saturating_add(limit as u64),
        truncated: true,
        gap: snapshot.gap,
        eof: false,
    }
}

fn map_process_error(error: BoundedProcessError) -> CapabilityError {
    let code = match error {
        BoundedProcessError::DeadlineElapsed => "deadline_elapsed",
        BoundedProcessError::Cancelled => "cancelled",
        BoundedProcessError::InvalidRequest(_) => "invalid_request",
        BoundedProcessError::StdinClosed => "stdin_closed",
        BoundedProcessError::StdinTooLarge => "budget_exceeded",
        BoundedProcessError::ShuttingDown => "closing",
        BoundedProcessError::Publication(error) => return CapabilityError::from(error),
        _ => "process_failed",
    };
    CapabilityError::new(code, error.to_string())
}

#[cfg(test)]
mod stdin_close_observation_tests {
    use super::*;

    #[test]
    fn observation_retention_is_bounded_and_fifo() {
        let mut observations = StdinCloseObservations::default();
        let base = Instant::now();
        for index in 0..MAX_STDIN_CLOSE_OBSERVATIONS + 8 {
            observations.record(
                format!("handle-{index}"),
                base + Duration::from_millis(index as u64),
            );
        }
        assert_eq!(
            observations.cutoffs.len(),
            MAX_STDIN_CLOSE_OBSERVATIONS,
            "the observation record must stay bounded"
        );
        assert!(
            observations.get("handle-0").is_none(),
            "the oldest observation must be evicted first"
        );
        assert!(
            observations
                .get(&format!("handle-{}", MAX_STDIN_CLOSE_OBSERVATIONS + 7))
                .is_some(),
            "the newest observation must be retained"
        );
        observations.record("handle-7".to_string(), base);
        assert_eq!(
            observations.cutoffs.len(),
            MAX_STDIN_CLOSE_OBSERVATIONS,
            "updating an existing observation must not grow the record"
        );
    }
}
