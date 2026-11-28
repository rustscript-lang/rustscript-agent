//! Generic Rust capabilities: lifecycle tokens, confined IO, and host adapters.

pub mod artifacts;
pub mod filesystem;
pub mod host;
pub mod lifecycle;
pub mod process;
pub mod types;

mod confined_io;
mod hash;
pub(crate) mod vm_io;

pub(crate) use hash::sha256_hex;

pub use artifacts::{ArtifactCapability, ArtifactLimits, ArtifactRef};
pub use filesystem::{
    FilesystemCapability, FilesystemLimits, FsDirEntry, FsList, FsMetadata, FsRead, FsWrite,
};
pub use host::{
    capability_error_envelope, error_envelope, parse_prepare_metadata, tool_commit, tool_prepare,
};
pub use lifecycle::{
    AllowAllApproval, AllowAllCallCancellation, ApprovalGate, CallCancellationSource,
    CallCancellationState, CallReceipt, CallSettlement, CallTerminalDecision, CallTerminalRequest,
    CancellationFlag, CapabilityLifecycle, CapabilityLifecycleBuilder, DurableToolLifecycle,
    ExecutionLease, GuardianApprovalGate, LifecycleClock, NativeArtifactIdentity,
    NativeEffectError, NativeEffectKind, NativeEffectOutcome, NativeEffectRecord,
    NativeEffectStatus, NativeIndeterminateEvidence, NativeObservedFileType,
    NativeObservedIdentity, NativeProcessOutcome, NativeProcessState, NativeWriteOutcome,
    NeverCancelled, PublicationPermit, PublishedTokenPolicy, SystemClock, TokenIssuer, UuidIssuer,
    positive_duration_ms,
};
pub(crate) use process::ManagedReapProof;
#[cfg(all(unix, any(test, feature = "workspace-io-fault")))]
pub use process::hold_reap_serial_for_test;
pub use process::{
    ProcessCapability, ProcessCleanupProof, ProcessLimits, ProcessLogCursor, ProcessSnapshot,
    ProcessSpawn, ProcessTableLimits, sweep_spawned_children,
};
#[cfg(any(test, feature = "workspace-io-fault"))]
pub use process::{clear_sweep_group_observer_for_test, set_sweep_group_observer_for_test};
#[cfg(any(test, feature = "workspace-io-fault"))]
pub use process::{registered_child_for_test, sweep_registered_child_for_test};
pub use types::{
    CapabilityError, CapabilityOwner, CapabilityRisk, CommitOutcome, DurableStarted,
    LifecycleError, LifecycleLimits, PrepareMetadata, PrepareOutcome, TokenClaims,
};
#[cfg(all(unix, any(test, feature = "workspace-io-fault")))]
pub use vm_io::bounded_process::pause_retained_reaper_for_test;
#[cfg(target_os = "linux")]
pub use vm_io::run_exec_gate_if_requested;
