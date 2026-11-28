//! Agent-owned confined filesystem and bounded process backends.
//!
//! Frozen core no longer exports these types. The implementations are vendored
//! from the last SHA that published them so capability behavior stays intact.

#![allow(dead_code)]
#![allow(clippy::result_large_err)]

pub mod bounded_process;
pub mod confined_fs;
#[cfg(target_os = "linux")]
pub mod exec_gate;
mod shared;

pub use bounded_process::{
    BoundedProcess, BoundedProcessError, BoundedProcessHandle, BoundedProcessRequest,
    CancellationToken, LogSnapshot, MAX_OUTPUT_BYTES, MAX_STDIN_BYTES, MAX_TIMEOUT, ProcessStatus,
    fail_next_pidfd_opens_for_test,
};
pub use confined_fs::{
    ConfinedFileType, ConfinedFsError, ConfinedFsErrorKind, ConfinedFsLimits, ConfinedFsRoot,
    ConfinedMetadata, ConfinedObservedIdentity, ConfinedPublicationState, MAX_COMPONENT_BYTES,
    MAX_ENUM_ENTRIES, MAX_READ_BYTES, MAX_WRITE_BYTES,
};
#[cfg(target_os = "linux")]
pub use exec_gate::run_if_requested as run_exec_gate_if_requested;
