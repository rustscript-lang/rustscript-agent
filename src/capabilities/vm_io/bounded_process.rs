//! Vendored from pd-vm `f9ca4143f8ba2f486e270347504c49f5ea846097` after the
//! frozen core SHA dropped the public confined-FS / bounded-process surface.
//! Guest ABI is unchanged; these types are agent capability backends only.

//! Bounded, argv-only child-process execution.
//!
//! This module owns the process lifecycle needed by foreground and background
//! callers. It deliberately uses `std::process::Command` with an argv vector;
//! command strings and shell expansion are outside this API.

#[cfg(all(test, unix))]
use std::cell::Cell;
use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::io::{Read, Write};
use std::ops::Deref;
use std::path::PathBuf;
use std::process::{Child, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use super::confined_fs::ConfinedDirectory;
#[cfg(target_os = "linux")]
use super::exec_gate;

use crate::capabilities::types::LifecycleError;

#[cfg(windows)]
use super::windows_process_tree::ProcessJob;
#[cfg(unix)]
use std::os::unix::process::CommandExt;
#[cfg(unix)]
use std::os::unix::process::ExitStatusExt;
#[cfg(windows)]
use std::os::windows::process::CommandExt;

/// Maximum number of argv entries accepted by [`BoundedProcessRequest`].
pub const MAX_ARG_COUNT: usize = 256;
/// Maximum byte length of one argv entry.
pub const MAX_ARG_ITEM_BYTES: usize = 16 * 1024;
/// Maximum combined byte length of all argv entries.
pub const MAX_ARG_TOTAL_BYTES: usize = 256 * 1024;
/// Maximum number of explicitly supplied environment entries.
pub const MAX_ENV_COUNT: usize = 128;
/// Maximum byte length of an environment key.
pub const MAX_ENV_KEY_BYTES: usize = 256;
/// Maximum byte length of an environment value.
pub const MAX_ENV_VALUE_BYTES: usize = 16 * 1024;
/// Maximum combined byte length of environment keys and values.
pub const MAX_ENV_TOTAL_BYTES: usize = 256 * 1024;
/// Maximum initial stdin payload.
pub const MAX_STDIN_BYTES: usize = 16 * 1024 * 1024;
/// Maximum one-shot stdin write payload.
pub const MAX_STDIN_WRITE_BYTES: usize = 16 * 1024 * 1024;
/// Maximum accepted timeout or relative deadline.
pub const MAX_TIMEOUT: Duration = Duration::from_secs(60 * 60);
/// Maximum retained output across both streams.
pub const MAX_OUTPUT_BYTES: usize = 16 * 1024 * 1024;
/// Default request timeout.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);
/// Default per-stream and total output limit.
pub const DEFAULT_OUTPUT_BYTES: usize = 1024 * 1024;
/// Polling slice used by cancellable stdin/drainer/wait loops.
const WAIT_SLICE: Duration = Duration::from_millis(5);
/// Bound for joining workers and reaping a killed child after SIGKILL/Job.
const CLEANUP_GRACE: Duration = Duration::from_millis(200);
/// Absolute extension of the caller's sweep deadline during which a
/// reservation that publishes late is still drained, signalled and reaped.
/// The spawn fence is already latched, so the registry reaches quiescence at
/// the latest when every pre-fence reservation has published or dropped.
const LATE_PUBLISHER_GRACE: Duration = Duration::from_secs(1);
/// Poll slice used by the sweep while it waits for a late publication.
const LATE_PUBLISHER_POLL: Duration = Duration::from_millis(5);

static NEXT_PROCESS_HANDLE: AtomicU64 = AtomicU64::new(1);

/// Serializes every numeric process-group signal, and the `waitid(WNOWAIT)`
/// observation that decides whether the signal is safe, against every other
/// reaper of the same root.
///
/// `signal_owned_group` observes a root without reaping it and then signals the
/// numeric group `-pid`. If an ordinary `try_wait` reaped that same root in
/// between, the kernel could already have recycled the pid and, with it, the
/// group id, so the signal could hit an unrelated process. Both the exit sweep
/// and the ordinary cleanup path therefore take this lock around the whole
/// observation-plus-signal decision, and the sweep reaps the root inside the
/// same critical section.
static REAP_SERIAL: Mutex<()> = Mutex::new(());

/// How long an ownership-checked group signal waits for the reap lock.
///
/// The lock is only ever held across two syscalls. A caller that cannot take it
/// before its cleanup cutoff must not block past that cutoff: another reaper
/// owns the decision and signals the group itself.
fn reap_serial_before(cutoff: Instant) -> Option<MutexGuard<'static, ()>> {
    loop {
        match REAP_SERIAL.try_lock() {
            Ok(guard) => return Some(guard),
            // Poisoning is irrelevant: the lock protects ordering, not state.
            Err(std::sync::TryLockError::Poisoned(poisoned)) => return Some(poisoned.into_inner()),
            Err(std::sync::TryLockError::WouldBlock) => {
                let now = Instant::now();
                if now >= cutoff {
                    return None;
                }
                thread::sleep(Duration::from_millis(1).min(cutoff.saturating_duration_since(now)));
            }
        }
    }
}

/// Outcome of one ownership-checked group decision.
///
/// The four cases are disjoint on purpose: "the lock was not taken", "the
/// observation was inconclusive" and "the observation proved the root
/// released" must never collapse into one boolean. Only a proven `Signalled`
/// or `Released` decision may be used as the tree-cleanup proof.
#[cfg(unix)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum GroupDecision {
    /// The reap lock was not acquired before the caller's cutoff. No
    /// observation and no signal were performed.
    NotDecided,
    /// The non-reaping observation proved the exact root was still our
    /// unreaped child, so the numeric process-group signal was delivered.
    Signalled,
    /// The observation proved `ECHILD`: no unreaped child with this exact
    /// identity remains, so no numeric group signal was delivered.
    Released,
    /// The observation proved nothing (for example `EINTR`, or a pid that
    /// cannot be represented). No numeric group signal may be delivered, and
    /// the tree must stay pending for a later bounded attempt.
    Inconclusive,
}

/// What one non-reaping `waitid(WNOWAIT)` observation proved about a root.
#[cfg(unix)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RootOwnership {
    /// The unreaped child still exists (running or zombie), so its numeric pid
    /// and process-group id are still reserved.
    Unreaped,
    /// `ECHILD`: no unreaped child with this exact identity remains.
    Released,
    /// Any other result (for example `EINTR`) proved nothing. No numeric group
    /// operation may follow an unknown observation.
    Unknown,
}

/// Test-only: the one pid whose next ownership observation must appear
/// inconclusive.
///
/// Kept in-process next to the observation itself, so the forced result is
/// one-shot, bound to the fixture's own root and can never affect another
/// process. It is only compiled for in-crate tests.
#[cfg(all(test, unix))]
static INCONCLUSIVE_GROUP_OBSERVATION: Mutex<Option<u32>> = Mutex::new(None);

/// Test-only: make the next `waitid(WNOWAIT)` observation of `pid` report
/// `Unknown`, as an interrupted syscall would.
#[cfg(all(test, unix))]
fn force_inconclusive_group_observation_once_for_test(pid: u32) {
    *INCONCLUSIVE_GROUP_OBSERVATION
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(pid);
}

/// Test-only: consume the one-shot inconclusive observation for this exact
/// pid, if it was armed.
#[cfg(all(test, unix))]
fn take_inconclusive_group_observation_for_test(pid: libc::pid_t) -> bool {
    let Ok(pid) = u32::try_from(pid) else {
        return false;
    };
    let mut armed = INCONCLUSIVE_GROUP_OBSERVATION
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if armed.as_ref() == Some(&pid) {
        *armed = None;
        true
    } else {
        false
    }
}

/// One non-reaping ownership observation, exact through a pidfd on Linux when
/// one is available.
#[cfg(unix)]
fn observe_root_ownership(
    pid: libc::pid_t,
    pidfd: Option<std::os::unix::io::RawFd>,
) -> RootOwnership {
    #[cfg(all(test, unix))]
    if take_inconclusive_group_observation_for_test(pid) {
        // Forces the same state an interrupted `waitid` produces: nothing was
        // proven, so no numeric group operation may follow.
        return RootOwnership::Unknown;
    }
    #[cfg(target_os = "linux")]
    let (idtype, id) = match pidfd {
        Some(pidfd) => (libc::P_PIDFD, pidfd as libc::id_t),
        None => (libc::P_PID, pid as libc::id_t),
    };
    #[cfg(not(target_os = "linux"))]
    let (idtype, id) = {
        let _ = pidfd;
        (libc::P_PID, pid as libc::id_t)
    };
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    // SAFETY: `info` is a valid out-pointer. WNOHANG|WNOWAIT neither blocks
    // nor releases the child.
    let result = unsafe {
        libc::waitid(
            idtype,
            id,
            &mut info,
            libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
        )
    };
    if result == 0 {
        return RootOwnership::Unreaped;
    }
    match std::io::Error::last_os_error().raw_os_error() {
        Some(libc::ECHILD) => RootOwnership::Released,
        _ => RootOwnership::Unknown,
    }
}

/// The single place a process-group signal is sent, with the reap lock already
/// held.
///
/// The exit sweep and the ordinary process reaper both call this through
/// [`signal_owned_group`]. `waitid(WNOWAIT)` proves ownership: only a pid that
/// is still our unreaped child may name the group, because reaping the root
/// frees the pid and the kernel may then reuse the number for an unrelated
/// group. On Linux the observation uses the exact pidfd when one exists, so a
/// recycled numeric pid can never satisfy it. `ECHILD` therefore skips the
/// numeric signal; an unknown result (for example `EINTR`) also skips it
/// because nothing was proven. The pidfd signal is exact and is always
/// attempted, so a root released by another owner is still killed.
#[cfg(unix)]
fn signal_owned_group_locked(pid: u32, pidfd: Option<std::os::unix::io::RawFd>) -> GroupDecision {
    signal_owned_group_locked_with(pid, pidfd, true)
}

/// [`signal_owned_group_locked`] for the atomic worker/retained attempts.
///
/// Those attempts hold the registry lock as well as the reap lock, so the
/// test-only group observer is deferred until both locks have dropped. The
/// ordinary sweep and reclaim paths keep the pre-existing immediate
/// observation, whose blocking test depends on it.
#[cfg(unix)]
fn signal_owned_group_locked_quiet(
    pid: u32,
    pidfd: Option<std::os::unix::io::RawFd>,
) -> GroupDecision {
    signal_owned_group_locked_with(pid, pidfd, false)
}

#[cfg(unix)]
fn signal_owned_group_locked_with(
    pid: u32,
    pidfd: Option<std::os::unix::io::RawFd>,
    notify_observer: bool,
) -> GroupDecision {
    let Ok(raw) = libc::pid_t::try_from(pid) else {
        // A pid that cannot be represented proves nothing about the tree.
        // Never let cleanup treat this as a completed decision.
        return GroupDecision::Inconclusive;
    };
    #[cfg(not(any(test, feature = "workspace-io-fault")))]
    let _ = notify_observer;
    let ownership = observe_root_ownership(raw, pidfd);
    let owned = ownership == RootOwnership::Unreaped;
    if owned {
        #[cfg(any(test, feature = "workspace-io-fault"))]
        if notify_observer {
            note_group_signal_observed_for_test(pid);
        }
        // SAFETY: a negative pid names the process group created for this
        // child; ESRCH is expected if the group is already empty. The WNOWAIT
        // observation above proved this is still our unreaped child, and the
        // reap lock keeps it unreaped until this signal has been delivered.
        unsafe {
            libc::kill(-raw, libc::SIGKILL);
        }
        // Without a pidfd the exact per-pid signal is the only fallback on
        // platforms that do not have one.
        #[cfg(not(target_os = "linux"))]
        unsafe {
            libc::kill(raw, libc::SIGKILL);
        }
    }
    #[cfg(target_os = "linux")]
    if let Some(pidfd) = pidfd {
        // SAFETY: `pidfd` is an owned handle to this exact process; a recycled
        // pid cannot be signalled through it.
        unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                pidfd,
                libc::SIGKILL,
                std::ptr::null::<libc::c_void>(),
                0,
            );
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = pidfd;
    match ownership {
        RootOwnership::Unreaped => GroupDecision::Signalled,
        RootOwnership::Released => GroupDecision::Released,
        RootOwnership::Unknown => GroupDecision::Inconclusive,
    }
}

/// [`signal_owned_group_locked`] under the reap lock.
///
/// Returns the decision so a caller can tell "not owned" and "could not
/// observe" from a real signal or release.
#[cfg(unix)]
fn signal_owned_group(
    pid: u32,
    pidfd: Option<std::os::unix::io::RawFd>,
    cutoff: Instant,
) -> GroupDecision {
    let Some(_serial) = reap_serial_before(cutoff) else {
        return GroupDecision::NotDecided;
    };
    signal_owned_group_locked(pid, pidfd)
}

/// Result of one nonblocking, identity-checked reap observation.
#[cfg(unix)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ReapObservation {
    /// The exact child is gone: this call reaped it, or `ECHILD` proved that
    /// no unreaped child with this identity remains.
    Reaped,
    /// The child still exists, or the wait proved nothing (`EINTR` and every
    /// error other than `ECHILD`). Ownership must be kept.
    Unproven,
}

/// One nonblocking reap observation, exact through a pidfd on Linux when one
/// is available.
///
/// Only a real status result for this exact identity, or `ECHILD`, counts as
/// proof. `EINTR` is retried a bounded number of times and is never proof by
/// itself.
#[cfg(unix)]
fn wait_reaped_once(pid: u32, pidfd: Option<std::os::unix::io::RawFd>) -> ReapObservation {
    #[cfg(target_os = "linux")]
    if let Some(pidfd) = pidfd {
        let mut attempts = 0u8;
        loop {
            let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
            // SAFETY: `info` is a valid out-pointer. WEXITED|WNOHANG reaps a
            // terminal child through the exact pidfd without blocking.
            let result = unsafe {
                libc::waitid(
                    libc::P_PIDFD,
                    pidfd as libc::id_t,
                    &mut info,
                    libc::WEXITED | libc::WNOHANG,
                )
            };
            if result == 0 {
                return if unsafe { info.si_pid() } > 0 {
                    ReapObservation::Reaped
                } else {
                    ReapObservation::Unproven
                };
            }
            match std::io::Error::last_os_error().raw_os_error() {
                Some(libc::ECHILD) => return ReapObservation::Reaped,
                Some(libc::EINTR) if attempts < 8 => attempts += 1,
                _ => return ReapObservation::Unproven,
            }
        }
    }
    let Ok(raw) = libc::pid_t::try_from(pid) else {
        return ReapObservation::Unproven;
    };
    #[cfg(not(target_os = "linux"))]
    let _ = pidfd;
    let mut attempts = 0u8;
    loop {
        let mut status: libc::c_int = 0;
        // SAFETY: `raw` was recorded as our child; WNOHANG never blocks.
        let result = unsafe { libc::waitpid(raw, &mut status, libc::WNOHANG) };
        if result == raw {
            return ReapObservation::Reaped;
        }
        if result == 0 {
            return ReapObservation::Unproven;
        }
        match std::io::Error::last_os_error().raw_os_error() {
            Some(libc::ECHILD) => return ReapObservation::Reaped,
            Some(libc::EINTR) if attempts < 8 => attempts += 1,
            _ => return ReapObservation::Unproven,
        }
    }
}

/// Test-only: invoked by `signal_owned_group` while the reap serialization
/// lock is held, immediately before the numeric group signal.
///
/// Both the sweep and the ordinary reaper call it, so a test can count the
/// numeric group signals a root really received and prove that a group id which
/// was not proven ours was never signalled.
#[cfg(any(test, feature = "workspace-io-fault"))]
type SweepGroupObserver = Arc<dyn Fn(u32) + Send + Sync>;

#[cfg(any(test, feature = "workspace-io-fault"))]
static SWEEP_GROUP_OBSERVER: Mutex<Option<SweepGroupObserver>> = Mutex::new(None);

#[cfg(any(test, feature = "workspace-io-fault"))]
fn note_group_signal_observed_for_test(pid: u32) {
    let observer = SWEEP_GROUP_OBSERVER
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone();
    if let Some(observer) = observer {
        observer(pid);
    }
}

/// Test-only: install the group-observation observer. `None` clears it.
#[cfg(any(test, feature = "workspace-io-fault"))]
#[doc(hidden)]
pub fn set_sweep_group_observer_for_test(observer: Option<SweepGroupObserver>) {
    *SWEEP_GROUP_OBSERVER
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = observer;
}

/// Process-wide record of every OS child between the spawn syscall and the
/// owning handle's drop.
///
/// The process table can legitimately show only a reservation while a worker
/// owns a just-spawned child, and `process::exit` cannot wait for that worker
/// to convert the reservation into a killable record. This registry is the
/// independent guarantee: each pid (with a Linux pidfd, so a recycled pid can
/// never be signalled) is recorded at the OS spawn, and the exit sweep can
/// signal and reap it directly.
///
/// The registry is also the spawn fence. A worker reserves an in-flight slot
/// before the syscall, records the pid immediately after it, and publishes the
/// reservation once the child is fully owned. Every reservation carries one
/// explicit state record under one lock, so the sweep, the publisher and the
/// destructor always agree about who owns a child. The sweep latches `closing`,
/// waits for every in-flight reservation to record or publish, drains the
/// recorded children, and only then signals them. A spawn that starts after the
/// latch never reaches the syscall, and a child that exists is always visible
/// to the sweep before it exits.
mod spawn_registry {
    // `Registry` and its reservation map are platform-independent state; only
    // the pidfd/entry helpers are Unix-gated. Keeping this import unconditional
    // is what lets the Windows build use the same registry.
    use std::collections::HashMap;
    #[cfg(any(test, feature = "workspace-io-fault"))]
    use std::io::Write;
    use std::sync::{Condvar, OnceLock};
    use std::time::{Duration, Instant};

    #[cfg(all(test, unix))]
    use super::AtomicUsize;
    #[cfg(unix)]
    use super::MutexGuard;
    use super::{AtomicU64, Mutex, Ordering, thread};

    #[cfg(target_os = "linux")]
    use std::os::fd::{FromRawFd, OwnedFd};

    /// Test-only: announce that the exit sweep reached the registry.
    ///
    /// The fault feature gates the hook; a production build never compiles a
    /// file write into the sweep.
    #[cfg(any(test, feature = "workspace-io-fault"))]
    pub(super) fn note_sweep_started_for_test() {
        if let Some(path) = std::env::var_os("RUSTSCRIPT_AGENT_TEST_SWEEP_MARKER") {
            let _ = std::fs::write(path, b"started");
        }
    }

    /// Test-only: park a worker between the successful OS spawn and the
    /// recording of its pid.
    ///
    /// This is the narrowest ownership window: the child exists but the
    /// registry cannot name it yet. The hook is inert unless the process was
    /// started with the park-file environment variable.
    #[cfg(any(test, feature = "workspace-io-fault"))]
    pub(crate) fn pause_between_spawn_and_record_for_test(pid: u32) {
        let Some(park) = std::env::var_os("RUSTSCRIPT_AGENT_TEST_SPAWN_BEFORE_RECORD_PARK_FILE")
        else {
            return;
        };
        // One-shot, like the post-record hook, so later spawns of the same
        // process proceed normally.
        if std::path::Path::new(&park).exists() {
            return;
        }
        if std::fs::write(&park, pid.to_string()).is_err() {
            return;
        }
        let Some(release) =
            std::env::var_os("RUSTSCRIPT_AGENT_TEST_SPAWN_BEFORE_RECORD_RELEASE_FILE")
        else {
            return;
        };
        let deadline = Instant::now() + Duration::from_secs(30);
        while !std::path::Path::new(&release).exists() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
    }

    /// Test-only: park a worker after its pid is recorded and before the
    /// pre-exec gate is released.
    ///
    /// This is the registration-to-release seam: the exit sweep can drain the
    /// reservation and terminate the still-parked gate, after which the
    /// worker's release write fails. The worker must not signal or reap a
    /// reservation the sweep owns. Inert unless the process was started with
    /// the park-file variable.
    #[cfg(all(target_os = "linux", any(test, feature = "workspace-io-fault")))]
    pub(crate) fn pause_between_record_and_release_for_test(pid: u32) {
        let Some(park) = std::env::var_os("RUSTSCRIPT_AGENT_TEST_SPAWN_BEFORE_RELEASE_PARK_FILE")
        else {
            return;
        };
        // One-shot, like the other spawn hooks, so later spawns proceed.
        if std::path::Path::new(&park).exists() {
            return;
        }
        if std::fs::write(&park, pid.to_string()).is_err() {
            return;
        }
        let Some(release) =
            std::env::var_os("RUSTSCRIPT_AGENT_TEST_SPAWN_BEFORE_RELEASE_RELEASE_FILE")
        else {
            return;
        };
        let deadline = Instant::now() + Duration::from_secs(30);
        while !std::path::Path::new(&release).exists() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
    }

    /// Test-only: park a worker after its pid is recorded and before it
    /// publishes the reservation.
    ///
    /// This is the window in which the exit sweep can drain and reap the child
    /// while the worker still holds an unpublished reservation. The hook is
    /// inert unless the process was started with the park-file environment
    /// variable.
    #[cfg(any(test, feature = "workspace-io-fault"))]
    pub(crate) fn pause_between_spawn_and_publish_for_test(pid: u32) {
        let Some(park) = std::env::var_os("RUSTSCRIPT_AGENT_TEST_SPAWN_PARK_FILE") else {
            return;
        };
        // One-shot: the first spawn parks, later spawns of the same process
        // proceed. That lets a test park one reservation while still starting
        // ordinary children that must be visible to the sweep.
        if std::path::Path::new(&park).exists() {
            return;
        }
        if std::fs::write(&park, pid.to_string()).is_err() {
            return;
        }
        let Some(release) = std::env::var_os("RUSTSCRIPT_AGENT_TEST_SPAWN_RELEASE_FILE") else {
            return;
        };
        let deadline = Instant::now() + Duration::from_secs(15);
        while !std::path::Path::new(&release).exists() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
    }

    /// Test-only: park a worker after it observed that it still owned the
    /// exact reservation, but before the atomic ownership-checked reap
    /// decision.
    ///
    /// This reproduces the inverse ordering: the worker was eligible first,
    /// and only then did the exit sweep claim the record. The atomic attempt
    /// must revalidate and leave the sweep's still-unreaped child untouched.
    /// Inert unless the process was started with the park-file variables.
    #[cfg(any(test, feature = "workspace-io-fault"))]
    fn pause_between_eligibility_and_cleanup_for_test(pid: u32) {
        let Some(park) = std::env::var_os("RUSTSCRIPT_AGENT_TEST_OWNED_CLEANUP_PARK_FILE") else {
            return;
        };
        // One-shot, like the other spawn hooks, so later spawns proceed.
        if std::path::Path::new(&park).exists() {
            return;
        }
        if std::fs::write(&park, pid.to_string()).is_err() {
            return;
        }
        let Some(release) = std::env::var_os("RUSTSCRIPT_AGENT_TEST_OWNED_CLEANUP_RELEASE_FILE")
        else {
            return;
        };
        let deadline = Instant::now() + Duration::from_secs(30);
        while !std::path::Path::new(&release).exists() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
    }

    /// Where one spawn reservation is in the ownership lifecycle.
    ///
    /// A reservation moves in one direction. The state is the single source of
    /// truth for who owns the child, so "in flight", "recorded but not
    /// published" and "sweepable" can never disagree the way separate counters
    /// and sets did.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum ReservationState {
        /// The fence admitted the spawn. The syscall may still be running, and
        /// no pid is recorded yet.
        InFlight,
        /// The pid is recorded and sweep-visible; the worker has not published.
        Recorded,
        /// The worker published. Its registration owns the child.
        Published,
        /// The sweep drained this pid and owns the tombstone. A late publisher
        /// must neither recreate the entry nor reopen a pidfd for a pid that
        /// may already have been recycled.
        Drained,
        /// The final drain gave up on this reservation before it recorded a
        /// pid. Only its publisher can still name the child, so the publisher
        /// owns the cleanup.
        Abandoned,
    }

    /// One reservation's complete ownership record.
    struct Reservation {
        state: ReservationState,
        pid: Option<u32>,
        #[cfg(target_os = "linux")]
        pidfd: Option<OwnedFd>,
    }

    impl Reservation {
        fn new() -> Self {
            Self {
                state: ReservationState::InFlight,
                pid: None,
                #[cfg(target_os = "linux")]
                pidfd: None,
            }
        }

        /// Records the just-spawned pid without changing an already abandoned
        /// disposition.
        fn record_pid(&mut self, pid: u32) {
            self.pid = Some(pid);
            #[cfg(target_os = "linux")]
            {
                // Keep the pidfd opened at the spawn; only retry a handle whose
                // acquisition failed.
                if self.pidfd.is_none() {
                    self.pidfd = open_pidfd(pid);
                }
            }
            if self.state == ReservationState::InFlight {
                self.state = ReservationState::Recorded;
            }
        }

        /// Turns this record into a drained tombstone and returns the exact
        /// child the caller must signal and reap.
        #[cfg(unix)]
        fn take_entry(&mut self) -> Option<Entry> {
            self.state = ReservationState::Drained;
            let pid = self.pid.take()?;
            Some(Entry {
                pid,
                #[cfg(target_os = "linux")]
                pidfd: self.pidfd.take(),
            })
        }

        fn has_live_pid(&self) -> bool {
            self.pid.is_some()
                && matches!(
                    self.state,
                    ReservationState::Recorded | ReservationState::Published
                )
        }
    }

    /// Why [`SpawnReservation::publish`] stopped owning the child.
    enum PublishDisposition {
        Published,
        /// The record was already a drained tombstone.
        AlreadyDrained,
        /// The final drain abandoned the reservation; publish terminates the
        /// child it can name.
        CleanUpHere,
    }

    struct Registry {
        /// One ownership record per reservation. A drained record stays as a
        /// tombstone until its publisher observes it or its registration drops.
        reservations: HashMap<u64, Reservation>,
        /// Latched by the first exit sweep. No later spawn may cross the
        /// syscall once this is set.
        closing: bool,
    }

    impl Registry {
        /// Takes every sweepable pid out of its record, leaving a tombstone.
        #[cfg(unix)]
        fn drain_recorded(&mut self) -> Vec<Entry> {
            let mut entries = Vec::new();
            for record in self.reservations.values_mut() {
                if !matches!(
                    record.state,
                    ReservationState::Recorded | ReservationState::Published
                ) {
                    continue;
                }
                if let Some(entry) = record.take_entry() {
                    entries.push(entry);
                }
            }
            entries
        }

        /// True when no record still owns a live child or an unrecorded
        /// reservation. Tombstones are dispositions, not owners.
        #[cfg(unix)]
        fn is_quiescent(&self) -> bool {
            self.reservations.values().all(|record| {
                matches!(
                    record.state,
                    ReservationState::Drained | ReservationState::Abandoned
                )
            })
        }

        /// The hard-cap drain: every recorded pid is drained, every reservation
        /// that never recorded one is abandoned, and each reservation receives
        /// exactly one disposition.
        #[cfg(unix)]
        fn drain_and_abandon(&mut self) -> (Vec<Entry>, usize) {
            let entries = self.drain_recorded();
            let mut abandoned = 0usize;
            for record in self.reservations.values_mut() {
                if record.state == ReservationState::InFlight {
                    record.state = ReservationState::Abandoned;
                    abandoned = abandoned.saturating_add(1);
                }
            }
            (entries, abandoned)
        }
    }

    #[cfg(unix)]
    struct Entry {
        pid: u32,
        #[cfg(target_os = "linux")]
        pidfd: Option<OwnedFd>,
    }

    pub(crate) struct SpawnRegistration {
        id: u64,
    }

    /// What this worker did with a child whose gate release failed.
    #[cfg(unix)]
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub(crate) enum FailedReleaseCleanup {
        /// This worker owned the exact reservation and proved the reap.
        Reaped,
        /// This worker owned it but could not prove the reap; the record and
        /// child were handed to the retained reaper and remain sweep-visible.
        Retained,
        /// Another owner already held the exact reservation. This worker must
        /// not signal or reap it.
        Transferred,
    }

    /// Whether these record fields still name the exact child this worker is
    /// allowed to clean up.
    #[cfg(unix)]
    fn recorded_child_is_owned(
        state: ReservationState,
        recorded_pid: Option<u32>,
        pid: u32,
    ) -> bool {
        state == ReservationState::Recorded && recorded_pid == Some(pid)
    }

    /// Whether these record fields still name the exact published child this
    /// retained reclaimer is allowed to touch.
    #[cfg(unix)]
    fn published_child_is_owned(
        state: ReservationState,
        recorded_pid: Option<u32>,
        pid: u32,
    ) -> bool {
        state == ReservationState::Published && recorded_pid == Some(pid)
    }

    /// The exact pidfd a registry record owns, if this platform has one.
    #[cfg(all(unix, target_os = "linux"))]
    fn record_pidfd(record: &Reservation) -> Option<std::os::unix::io::RawFd> {
        record.pidfd.as_ref().map(std::os::fd::AsRawFd::as_raw_fd)
    }

    /// Non-Linux Unix has no pidfd; numeric fallbacks are gated here.
    #[cfg(all(unix, not(target_os = "linux")))]
    fn record_pidfd(_record: &Reservation) -> Option<std::os::unix::io::RawFd> {
        None
    }

    /// Result of one atomic ownership-checked reap attempt.
    ///
    /// The worker and the retained reclaimer share this protocol: take the
    /// reap serialization lock first, then the registry lock, revalidate the
    /// exact reservation, perform only nonblocking syscalls, and transition
    /// the registry before either lock drops.
    #[cfg(unix)]
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum OwnedReapAttempt {
        /// This attempt owned the exact record, proved the child gone and
        /// retired the record in the same critical section.
        Reaped,
        /// Another owner (normally the exit sweep) already claimed the exact
        /// record. No numeric group signal and no reap were performed.
        NotOwned,
        /// The exact record was still owned, but the attempt could not prove
        /// the reap. The record keeps ownership so it can be published into
        /// the retained reclaimer or claimed by the sweep.
        Unproven,
    }

    /// One atomic nonblocking reap attempt for a gate-failure worker.
    ///
    /// Lock order is fixed: `REAP_SERIAL` then the spawn registry. The exit
    /// sweep may claim a record while holding only the registry lock, but no
    /// path takes `REAP_SERIAL` while holding that lock: `drain_entries`
    /// returns its batch before signalling, and `publish`, `clean_up_abandoned`
    /// and `sweep_pid` all drop the registry guard before their cleanup.
    /// Holding both locks therefore excludes a sweep claim from the exact
    /// revalidation through the nonblocking signal, the wait and the
    /// transition below.
    ///
    /// A proven reap removes the record before either lock drops, so a sweep
    /// can never inherit a stale record. An unproven attempt leaves the record
    /// `Recorded`. A lost record performs no numeric operation at all. No
    /// wait, sleep, callback or test hook runs under either lock.
    #[cfg(unix)]
    fn attempt_recorded_reap(id: u64, pid: u32, cutoff: Instant) -> OwnedReapAttempt {
        let (outcome, group_signalled) = {
            let Some(pair) = acquire_reap_pair(cutoff) else {
                return OwnedReapAttempt::Unproven;
            };
            let _serial = pair._serial;
            let mut state = pair.state;
            let Some(record) = state.reservations.get_mut(&id) else {
                return OwnedReapAttempt::NotOwned;
            };
            if !recorded_child_is_owned(record.state, record.pid, pid) {
                return OwnedReapAttempt::NotOwned;
            }
            let pidfd = record_pidfd(record);
            let decision = super::signal_owned_group_locked_quiet(pid, pidfd);
            let outcome = if decision == super::GroupDecision::Released
                || (decision == super::GroupDecision::Signalled
                    && super::wait_reaped_once(pid, pidfd) == super::ReapObservation::Reaped)
            {
                state.reservations.remove(&id);
                OwnedReapAttempt::Reaped
            } else {
                OwnedReapAttempt::Unproven
            };
            (outcome, decision == super::GroupDecision::Signalled)
        };
        #[cfg(any(test, feature = "workspace-io-fault"))]
        if group_signalled {
            super::note_group_signal_observed_for_test(pid);
        }
        #[cfg(not(any(test, feature = "workspace-io-fault")))]
        let _ = group_signalled;
        outcome
    }

    /// A spawn that crossed the fence and may already own an OS child.
    ///
    /// The reservation becomes sweep-visible at [`Self::record_spawned`],
    /// immediately after the syscall and before any callback or publication,
    /// so a worker that never reaches [`Self::publish`] cannot hide a live
    /// child from the exit sweep.
    pub(crate) struct SpawnReservation {
        id: u64,
        published: bool,
    }

    static NEXT_REGISTRATION: AtomicU64 = AtomicU64::new(1);
    static REGISTRY: OnceLock<Mutex<Registry>> = OnceLock::new();
    static WAKE: Condvar = Condvar::new();

    fn registry() -> &'static Mutex<Registry> {
        REGISTRY.get_or_init(|| {
            Mutex::new(Registry {
                reservations: HashMap::new(),
                closing: false,
            })
        })
    }

    /// Number of times a reap-pair acquisition found the registry held and
    /// released the reap lock instead of blocking under it.
    #[cfg(all(test, unix))]
    static REAP_PAIR_CONTENTIONS: AtomicUsize = AtomicUsize::new(0);

    /// The fixed `REAP_SERIAL` -> spawn registry lock pair, held together.
    ///
    /// The registry guard is intentionally declared first so it is released
    /// first when the pair drops.
    #[cfg(unix)]
    struct ReapPair {
        state: MutexGuard<'static, Registry>,
        _serial: MutexGuard<'static, ()>,
    }

    /// Acquires the reap serialization lock and then the registry, never
    /// blocking on the registry while the reap lock is held.
    ///
    /// The registry may be held by a publisher or the exit sweep for longer
    /// than this attempt's cutoff. Blocking on it under `REAP_SERIAL` would
    /// stall every other group decision, so a contended registry drops the
    /// reap lock first and the pair is retried under the original cutoff.
    /// `None` means the cutoff expired without both locks; no record, signal
    /// or reap was touched. Poisoning is irrelevant on either lock: both
    /// protect ordering and records, not invariants that a panic can break.
    #[cfg(unix)]
    fn acquire_reap_pair(cutoff: Instant) -> Option<ReapPair> {
        loop {
            let serial = super::reap_serial_before(cutoff)?;
            match registry().try_lock() {
                Ok(state) => {
                    return Some(ReapPair {
                        state,
                        _serial: serial,
                    });
                }
                Err(std::sync::TryLockError::Poisoned(poisoned)) => {
                    return Some(ReapPair {
                        state: poisoned.into_inner(),
                        _serial: serial,
                    });
                }
                Err(std::sync::TryLockError::WouldBlock) => {
                    #[cfg(all(test, unix))]
                    REAP_PAIR_CONTENTIONS.fetch_add(1, Ordering::SeqCst);
                    // Drop the reap lock before any wait: a contender on the
                    // registry must never block the shared group decision.
                    drop(serial);
                    let now = Instant::now();
                    if now >= cutoff {
                        return None;
                    }
                    thread::sleep(
                        Duration::from_millis(1).min(cutoff.saturating_duration_since(now)),
                    );
                }
            }
        }
    }

    /// Reserves one in-flight spawn slot, or returns `None` when the exit
    /// sweep already closed the fence.
    pub(crate) fn begin_spawn() -> Option<SpawnReservation> {
        let mut state = registry()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if state.closing {
            return None;
        }
        let id = NEXT_REGISTRATION.fetch_add(1, Ordering::Relaxed);
        state.reservations.insert(id, Reservation::new());
        Some(SpawnReservation {
            id,
            published: false,
        })
    }

    impl SpawnReservation {
        /// Makes the just-spawned pid visible to the exit sweep.
        ///
        /// Runs immediately after `child.id()` and before any `on_spawned`
        /// callback or publication, so the sweep can signal and reap the raw
        /// child even while this worker is parked and never publishes.
        ///
        /// When the final drain already gave up on this reservation, the child
        /// is terminated here instead: the reservation is `Abandoned`, and this
        /// publisher is the only owner that can still name it.
        #[cfg(unix)]
        pub(crate) fn record_spawned(&mut self, pid: u32) -> bool {
            let abandoned = {
                let mut state = registry()
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let Some(record) = state.reservations.get_mut(&self.id) else {
                    // The record was drained or released while this worker was
                    // outside the registry. Never recreate an entry from a pid
                    // this reservation no longer owns.
                    return false;
                };
                record.record_pid(pid);
                record.state == ReservationState::Abandoned
            };
            if abandoned {
                self.clean_up_abandoned();
                false
            } else {
                WAKE.notify_all();
                true
            }
        }

        #[cfg(not(unix))]
        pub(crate) fn record_spawned(&mut self, _pid: u32) -> bool {
            true
        }

        /// Removes this reservation's record after its child was reaped by
        /// this same owner (a failed exec before publication).
        ///
        /// The child never published, so no other owner can still name it. A
        /// tombstone left by a concurrent final drain is removed here too.
        pub(crate) fn discard(mut self) {
            registry()
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .reservations
                .remove(&self.id);
            self.published = true;
        }

        /// A pure eligibility precheck, never authority for a numeric
        /// operation.
        ///
        /// The atomic attempt below revalidates the same reservation under the
        /// reap and registry locks, so a sweep claim between this snapshot and
        /// that attempt wins without any numeric signal or reap.
        #[cfg(unix)]
        fn reservation_still_recorded(&self, pid: u32) -> bool {
            registry()
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .reservations
                .get(&self.id)
                .is_some_and(|record| recorded_child_is_owned(record.state, record.pid, pid))
        }

        /// Cleans up the child after its gate release failed.
        ///
        /// The eligibility snapshot above only decides whether an attempt
        /// starts. The attempt itself is one atomic protocol under the reap and
        /// registry locks: it revalidates the exact reservation id/state/pid,
        /// performs only nonblocking syscalls, and retires a proven record
        /// before either lock drops. A drained record transfers the child to
        /// the exit sweep, and this worker must neither signal the numeric
        /// group nor reap it. When an owned attempt cannot prove the reap, the
        /// record is published into a registration and the child is handed to
        /// the retained reaper, so the sweep can still name it.
        #[cfg(unix)]
        pub(crate) fn clean_up_failed_release(
            mut self,
            pid: u32,
            child: super::Child,
            cutoff: Instant,
        ) -> FailedReleaseCleanup {
            if !self.reservation_still_recorded(pid) {
                // The drain took this exact record. Absence alone never proves
                // a reap, but the tombstone is enough to know another owner is
                // responsible. Do not recreate the entry.
                self.discard();
                return FailedReleaseCleanup::Transferred;
            }
            #[cfg(any(test, feature = "workspace-io-fault"))]
            pause_between_eligibility_and_cleanup_for_test(pid);
            match attempt_recorded_reap(self.id, pid, cutoff) {
                OwnedReapAttempt::Reaped => {
                    // The atomic attempt retired the record before either lock
                    // dropped. This marker only suppresses Drop's registry
                    // work for the already-removed reservation.
                    self.published = true;
                    FailedReleaseCleanup::Reaped
                }
                OwnedReapAttempt::NotOwned => {
                    // The sweep claimed the exact record; no numeric operation
                    // was performed and its ownership is intact.
                    self.discard();
                    FailedReleaseCleanup::Transferred
                }
                OwnedReapAttempt::Unproven => match self.publish(pid) {
                    Some(registration) => {
                        retain_unproven(pid, child, registration);
                        FailedReleaseCleanup::Retained
                    }
                    // The sweep drained the record between the unproven
                    // attempt and this publication; it owns the child now.
                    None => FailedReleaseCleanup::Transferred,
                },
            }
        }

        /// Terminates a child whose reservation the final drain abandoned.
        #[cfg(unix)]
        fn clean_up_abandoned(&self) {
            let entry = {
                let mut state = registry()
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                match state.reservations.get_mut(&self.id) {
                    Some(record) if record.state == ReservationState::Abandoned => {
                        record.take_entry()
                    }
                    _ => None,
                }
            };
            if let Some(entry) = entry {
                let cutoff = Instant::now() + super::CLEANUP_GRACE;
                signal_entry(&entry, cutoff);
                let _ = reap_entry(&entry, cutoff);
            }
            WAKE.notify_all();
        }

        /// Publishes the just-spawned pid and converts the reservation into a
        /// registry entry.
        ///
        /// The pid is already recorded, so the sweep observes the child whether
        /// or not this publisher ever runs.
        ///
        /// `None` means this reservation no longer owns the child: either the
        /// sweep drained it (a tombstone stays behind, so publish never
        /// recreates the entry or reopens a pidfd for a possibly recycled pid)
        /// or the final drain abandoned it and this publisher terminates the
        /// child before returning.
        pub(crate) fn publish(mut self, pid: u32) -> Option<SpawnRegistration> {
            let mut state = registry()
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            self.published = true;
            let Some(record) = state.reservations.get_mut(&self.id) else {
                drop(state);
                WAKE.notify_all();
                return None;
            };
            let disposition = match record.state {
                ReservationState::Drained => PublishDisposition::AlreadyDrained,
                ReservationState::Abandoned => {
                    record.record_pid(pid);
                    PublishDisposition::CleanUpHere
                }
                _ => {
                    record.record_pid(pid);
                    record.state = ReservationState::Published;
                    PublishDisposition::Published
                }
            };
            #[cfg(unix)]
            let unswept = matches!(disposition, PublishDisposition::CleanUpHere)
                .then(|| record.take_entry())
                .flatten();
            drop(state);
            WAKE.notify_all();
            match disposition {
                PublishDisposition::Published => Some(SpawnRegistration { id: self.id }),
                PublishDisposition::AlreadyDrained => None,
                PublishDisposition::CleanUpHere => {
                    #[cfg(unix)]
                    if let Some(entry) = unswept {
                        let cutoff = Instant::now() + super::CLEANUP_GRACE;
                        signal_entry(&entry, cutoff);
                        let _ = reap_entry(&entry, cutoff);
                    }
                    None
                }
            }
        }
    }

    impl Drop for SpawnReservation {
        fn drop(&mut self) {
            if self.published {
                return;
            }
            let mut state = registry()
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            match state.reservations.get(&self.id).map(|record| record.state) {
                // Nothing was recorded and no child is known: the marker and
                // its counter disappear in the same critical section.
                Some(ReservationState::InFlight) => {
                    state.reservations.remove(&self.id);
                }
                // A recorded pid names a real OS child. The record stays
                // sweepable; only the reservation marker is gone, and it was
                // never counted anywhere else.
                Some(ReservationState::Recorded) => {}
                // Published, drained and abandoned records are owned by their
                // registration, the sweep or the publisher.
                _ => {
                    state.reservations.remove(&self.id);
                }
            }
            drop(state);
            WAKE.notify_all();
        }
    }

    impl Drop for SpawnRegistration {
        fn drop(&mut self) {
            registry()
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .reservations
                .remove(&self.id);
        }
    }

    #[cfg(target_os = "linux")]
    fn open_pidfd(pid: u32) -> Option<OwnedFd> {
        let pid = libc::pid_t::try_from(pid).ok()?;
        // SAFETY: `pid` is a live child just returned by the OS spawn; flags 0
        // request a new pidfd owned exclusively by the caller.
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
        if fd < 0 {
            return None;
        }
        let fd = i32::try_from(fd).ok()?;
        // SAFETY: `fd` is a newly opened pidfd; from_raw_fd takes ownership.
        Some(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    /// Removes every visible entry. The caller signals them before waiting.
    ///
    /// Each drained record becomes a tombstone, so a publisher that arrives
    /// later observes the drain instead of recreating the entry.
    #[cfg(unix)]
    fn drain_entries() -> Vec<Entry> {
        registry()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .drain_recorded()
    }

    /// True when no entry and no in-flight reservation remains.
    ///
    /// Re-read after every wait: a reservation can publish while the sweep is
    /// waiting for another root, so a snapshot taken before that wait never
    /// proves quiescence.
    #[cfg(unix)]
    fn is_quiescent() -> bool {
        registry()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .is_quiescent()
    }

    /// Removes every visible entry and abandons every still-unrecorded
    /// reservation in one critical section.
    ///
    /// A publisher therefore either recorded its pid before this drain (and is
    /// in the returned batch, which the caller signals) or observes an
    /// `Abandoned` record and becomes the child's own cleanup owner. There is
    /// no third state in which a recorded pid is dropped unseen, and each
    /// reservation receives exactly one disposition.
    ///
    /// The returned count is the number of reservations that were abandoned
    /// without ever recording a pid: those are the only children this drain
    /// cannot name.
    #[cfg(unix)]
    fn drain_and_abandon() -> (Vec<Entry>, usize) {
        registry()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .drain_and_abandon()
    }

    /// The pidfd a registry entry owns, if this platform has one.
    #[cfg(unix)]
    fn entry_pidfd(entry: &Entry) -> Option<std::os::unix::io::RawFd> {
        #[cfg(target_os = "linux")]
        {
            entry.pidfd.as_ref().map(std::os::fd::AsRawFd::as_raw_fd)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = entry;
            None
        }
    }

    /// Signals one entry through the single ownership-checked helper.
    #[cfg(unix)]
    fn signal_entry(entry: &Entry, cutoff: Instant) {
        signal_owned(entry.pid, entry_pidfd(entry), cutoff);
    }

    /// Signals one already-proved child.
    ///
    /// The pidfd, when present, is the exact process handle; the numeric group
    /// signal is additionally guarded by the reap-lock ownership proof in
    /// [`super::signal_owned_group`].
    #[cfg(unix)]
    fn signal_owned(pid: u32, pidfd: Option<std::os::unix::io::RawFd>, cutoff: Instant) {
        let _ = super::signal_owned_group(pid, pidfd, cutoff);
    }

    /// Waits, bounded, for one signalled entry to disappear.
    ///
    /// Each iteration re-proves ownership and reaps the root under one
    /// acquisition of the reap lock, so no ordinary reaper can release the pid
    /// between a proof and the group signal, and this reap can never land in
    /// another reaper's proof window.
    #[cfg(unix)]
    fn reap_entry(entry: &Entry, cutoff: Instant) -> bool {
        reap_owned(entry.pid, entry_pidfd(entry), cutoff)
    }

    /// Waits, bounded, for one already-signalled child to disappear.
    ///
    /// Each iteration re-proves ownership and reaps the root under one
    /// acquisition of the reap lock, so no ordinary reaper can release the pid
    /// between a proof and the group signal, and this reap can never land in
    /// another reaper's proof window. A pidfd observation is exact where the
    /// platform has one, and only a real status or `ECHILD` counts as proof.
    #[cfg(unix)]
    fn reap_owned(pid: u32, pidfd: Option<std::os::unix::io::RawFd>, cutoff: Instant) -> bool {
        loop {
            #[cfg(any(test, feature = "workspace-io-fault"))]
            pause_sweep_reap_for_test(pid);
            let Some(_serial) = super::reap_serial_before(cutoff) else {
                return false;
            };
            let signal = super::signal_owned_group_locked(pid, pidfd);
            let reaped = signal == super::GroupDecision::Released
                || (signal == super::GroupDecision::Signalled
                    && super::wait_reaped_once(pid, pidfd) == super::ReapObservation::Reaped);
            drop(_serial);
            if reaped {
                // `pid` (reaped), or ECHILD (another owner already reaped
                // it): either way no child of this exact identity remains.
                return true;
            }
            let now = Instant::now();
            if now >= cutoff {
                return false;
            }
            thread::sleep(Duration::from_millis(5).min(cutoff.saturating_duration_since(now)));
        }
    }

    /// Signals and reaps every registered child. Returns the number whose
    /// disappearance could not be proven before the sweep's hard cap.
    ///
    /// The first call latches the spawn fence: new spawns are refused before
    /// their syscall, and reservations that already crossed the fence are
    /// waited for until they publish. The loop signals the entire visible batch
    /// *before* it waits on any root, then re-drains after the wait, so a
    /// reservation that publishes while one root is being reaped is signalled
    /// by the same loop instead of being counted and dropped. Quiescence is
    /// re-read after the wait, never taken from the pre-wait snapshot.
    ///
    /// At the hard cap `deadline + LATE_PUBLISHER_GRACE` one final drain runs
    /// under the registry lock: everything visible is signalled and reaped
    /// under a short grace before it is counted, and the latch hands any still
    /// unpublished reservation to its own publisher. A published pid is
    /// therefore never left unsignalled by this sweep.
    pub fn sweep(deadline: Instant) -> usize {
        #[cfg(any(test, feature = "workspace-io-fault"))]
        note_sweep_started_for_test();
        #[cfg(unix)]
        {
            let hard_deadline = deadline + super::LATE_PUBLISHER_GRACE;
            {
                let mut state = registry()
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                state.closing = true;
                WAKE.notify_all();
            }
            let mut unproven = 0usize;
            loop {
                let entries = drain_entries();
                // Signal the whole visible batch first. A wait on one root must
                // never delay the kill of another visible child.
                let signal_cutoff = Instant::now() + super::CLEANUP_GRACE;
                for entry in &entries {
                    signal_entry(entry, signal_cutoff);
                }
                let now = Instant::now();
                let reap_cutoff = if now < hard_deadline {
                    hard_deadline
                } else {
                    now + super::CLEANUP_GRACE
                };
                for entry in &entries {
                    if !reap_entry(entry, reap_cutoff) {
                        unproven = unproven.saturating_add(1);
                    }
                }
                if is_quiescent() {
                    break;
                }
                let now = Instant::now();
                if now >= hard_deadline {
                    // The cap bounds waiting, not cleanup. A reservation that
                    // published or recorded a pid during the wait above is
                    // drained here and signalled before anything is counted.
                    //
                    // Every visible root is signalled first and only then
                    // reaped: an early root's reap wait must not consume the
                    // shared grace before a later root has been signalled.
                    let (late, unrecorded) = drain_and_abandon();
                    let late_cutoff = Instant::now() + super::CLEANUP_GRACE;
                    for entry in &late {
                        signal_entry(entry, late_cutoff);
                    }
                    for entry in &late {
                        if !reap_entry(entry, late_cutoff) {
                            unproven = unproven.saturating_add(1);
                        }
                    }
                    // A reservation that never recorded a pid cannot be
                    // signalled here; its publisher cleans it up on publish.
                    unproven = unproven.saturating_add(unrecorded);
                    break;
                }
                let wait = hard_deadline
                    .saturating_duration_since(now)
                    .min(super::LATE_PUBLISHER_POLL);
                let state = registry()
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let _ = WAKE
                    .wait_timeout(state, wait)
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
            }
            unproven
        }
        #[cfg(not(unix))]
        {
            let _ = deadline;
            0
        }
    }

    #[cfg(unix)]
    pub fn sweep_pid(pid: u32, deadline: Instant) -> bool {
        let entry = {
            let mut state = registry()
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let id = state
                .reservations
                .iter()
                .find(|(_, record)| record.pid == Some(pid) && record.has_live_pid())
                .map(|(id, _)| *id);
            id.and_then(|id| state.reservations.get_mut(&id))
                .and_then(Reservation::take_entry)
        };
        entry.is_some_and(|entry| {
            signal_entry(&entry, deadline);
            reap_entry(&entry, deadline)
        })
    }

    #[cfg(not(unix))]
    pub fn sweep_pid(_pid: u32, _deadline: Instant) -> bool {
        false
    }

    /// A child whose owner could not prove its tree gone, retained together
    /// with the exact exit-sweep record that keeps naming it.
    ///
    /// The record is the ownership token: it is dropped only after a later
    /// bounded reaper proves the root gone, so a long-lived managed caller
    /// cannot accumulate unreachable forgotten registrations and the exit
    /// sweep can still see the tree until that proof exists.
    #[cfg(unix)]
    struct RetainedChild {
        pid: u32,
        child: super::Child,
        registration: SpawnRegistration,
    }

    /// One atomic nonblocking reap attempt for a retained child.
    ///
    /// This is the same protocol and lock order as [`attempt_recorded_reap`],
    /// but it revalidates the retained entry's exact `Published` registration
    /// id and pid. A sweep claim leaves a `Drained` tombstone, so the
    /// reclaimer performs no numeric signal and no reap and then drops the
    /// retained entry without disturbing the sweep's local ownership. A proven
    /// reap retires the record before either lock drops. No wait, sleep,
    /// callback or test hook runs under either lock.
    #[cfg(unix)]
    fn attempt_retained_reap(entry: &RetainedChild, cutoff: Instant) -> OwnedReapAttempt {
        let (outcome, group_signalled) = {
            let Some(pair) = acquire_reap_pair(cutoff) else {
                return OwnedReapAttempt::Unproven;
            };
            let _serial = pair._serial;
            let mut state = pair.state;
            let id = entry.registration.id;
            let Some(record) = state.reservations.get_mut(&id) else {
                return OwnedReapAttempt::NotOwned;
            };
            if !published_child_is_owned(record.state, record.pid, entry.pid) {
                return OwnedReapAttempt::NotOwned;
            }
            let pidfd = record_pidfd(record);
            let decision = super::signal_owned_group_locked_quiet(entry.pid, pidfd);
            let outcome = if decision == super::GroupDecision::Released
                || (decision == super::GroupDecision::Signalled
                    && super::wait_reaped_once(entry.pid, pidfd) == super::ReapObservation::Reaped)
            {
                state.reservations.remove(&id);
                OwnedReapAttempt::Reaped
            } else {
                OwnedReapAttempt::Unproven
            };
            (outcome, decision == super::GroupDecision::Signalled)
        };
        #[cfg(any(test, feature = "workspace-io-fault"))]
        if group_signalled {
            super::note_group_signal_observed_for_test(entry.pid);
        }
        #[cfg(not(any(test, feature = "workspace-io-fault")))]
        let _ = group_signalled;
        outcome
    }

    #[cfg(unix)]
    static RETAINED: Mutex<Vec<RetainedChild>> = Mutex::new(Vec::new());
    #[cfg(unix)]
    static RETAINED_WAKE: Condvar = Condvar::new();
    #[cfg(unix)]
    static RETAINED_REAPER: OnceLock<()> = OnceLock::new();
    /// Test-only: hold the reclaimer off a deterministically observable
    /// retained entry.
    #[cfg(all(unix, any(test, feature = "workspace-io-fault")))]
    static RETAINED_REAPER_PAUSED: super::AtomicBool = super::AtomicBool::new(false);

    /// Test-only: pause or resume the retained-child reclaimer.
    #[cfg(all(unix, any(test, feature = "workspace-io-fault")))]
    pub fn pause_retained_reaper_for_test(paused: bool) {
        RETAINED_REAPER_PAUSED.store(paused, Ordering::SeqCst);
        RETAINED_WAKE.notify_all();
    }

    /// Test-only: park the retained reclaimer after it selected one exact
    /// retained entry and before its atomic ownership-checked attempt.
    ///
    /// This is the retained-reaper equivalent of the worker eligibility seam:
    /// the reclaimer held a live registration first, and only then did the
    /// exit sweep claim the record. The atomic attempt must revalidate and
    /// leave the sweep's still-unreaped child untouched. Inert unless the
    /// process was started with the park-file variables.
    #[cfg(all(unix, any(test, feature = "workspace-io-fault")))]
    fn pause_retained_decision_for_test(pid: u32) {
        let Some(park) = std::env::var_os("RUSTSCRIPT_AGENT_TEST_RETAINED_DECISION_PARK_FILE")
        else {
            return;
        };
        // One-shot, like the other ownership seams.
        if std::path::Path::new(&park).exists() {
            return;
        }
        if std::fs::write(&park, pid.to_string()).is_err() {
            return;
        }
        let Some(release) =
            std::env::var_os("RUSTSCRIPT_AGENT_TEST_RETAINED_DECISION_RELEASE_FILE")
        else {
            return;
        };
        let deadline = Instant::now() + Duration::from_secs(30);
        while !std::path::Path::new(&release).exists() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
    }

    /// Test-only: record one retained attempt's ownership disposition.
    #[cfg(all(unix, any(test, feature = "workspace-io-fault")))]
    fn note_retained_attempt_for_test(pid: u32, disposition: &str) {
        let Some(path) = std::env::var_os("RUSTSCRIPT_AGENT_TEST_RETAINED_ATTEMPT_MARKER") else {
            return;
        };
        if let Ok(mut file) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
        {
            let _ = writeln!(file, "{pid} {disposition}");
        }
    }

    /// Starts the retained-child reclaimer exactly once after a successful
    /// start.
    ///
    /// A failed thread start must not latch: the entries stay in `RETAINED`
    /// (the exit sweep can still name them) and the next unproven teardown
    /// retries. The start mutex keeps concurrent first teardowns from spawning
    /// two reapers.
    #[cfg(unix)]
    fn start_reaper_once(once: &OnceLock<()>, start: impl FnOnce() -> std::io::Result<()>) -> bool {
        static START: Mutex<()> = Mutex::new(());
        if once.get().is_some() {
            return true;
        }
        let _serial = START
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if once.get().is_some() {
            return true;
        }
        match start() {
            Ok(()) => {
                let _ = once.set(());
                true
            }
            Err(_) => false,
        }
    }

    /// Hands an unproven child and its exit-sweep record to the reclaimer.
    ///
    /// The reclaimer retries the same ownership-checked group signal and reap
    /// as the exit sweep; the record and child disappear only after the root
    /// is proven gone. If the reclaimer thread cannot be started, the entries
    /// stay in the list and remain owned by the exit sweep; the next unproven
    /// teardown retries the start.
    #[cfg(unix)]
    pub(super) fn retain_unproven(pid: u32, child: super::Child, registration: SpawnRegistration) {
        RETAINED
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(RetainedChild {
                pid,
                child,
                registration,
            });
        start_reaper_once(&RETAINED_REAPER, || {
            thread::Builder::new()
                .name("bounded-process-retained-reaper".to_string())
                .spawn(reap_retained_children)
                .map(|_| ())
        });
        RETAINED_WAKE.notify_all();
    }

    #[cfg(unix)]
    fn reap_retained_children() {
        loop {
            let mut retained = RETAINED
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if retained.is_empty() {
                let _ = RETAINED_WAKE
                    .wait_timeout(retained, Duration::from_millis(50))
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                continue;
            }
            #[cfg(any(test, feature = "workspace-io-fault"))]
            if RETAINED_REAPER_PAUSED.load(Ordering::SeqCst) {
                drop(retained);
                thread::sleep(Duration::from_millis(10));
                continue;
            }
            let batch = std::mem::take(&mut *retained);
            drop(retained);
            let mut survivors = Vec::new();
            for entry in batch {
                #[cfg(any(test, feature = "workspace-io-fault"))]
                pause_retained_decision_for_test(entry.pid);
                // One bounded atomic attempt per entry: revalidation, the
                // group decision, the signal and the nonblocking reap all stay
                // under the shared reap serialization and registry locks.
                let attempt = attempt_retained_reap(&entry, Instant::now() + super::CLEANUP_GRACE);
                #[cfg(any(test, feature = "workspace-io-fault"))]
                note_retained_attempt_for_test(
                    entry.pid,
                    match attempt {
                        OwnedReapAttempt::Reaped => "reaped",
                        OwnedReapAttempt::NotOwned => "swept",
                        OwnedReapAttempt::Unproven => "retained",
                    },
                );
                match attempt {
                    // Proven gone, or the exit sweep claimed the exact record
                    // and now owns the child. Dropping this entry releases the
                    // registration (a no-op or a tombstone removal) and the
                    // retained pipes without any numeric process operation.
                    OwnedReapAttempt::Reaped | OwnedReapAttempt::NotOwned => drop(entry),
                    OwnedReapAttempt::Unproven => survivors.push(entry),
                }
            }
            let mut retained = RETAINED
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            retained.extend(survivors);
            let pending = !retained.is_empty();
            drop(retained);
            if pending {
                // Do not spin on a root that is still dying or stuck.
                thread::sleep(Duration::from_millis(100));
            }
        }
    }

    /// Whether `pid` still has a live exit-sweep record.
    pub fn contains(pid: u32) -> bool {
        registry()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .reservations
            .values()
            .any(|record| record.pid == Some(pid) && record.has_live_pid())
    }

    /// Test-only: park the sweep inside the reap wait for `pid`.
    ///
    /// This reproduces the window where one root consumes the sweep's remaining
    /// budget while another reservation publishes. Inert unless the process was
    /// started with the park-file variable.
    #[cfg(any(test, feature = "workspace-io-fault"))]
    fn pause_sweep_reap_for_test(pid: u32) {
        let Some(marker) = std::env::var_os("RUSTSCRIPT_AGENT_TEST_SWEEP_REAP_PARK_FILE") else {
            return;
        };
        // One-shot: an ordinary reaper sharing this helper must observe that
        // the sweep already owns the deterministic reap window instead of
        // parking on the same release. Existing single-reaper tests are
        // unaffected.
        if std::path::Path::new(&marker).exists() {
            return;
        }
        if std::fs::write(&marker, pid.to_string()).is_err() {
            return;
        }
        let Some(release) = std::env::var_os("RUSTSCRIPT_AGENT_TEST_SWEEP_REAP_RELEASE_FILE")
        else {
            return;
        };
        let deadline = Instant::now() + Duration::from_secs(30);
        while !std::path::Path::new(&release).exists() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
    }

    #[cfg(all(test, unix))]
    mod release_cleanup_tests {
        use super::*;

        #[test]
        fn only_a_still_recorded_exact_pid_may_be_cleaned_up() {
            assert!(recorded_child_is_owned(
                ReservationState::Recorded,
                Some(7),
                7
            ));
            assert!(!recorded_child_is_owned(
                ReservationState::Drained,
                Some(7),
                7
            ));
            assert!(!recorded_child_is_owned(
                ReservationState::Published,
                Some(7),
                7
            ));
            assert!(!recorded_child_is_owned(
                ReservationState::Abandoned,
                Some(7),
                7
            ));
            assert!(!recorded_child_is_owned(
                ReservationState::Recorded,
                Some(8),
                7
            ));
            assert!(!recorded_child_is_owned(
                ReservationState::Recorded,
                None,
                7
            ));
        }

        #[test]
        fn only_a_still_published_exact_pid_belongs_to_the_retained_reclaimer() {
            assert!(published_child_is_owned(
                ReservationState::Published,
                Some(7),
                7
            ));
            assert!(!published_child_is_owned(
                ReservationState::Recorded,
                Some(7),
                7
            ));
            assert!(!published_child_is_owned(
                ReservationState::Drained,
                Some(7),
                7
            ));
            assert!(!published_child_is_owned(
                ReservationState::Abandoned,
                Some(7),
                7
            ));
            assert!(!published_child_is_owned(
                ReservationState::Published,
                Some(8),
                7
            ));
            assert!(!published_child_is_owned(
                ReservationState::Published,
                None,
                7
            ));
        }

        #[test]
        fn a_failed_reaper_start_does_not_latch_and_retries_once() {
            let once = OnceLock::new();
            assert!(!start_reaper_once(&once, || Err(std::io::Error::from(
                std::io::ErrorKind::Other
            ))));
            assert!(
                once.get().is_none(),
                "a failed start must leave the reaper retryable"
            );
            assert!(start_reaper_once(&once, || Ok(())));
            assert!(once.get().is_some(), "the successful start must latch");
            assert!(start_reaper_once(&once, || panic!(
                "a started reaper must never be spawned twice"
            )));
        }
    }

    /// Both losing actors share one bounded lock-pair acquisition. A held
    /// registry must end an attempt at its cutoff, while the contender must
    /// never hold `REAP_SERIAL` across that wait.
    #[cfg(all(test, unix))]
    mod reap_pair_tests {
        use super::*;
        use std::os::unix::process::CommandExt;
        use std::process::{Child, Command, Stdio};

        /// Serializes the two tests that hold the process-global registry.
        static TEST_SERIAL: Mutex<()> = Mutex::new(());

        fn spawn_group_child() -> Child {
            let mut command = Command::new("/bin/sleep");
            command
                .arg("30")
                .process_group(0)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            command.spawn().expect("spawn a grouped reap-pair child")
        }

        fn reset_contention() {
            REAP_PAIR_CONTENTIONS.store(0, Ordering::SeqCst);
        }

        fn wait_for_contention() {
            let deadline = Instant::now() + Duration::from_secs(2);
            while REAP_PAIR_CONTENTIONS.load(Ordering::SeqCst) == 0 {
                assert!(
                    Instant::now() < deadline,
                    "the attempt never observed the held registry"
                );
                thread::sleep(Duration::from_millis(1));
            }
        }

        /// The contender may only hold the shared reap lock for the brief
        /// try-lock itself. If it blocks on the registry under that lock, this
        /// loop cannot acquire it while the registry stays held.
        fn assert_reap_lock_free_while_registry_held() {
            let deadline = Instant::now() + Duration::from_millis(750);
            loop {
                match super::super::REAP_SERIAL.try_lock() {
                    Ok(guard) => {
                        drop(guard);
                        return;
                    }
                    Err(std::sync::TryLockError::Poisoned(poisoned)) => {
                        drop(poisoned.into_inner());
                        return;
                    }
                    Err(std::sync::TryLockError::WouldBlock) => {
                        assert!(
                            Instant::now() < deadline,
                            "the contending attempt blocked the shared reap lock while the \
                             registry was held"
                        );
                    }
                }
                thread::sleep(Duration::from_millis(1));
            }
        }

        fn process_exists(pid: u32) -> bool {
            unsafe { libc::kill(pid as libc::pid_t, 0) == 0 }
        }

        fn assert_reaped(t: &str, pid: u32) {
            assert!(
                !process_exists(pid),
                "the retry must reap the owned child through {t}: pid={pid}"
            );
        }

        #[test]
        fn recorded_actor_returns_bounded_on_a_held_registry_and_keeps_the_record() {
            let _test_serial = TEST_SERIAL
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let Some(mut reservation) = begin_spawn() else {
                return;
            };
            let mut child = spawn_group_child();
            let pid = child.id();
            assert!(reservation.record_spawned(pid), "the child must record");
            let id = reservation.id;

            let held = registry()
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            reset_contention();
            let cutoff = Instant::now() + Duration::from_millis(200);
            let (tx, rx) = std::sync::mpsc::channel();
            let worker = thread::spawn(move || {
                let started = Instant::now();
                let attempt = attempt_recorded_reap(id, pid, cutoff);
                let _ = tx.send((attempt, started.elapsed()));
            });
            wait_for_contention();
            assert_reap_lock_free_while_registry_held();
            let (attempt, elapsed) = rx
                .recv_timeout(Duration::from_secs(2))
                .expect("a held registry must end the attempt at its cutoff");
            assert_eq!(
                attempt,
                OwnedReapAttempt::Unproven,
                "a timed-out pair must keep the record, never report a reap"
            );
            assert!(
                elapsed < Duration::from_millis(900),
                "the held-registry attempt escaped its cutoff: {elapsed:?}"
            );
            let record = held
                .reservations
                .get(&id)
                .expect("the recorded reservation must survive the timed-out attempt");
            assert_eq!(record.state, ReservationState::Recorded);
            assert_eq!(record.pid, Some(pid));
            worker.join().expect("recorded attempt thread");

            drop(held);
            let retry_deadline = Instant::now() + Duration::from_secs(2);
            let mut retried = OwnedReapAttempt::Unproven;
            while Instant::now() < retry_deadline {
                retried =
                    attempt_recorded_reap(id, pid, Instant::now() + Duration::from_millis(200));
                if retried == OwnedReapAttempt::Reaped {
                    break;
                }
                thread::sleep(Duration::from_millis(5));
            }
            assert_eq!(
                retried,
                OwnedReapAttempt::Reaped,
                "the bounded retry must reap the still-owned record"
            );
            assert!(
                !registry()
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .reservations
                    .contains_key(&id),
                "a proven reap must retire the record"
            );
            assert_reaped("the worker attempt", pid);
            drop(reservation);
            let _ = child.wait();
        }

        #[test]
        fn retained_actor_returns_bounded_on_a_held_registry_and_keeps_the_record() {
            let _test_serial = TEST_SERIAL
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let Some(mut reservation) = begin_spawn() else {
                return;
            };
            let child = spawn_group_child();
            let pid = child.id();
            assert!(reservation.record_spawned(pid), "the child must record");
            let registration = reservation
                .publish(pid)
                .expect("the retained child must publish");
            let registration_id = registration.id;
            let entry = RetainedChild {
                pid,
                child,
                registration,
            };

            let held = registry()
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            reset_contention();
            let cutoff = Instant::now() + Duration::from_millis(200);
            let (tx, rx) = std::sync::mpsc::channel();
            let worker = thread::spawn(move || {
                let started = Instant::now();
                let attempt = attempt_retained_reap(&entry, cutoff);
                let elapsed = started.elapsed();
                let _ = tx.send((attempt, elapsed));
                entry
            });
            wait_for_contention();
            assert_reap_lock_free_while_registry_held();
            let (attempt, elapsed) = rx
                .recv_timeout(Duration::from_secs(2))
                .expect("a held registry must end the attempt at its cutoff");
            assert_eq!(
                attempt,
                OwnedReapAttempt::Unproven,
                "a timed-out pair must keep the retained record, never report a reap"
            );
            assert!(
                elapsed < Duration::from_millis(900),
                "the held-registry retained attempt escaped its cutoff: {elapsed:?}"
            );
            let record = held
                .reservations
                .get(&registration_id)
                .expect("the published reservation must survive the timed-out attempt");
            assert_eq!(record.state, ReservationState::Published);
            assert_eq!(record.pid, Some(pid));

            drop(held);
            let entry = worker.join().expect("retained attempt thread");
            let retry_deadline = Instant::now() + Duration::from_secs(2);
            let mut retried = OwnedReapAttempt::Unproven;
            while Instant::now() < retry_deadline {
                retried =
                    attempt_retained_reap(&entry, Instant::now() + Duration::from_millis(200));
                if retried == OwnedReapAttempt::Reaped {
                    break;
                }
                thread::sleep(Duration::from_millis(5));
            }
            assert_eq!(
                retried,
                OwnedReapAttempt::Reaped,
                "the bounded retry must reap the still-published record"
            );
            assert!(
                !registry()
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .reservations
                    .contains_key(&registration_id),
                "a proven retained reap must retire the record"
            );
            assert_reaped("the retained attempt", pid);
            drop(entry);
        }
    }
}

pub(crate) use spawn_registry::SpawnRegistration;
#[cfg(all(unix, any(test, feature = "workspace-io-fault")))]
pub use spawn_registry::pause_retained_reaper_for_test;

/// Test-only: hold the process-wide reap serialization lock.
///
/// Every ownership-checked group signal and every ordinary reap takes this
/// lock. A test that holds it models another reaper that owns the group
/// decision while an ordinary cleanup runs; the cleanup must then leave the
/// tree pending instead of reporting it clean.
#[cfg(all(unix, any(test, feature = "workspace-io-fault")))]
#[doc(hidden)]
pub fn hold_reap_serial_for_test() -> MutexGuard<'static, ()> {
    REAP_SERIAL
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Signals and reaps every child this process spawned that is still
/// registered, including one whose owning worker is parked before converting
/// its spawn reservation into a process-table record. Returns the number of
/// children whose disappearance could not be proven before `deadline`.
///
/// This is the final exit guarantee: callers run it immediately before
/// `std::process::exit`, which cannot join the worker that would otherwise
/// convert and kill the child.
pub fn sweep_spawned_children(deadline: Instant) -> usize {
    spawn_registry::sweep(deadline)
}

/// Test-only: signals and reaps one registered child by pid without touching
/// children spawned by concurrent tests. Returns true when it is gone.
#[cfg(any(test, feature = "workspace-io-fault"))]
#[doc(hidden)]
pub fn sweep_registered_child_for_test(pid: u32, deadline: Instant) -> bool {
    spawn_registry::sweep_pid(pid, deadline)
}

/// Test-only: whether `pid` still has a live exit-sweep registration.
#[cfg(any(test, feature = "workspace-io-fault"))]
#[doc(hidden)]
pub fn registered_child_for_test(pid: u32) -> bool {
    spawn_registry::contains(pid)
}

#[cfg(target_os = "linux")]
static PIDFD_OPEN_FAILURES: AtomicUsize = AtomicUsize::new(0);

/// Test-only: make the next `count` pidfd acquisitions fail. This covers the
/// initial acquisition at spawn and the retained handle's lazy retry, so the
/// wait-status fallback can be exercised deterministically.
#[doc(hidden)]
pub fn fail_next_pidfd_opens_for_test(count: usize) {
    #[cfg(target_os = "linux")]
    PIDFD_OPEN_FAILURES.store(count, Ordering::SeqCst);
    #[cfg(not(target_os = "linux"))]
    let _ = count;
}

/// Cooperative cancellation shared by a request and its owner.
#[derive(Clone, Debug)]
pub struct CancellationToken {
    cancelled: Arc<AtomicBool>,
}

impl Default for CancellationToken {
    fn default() -> Self {
        Self::new()
    }
}

impl CancellationToken {
    /// Creates a clear cancellation token.
    pub fn new() -> Self {
        Self {
            cancelled: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Requests cancellation. Repeated calls are harmless.
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
    }

    /// Returns whether cancellation has been requested.
    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }
}

/// A validated request for a native argv-only child process.
#[derive(Clone)]
pub struct BoundedProcessRequest {
    /// Program followed by its literal arguments.
    pub argv: Vec<String>,
    /// Optional explicit working directory. Must be absolute when present.
    pub cwd: Option<PathBuf>,
    /// Optional retained confined directory used as the child cwd.
    ///
    /// Mutually exclusive with [`Self::cwd`] and [`Self::workspace_root`].
    pub confined_cwd: Option<ConfinedDirectory>,
    /// Workspace root used as the child cwd when `cwd` is omitted.
    pub workspace_root: Option<PathBuf>,
    /// Explicit environment entries. They are allowlisted; inheritance is
    /// forbidden.
    pub env: BTreeMap<String, String>,
    /// Whether the child inherits the host environment in addition to `env`.
    /// Must remain false; [`ValidationError::InheritEnvForbidden`] rejects it.
    pub inherit_env: bool,
    /// Initial stdin bytes. The foreground helper closes stdin after writing.
    pub stdin: Vec<u8>,
    /// Relative execution timeout. At least one of `timeout` or `deadline` is
    /// required; `new` supplies the bounded default.
    pub timeout: Option<Duration>,
    /// Absolute execution deadline. When both are present, the earlier one is
    /// used.
    pub deadline: Option<Instant>,
    /// Maximum retained stdout bytes.
    pub stdout_limit: usize,
    /// Maximum retained stderr bytes.
    pub stderr_limit: usize,
    /// Maximum retained bytes across stdout and stderr.
    pub total_limit: usize,
    /// Optional owner cancellation token.
    pub cancellation_token: Option<CancellationToken>,
    /// One-shot boundary that runs after every fallible request validation and
    /// cwd/environment setup, immediately before the OS spawn syscall itself.
    ///
    /// The owning capability enters its publication fence here, so a fence can
    /// never be consumed before the syscall can actually happen and cannot
    /// regress after the `on_spawned` hook recorded it.
    pub before_spawn: Option<Arc<dyn Fn() -> Result<(), BoundedProcessError> + Send + Sync>>,
    /// Optional sink that receives the partially initialized child when a
    /// post-spawn setup step fails. The caller keeps ownership and can only
    /// release it after an independently proven reap and worker exit.
    pub retain_on_setup_failure: Option<Arc<Mutex<Option<BoundedProcessHandle>>>>,
    /// One-shot native publication boundary. It runs immediately after the OS
    /// spawn syscall succeeded and before any capture/setup step that can fail,
    /// so an owner can record the irreversible point exactly. The exact OS pid
    /// is passed out.
    pub on_spawned: Option<Arc<dyn Fn(u32) + Send + Sync>>,
    /// Test-only deterministic failure after the OS spawn succeeded. The child
    /// is still terminated through the ordinary abort path.
    pub post_spawn_failure: bool,
    /// Test-only deterministic failure while starting the stderr drainer. The
    /// already-started stdout drainer and the child are retained.
    pub stderr_drainer_failure: bool,
    /// Test-only: withhold the tree-cleanup proof after the kill so a bounded
    /// teardown and the destructor can be measured against one cutoff.
    pub stall_tree_cleanup: bool,
    /// Linux-only: launch through the pre-exec gate so the direct child cannot
    /// execute tool code before the spawn registry records its pid.
    ///
    /// This is enabled only by the packaged `tools serve` path, whose
    /// `std::process::exit` cannot join a worker parked in the
    /// spawn-before-record window. Every other caller keeps the legacy direct
    /// spawn, and non-Linux builds ignore the flag.
    pub exec_gate: bool,
}

impl fmt::Debug for BoundedProcessRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BoundedProcessRequest")
            .field("argv_count", &self.argv.len())
            .field("cwd_present", &self.cwd.is_some())
            .field("confined_cwd_present", &self.confined_cwd.is_some())
            .field("workspace_root_present", &self.workspace_root.is_some())
            .field("env_count", &self.env.len())
            .field("inherit_env", &self.inherit_env)
            .field("stdin_len", &self.stdin.len())
            .field("timeout", &self.timeout)
            .field("deadline", &self.deadline)
            .field("stdout_limit", &self.stdout_limit)
            .field("stderr_limit", &self.stderr_limit)
            .field("total_limit", &self.total_limit)
            .field("cancellation_present", &self.cancellation_token.is_some())
            .field("on_spawned_present", &self.on_spawned.is_some())
            .field("post_spawn_failure", &self.post_spawn_failure)
            .field("stall_tree_cleanup", &self.stall_tree_cleanup)
            .field("exec_gate", &self.exec_gate)
            .finish()
    }
}

impl Default for BoundedProcessRequest {
    fn default() -> Self {
        Self::new(Vec::new())
    }
}

pub(crate) fn validate_argv(argv: &[String]) -> Result<(), ValidationError> {
    if argv.is_empty() {
        return Err(ValidationError::EmptyArgv);
    }
    if argv.len() > MAX_ARG_COUNT {
        return Err(ValidationError::ArgCountExceeded);
    }
    if argv[0].is_empty() {
        return Err(ValidationError::EmptyProgram);
    }
    let mut argv_total = 0usize;
    for (index, item) in argv.iter().enumerate() {
        if item.as_bytes().contains(&0) {
            return Err(ValidationError::ArgContainsNul { index });
        }
        if item.len() > MAX_ARG_ITEM_BYTES {
            return Err(ValidationError::ArgItemTooLong { index });
        }
        argv_total = argv_total
            .checked_add(item.len())
            .ok_or(ValidationError::ArgTotalTooLarge)?;
        if argv_total > MAX_ARG_TOTAL_BYTES {
            return Err(ValidationError::ArgTotalTooLarge);
        }
    }
    Ok(())
}

impl BoundedProcessRequest {
    /// Creates a request with bounded defaults.
    pub fn new(argv: Vec<String>) -> Self {
        Self {
            argv,
            cwd: None,
            confined_cwd: None,
            workspace_root: None,
            env: BTreeMap::new(),
            inherit_env: false,
            stdin: Vec::new(),
            timeout: Some(DEFAULT_TIMEOUT),
            deadline: None,
            stdout_limit: DEFAULT_OUTPUT_BYTES,
            stderr_limit: DEFAULT_OUTPUT_BYTES,
            total_limit: DEFAULT_OUTPUT_BYTES,
            cancellation_token: None,
            before_spawn: None,
            retain_on_setup_failure: None,
            on_spawned: None,
            post_spawn_failure: false,
            stderr_drainer_failure: false,
            stall_tree_cleanup: false,
            exec_gate: false,
        }
    }

    /// Enables the Linux pre-exec gate for this request.
    ///
    /// Only the packaged `tools serve` server enables this; it is a no-op on
    /// every non-Linux build.
    #[doc(hidden)]
    pub fn with_exec_gate(mut self) -> Self {
        self.exec_gate = true;
        self
    }

    pub fn with_cwd(mut self, cwd: impl Into<PathBuf>) -> Self {
        self.cwd = Some(cwd.into());
        self
    }

    pub fn with_confined_cwd(mut self, cwd: ConfinedDirectory) -> Self {
        self.confined_cwd = Some(cwd);
        self
    }

    pub fn with_env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.env.insert(key.into(), value.into());
        self
    }

    pub fn with_stdin(mut self, stdin: impl Into<Vec<u8>>) -> Self {
        self.stdin = stdin.into();
        self
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    pub fn with_deadline(mut self, deadline: Instant) -> Self {
        self.deadline = Some(deadline);
        self
    }

    pub fn with_cancellation_token(mut self, token: CancellationToken) -> Self {
        self.cancellation_token = Some(token);
        self
    }

    /// Installs the one-shot fence boundary. The hook runs once, after request
    /// validation and cwd/environment setup, immediately before the OS spawn
    /// syscall. Returning an error prevents the spawn entirely.
    pub fn with_before_spawn(
        mut self,
        before_spawn: Arc<dyn Fn() -> Result<(), BoundedProcessError> + Send + Sync>,
    ) -> Self {
        self.before_spawn = Some(before_spawn);
        self
    }

    /// Installs the one-shot native publication boundary. The hook runs once,
    /// immediately after the OS spawn syscall succeeded, before pidfd/job,
    /// stdio capture, drainer or stdin-worker setup can fail.
    pub fn with_on_spawned(mut self, on_spawned: Arc<dyn Fn(u32) + Send + Sync>) -> Self {
        self.on_spawned = Some(on_spawned);
        self
    }

    /// Installs the ownership sink used when a post-spawn setup step fails.
    #[doc(hidden)]
    pub fn with_setup_failure_sink(
        mut self,
        sink: Arc<Mutex<Option<BoundedProcessHandle>>>,
    ) -> Self {
        self.retain_on_setup_failure = Some(sink);
        self
    }

    /// Test-only: force a setup failure after the OS spawn succeeded. Production
    /// callers never set it; the abort path and publication boundary stay the
    /// same as a real post-spawn setup failure.
    #[doc(hidden)]
    pub fn with_post_spawn_failure_for_test(mut self) -> Self {
        self.post_spawn_failure = true;
        self
    }

    /// Test-only: fail the stderr drainer setup after the stdout drainer
    /// started, retaining both the child and the unfinished drainer.
    #[doc(hidden)]
    pub fn with_stderr_drainer_failure_for_test(mut self) -> Self {
        self.stderr_drainer_failure = true;
        self
    }

    /// Test-only: after the kill, leave the tree-cleanup proof pending. The
    /// child is really killed; only the proof wait is withheld.
    #[doc(hidden)]
    pub fn with_tree_cleanup_stall_for_test(mut self) -> Self {
        self.stall_tree_cleanup = true;
        self
    }

    pub fn with_output_limits(
        mut self,
        stdout_limit: usize,
        stderr_limit: usize,
        total_limit: usize,
    ) -> Self {
        self.stdout_limit = stdout_limit;
        self.stderr_limit = stderr_limit;
        self.total_limit = total_limit;
        self
    }

    /// Validates every bounded request field without spawning a process.
    pub fn validate(&self) -> Result<(), ValidationError> {
        validate_argv(&self.argv)?;

        let has_path_cwd = self.cwd.is_some() || self.workspace_root.is_some();
        if self.confined_cwd.is_some() && has_path_cwd {
            return Err(ValidationError::ConflictingCwd);
        }
        if self.confined_cwd.is_none() {
            if let Some(cwd) = self.resolved_cwd() {
                let cwd_len = os_string_len(cwd.as_os_str());
                if cwd_len == 0 {
                    return Err(ValidationError::EmptyCwd);
                }
                if cwd_len > MAX_ARG_TOTAL_BYTES {
                    return Err(ValidationError::CwdTooLong);
                }
                if os_string_has_nul(cwd.as_os_str()) {
                    return Err(ValidationError::CwdContainsNul);
                }
                if !cwd.is_absolute() {
                    return Err(ValidationError::CwdNotAbsolute);
                }
            } else {
                return Err(ValidationError::CwdRequired);
            }
        }
        #[cfg(not(unix))]
        if self.confined_cwd.is_some() {
            return Err(ValidationError::ConfinedCwdUnsupported);
        }

        if self.inherit_env {
            return Err(ValidationError::InheritEnvForbidden);
        }

        if self.env.len() > MAX_ENV_COUNT {
            return Err(ValidationError::EnvCountExceeded);
        }
        let mut env_total = 0usize;
        for (key, value) in &self.env {
            if !valid_env_key(key) {
                return Err(ValidationError::InvalidEnvKey);
            }
            if key.len() > MAX_ENV_KEY_BYTES {
                return Err(ValidationError::EnvKeyTooLong);
            }
            if value.as_bytes().contains(&0) {
                return Err(ValidationError::EnvValueContainsNul);
            }
            if value.len() > MAX_ENV_VALUE_BYTES {
                return Err(ValidationError::EnvValueTooLong);
            }
            env_total = env_total
                .checked_add(key.len())
                .and_then(|total| total.checked_add(value.len()))
                .ok_or(ValidationError::EnvTotalTooLarge)?;
            if env_total > MAX_ENV_TOTAL_BYTES {
                return Err(ValidationError::EnvTotalTooLarge);
            }
        }

        if self.stdin.len() > MAX_STDIN_BYTES {
            return Err(ValidationError::StdinTooLarge);
        }
        match self.timeout {
            Some(timeout) if timeout.is_zero() => return Err(ValidationError::TimeoutNonPositive),
            Some(timeout) if timeout > MAX_TIMEOUT => return Err(ValidationError::TimeoutTooLarge),
            Some(_) | None => {}
        }
        if self.timeout.is_none() && self.deadline.is_none() {
            return Err(ValidationError::TimeoutMissing);
        }
        if let Some(deadline) = self.deadline {
            let now = Instant::now();
            if deadline <= now {
                return Err(ValidationError::DeadlineElapsed);
            }
            if deadline > now + MAX_TIMEOUT {
                return Err(ValidationError::DeadlineTooFar);
            }
        }

        validate_output_limit(self.stdout_limit, "stdout")?;
        validate_output_limit(self.stderr_limit, "stderr")?;
        validate_output_limit(self.total_limit, "total")?;
        Ok(())
    }

    fn effective_deadline(&self, now: Instant) -> Result<Instant, BoundedProcessError> {
        self.validate()
            .map_err(BoundedProcessError::InvalidRequest)?;
        let timeout_deadline = self.timeout.map(|timeout| now + timeout);
        let deadline = match (timeout_deadline, self.deadline) {
            (Some(timeout), Some(deadline)) => timeout.min(deadline),
            (Some(timeout), None) => timeout,
            (None, Some(deadline)) => deadline,
            (None, None) => return Err(BoundedProcessError::DeadlineElapsed),
        };
        if deadline <= now {
            return Err(BoundedProcessError::DeadlineElapsed);
        }
        Ok(deadline)
    }

    fn resolved_cwd(&self) -> Option<&PathBuf> {
        self.cwd.as_ref().or(self.workspace_root.as_ref())
    }
}

fn validate_output_limit(value: usize, name: &'static str) -> Result<(), ValidationError> {
    if value == 0 {
        return Err(ValidationError::OutputLimitNonPositive { name });
    }
    if value > MAX_OUTPUT_BYTES {
        return Err(ValidationError::OutputLimitTooLarge { name });
    }
    Ok(())
}

fn valid_env_key(value: &str) -> bool {
    let mut chars = value.bytes();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return false;
    }
    chars.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

#[cfg(unix)]
fn os_string_len(value: &std::ffi::OsStr) -> usize {
    use std::os::unix::ffi::OsStrExt;
    value.as_bytes().len()
}

#[cfg(windows)]
fn os_string_len(value: &std::ffi::OsStr) -> usize {
    use std::os::windows::ffi::OsStrExt;
    value.encode_wide().count().saturating_mul(2)
}

#[cfg(not(any(unix, windows)))]
fn os_string_len(value: &std::ffi::OsStr) -> usize {
    value.to_string_lossy().len()
}

#[cfg(unix)]
fn os_string_has_nul(value: &std::ffi::OsStr) -> bool {
    use std::os::unix::ffi::OsStrExt;
    value.as_bytes().contains(&0)
}

#[cfg(windows)]
fn os_string_has_nul(value: &std::ffi::OsStr) -> bool {
    use std::os::windows::ffi::OsStrExt;
    value.encode_wide().any(|unit| unit == 0)
}

#[cfg(not(any(unix, windows)))]
fn os_string_has_nul(value: &std::ffi::OsStr) -> bool {
    value.to_string_lossy().contains('\0')
}

/// Validation failures do not retain user-supplied argv, environment, or stdin.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ValidationError {
    EmptyArgv,
    EmptyProgram,
    ArgCountExceeded,
    ArgContainsNul { index: usize },
    ArgItemTooLong { index: usize },
    ArgTotalTooLarge,
    EmptyCwd,
    CwdRequired,
    CwdNotAbsolute,
    CwdTooLong,
    CwdContainsNul,
    ConflictingCwd,
    ConfinedCwdUnsupported,
    EnvCountExceeded,
    InvalidEnvKey,
    EnvKeyTooLong,
    EnvValueContainsNul,
    EnvValueTooLong,
    EnvTotalTooLarge,
    InheritEnvForbidden,
    StdinTooLarge,
    TimeoutMissing,
    TimeoutNonPositive,
    TimeoutTooLarge,
    DeadlineElapsed,
    DeadlineTooFar,
    OutputLimitNonPositive { name: &'static str },
    OutputLimitTooLarge { name: &'static str },
}

pub type ProcessValidationError = ValidationError;

impl fmt::Display for ValidationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Self::EmptyArgv => "argv must contain a program",
            Self::EmptyProgram => "program must not be empty",
            Self::ArgCountExceeded => "argv count exceeds the configured bound",
            Self::ArgContainsNul { .. } => "argv contains a NUL byte",
            Self::ArgItemTooLong { .. } => "argv item exceeds the configured bound",
            Self::ArgTotalTooLarge => "argv total length exceeds the configured bound",
            Self::EmptyCwd => "cwd must not be empty",
            Self::CwdRequired => "an explicit cwd or workspace root is required",
            Self::CwdNotAbsolute => "cwd must be an absolute path",
            Self::CwdTooLong => "cwd exceeds the configured bound",
            Self::CwdContainsNul => "cwd contains a NUL byte",
            Self::ConflictingCwd => "cwd path and confined cwd cannot both be specified",
            Self::ConfinedCwdUnsupported => "confined cwd is unavailable on this target",
            Self::EnvCountExceeded => "environment entry count exceeds the configured bound",
            Self::InvalidEnvKey => "environment key has invalid grammar",
            Self::EnvKeyTooLong => "environment key exceeds the configured bound",
            Self::EnvValueContainsNul => "environment value contains a NUL byte",
            Self::EnvValueTooLong => "environment value exceeds the configured bound",
            Self::EnvTotalTooLarge => "environment total length exceeds the configured bound",
            Self::InheritEnvForbidden => "inheriting the ambient environment is forbidden",
            Self::StdinTooLarge => "stdin exceeds the configured bound",
            Self::TimeoutMissing => "a timeout or absolute deadline is required",
            Self::TimeoutNonPositive => "timeout must be positive",
            Self::TimeoutTooLarge => "timeout exceeds the configured bound",
            Self::DeadlineElapsed => "absolute deadline has elapsed",
            Self::DeadlineTooFar => "absolute deadline exceeds the configured bound",
            Self::OutputLimitNonPositive { name } => {
                return write!(formatter, "{name} output limit must be positive");
            }
            Self::OutputLimitTooLarge { name } => {
                return write!(
                    formatter,
                    "{name} output limit exceeds the configured bound"
                );
            }
        };
        formatter.write_str(text)
    }
}

impl std::error::Error for ValidationError {}

/// Coarse spawn failure classification with an optional OS error number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpawnErrorKind {
    NotFound,
    PermissionDenied,
    InvalidInput,
    ResourceExhausted,
    Other,
}

/// Bounded spawn failure. It never contains the attempted argv.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpawnError {
    pub kind: SpawnErrorKind,
    pub os_code: Option<i32>,
}

impl fmt::Display for SpawnError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "spawn failed ({:?}", self.kind)?;
        if let Some(code) = self.os_code {
            write!(formatter, ", os error {code}")?;
        }
        formatter.write_str(")")
    }
}

impl std::error::Error for SpawnError {}

/// Process lifecycle failures. Error variants retain only bounded metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BoundedProcessError {
    InvalidRequest(ValidationError),
    Spawn(SpawnError),
    DeadlineElapsed,
    Cancelled,
    WaitFailed {
        os_code: Option<i32>,
    },
    StdinClosed,
    StdinTooLarge,
    StdinWriteFailed {
        os_code: Option<i32>,
    },
    DrainFailed {
        stream: LogStream,
    },
    WorkerFailed,
    /// The per-call publication fence refused the spawn before the syscall.
    Publication(LifecycleError),
    /// The exit sweep already latched the process-wide spawn fence, so no new
    /// child may be created. No syscall and no native effect occurred.
    ShuttingDown,
}

impl fmt::Display for BoundedProcessError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRequest(error) => write!(formatter, "invalid process request: {error}"),
            Self::Spawn(error) => error.fmt(formatter),
            Self::DeadlineElapsed => formatter.write_str("process deadline elapsed"),
            Self::Cancelled => formatter.write_str("process was cancelled"),
            Self::WaitFailed { os_code } => write_os_error(formatter, "wait failed", *os_code),
            Self::StdinClosed => formatter.write_str("process stdin is closed"),
            Self::StdinTooLarge => formatter.write_str("stdin write exceeds the configured bound"),
            Self::StdinWriteFailed { os_code } => {
                write_os_error(formatter, "stdin write failed", *os_code)
            }
            Self::DrainFailed { stream } => write!(formatter, "{} drain failed", stream.name()),
            Self::WorkerFailed => formatter.write_str("process worker failed"),
            Self::Publication(error) => {
                write!(formatter, "publication refused: {}", error.message())
            }
            Self::ShuttingDown => {
                formatter.write_str("process spawn refused: the exit sweep is closing")
            }
        }
    }
}

impl std::error::Error for BoundedProcessError {}

fn write_os_error(
    formatter: &mut fmt::Formatter<'_>,
    label: &str,
    os_code: Option<i32>,
) -> fmt::Result {
    write!(formatter, "{label}")?;
    if let Some(code) = os_code {
        write!(formatter, " (os error {code})")?;
    }
    Ok(())
}

fn spawn_error(error: &std::io::Error) -> SpawnError {
    let kind = match error.kind() {
        std::io::ErrorKind::NotFound => SpawnErrorKind::NotFound,
        std::io::ErrorKind::PermissionDenied => SpawnErrorKind::PermissionDenied,
        std::io::ErrorKind::InvalidInput => SpawnErrorKind::InvalidInput,
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::ResourceBusy => {
            SpawnErrorKind::ResourceExhausted
        }
        _ => SpawnErrorKind::Other,
    };
    SpawnError {
        kind,
        os_code: error.raw_os_error(),
    }
}

/// The typed failure for a gate release that did not confirm a clean exec.
///
/// A confirmed exec errno or a release that was never written always remains a
/// typed spawn failure, regardless of who owned the reservation when cleanup
/// ran. Only an ambiguous post-release result that has already been transferred
/// to the exit sweep keeps the existing shutdown classification; the ambiguous
/// result may still have executed the tool and keeps its effect separately.
#[cfg(target_os = "linux")]
fn gate_release_failure_error(
    failure: &exec_gate::GateReleaseError,
    cleanup: spawn_registry::FailedReleaseCleanup,
) -> BoundedProcessError {
    if failure.may_have_reached_tool()
        && cleanup == spawn_registry::FailedReleaseCleanup::Transferred
    {
        BoundedProcessError::ShuttingDown
    } else {
        BoundedProcessError::Spawn(spawn_error(failure.io()))
    }
}

/// Test-only: report the typed gate-failure decision through a file marker.
///
/// The marker is written only when the process was started with the marker
/// variable; it lets a packaged test inspect the ownership disposition and the
/// effect decision without treating a successful exit as proof.
#[cfg(all(target_os = "linux", any(test, feature = "workspace-io-fault")))]
fn note_gate_release_failure_for_test(
    pid: u32,
    failure: &exec_gate::GateReleaseError,
    cleanup: spawn_registry::FailedReleaseCleanup,
    keep_effect: bool,
) {
    let Some(path) = std::env::var_os("RUSTSCRIPT_AGENT_TEST_GATE_RELEASE_FAILURE_MARKER") else {
        return;
    };
    let category = match failure {
        exec_gate::GateReleaseError::NotReleased(_) => "not_released",
        exec_gate::GateReleaseError::ExecFailed(_) => "exec_failed",
        exec_gate::GateReleaseError::Ambiguous(_) => "ambiguous",
    };
    let disposition = match cleanup {
        spawn_registry::FailedReleaseCleanup::Reaped => "reaped",
        spawn_registry::FailedReleaseCleanup::Retained => "retained",
        spawn_registry::FailedReleaseCleanup::Transferred => "swept",
    };
    let line = format!(
        "{pid} {category} {disposition} effect={}\n",
        u8::from(keep_effect)
    );
    if let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
    {
        let _ = file.write_all(line.as_bytes());
    }
}

/// Terminal status retained by a [`BoundedProcess`] after reaping.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProcessStatus {
    Exited { code: Option<i32> },
    Signaled { signal: i32 },
    Unknown,
}

impl ProcessStatus {
    fn from_exit_status(status: ExitStatus) -> Self {
        #[cfg(unix)]
        if let Some(signal) = status.signal() {
            return Self::Signaled { signal };
        }
        Self::Exited {
            code: status.code(),
        }
    }

    pub fn is_success(self) -> bool {
        matches!(self, Self::Exited { code: Some(0) })
    }

    pub fn exit_code(self) -> Option<i32> {
        match self {
            Self::Exited { code } => code,
            Self::Signaled { .. } | Self::Unknown => None,
        }
    }

    pub fn signal(self) -> Option<i32> {
        match self {
            Self::Signaled { signal } => Some(signal),
            Self::Exited { .. } | Self::Unknown => None,
        }
    }
}

/// Which bounded output stream a log snapshot describes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogStream {
    Stdout,
    Stderr,
}

impl LogStream {
    fn name(self) -> &'static str {
        match self {
            Self::Stdout => "stdout",
            Self::Stderr => "stderr",
        }
    }
}

/// A bounded byte snapshot with offsets into the complete stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogSnapshot {
    /// Retained bytes, at most the stream and total limits.
    pub bytes: Vec<u8>,
    /// Absolute offset of the first retained byte.
    pub offset: u64,
    /// Absolute offset immediately after all bytes observed so far.
    pub next_offset: u64,
    /// Whether any bytes from this stream were discarded.
    pub truncated: bool,
    /// Whether a requested offset preceded the retained range.
    pub gap: bool,
    /// Whether the reader reached EOF.
    pub eof: bool,
}

impl LogSnapshot {
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn data(&self) -> &[u8] {
        self.as_bytes()
    }

    pub fn start_offset(&self) -> u64 {
        self.offset
    }
}

struct RingLog {
    limit: usize,
    bytes: VecDeque<u8>,
    next_offset: u64,
    truncated: bool,
    eof: bool,
    oldest_seq: u64,
}

impl RingLog {
    fn new(limit: usize) -> Self {
        Self {
            limit,
            bytes: VecDeque::with_capacity(limit.min(8192)),
            next_offset: 0,
            truncated: false,
            eof: false,
            oldest_seq: 0,
        }
    }

    fn append(&mut self, bytes: &[u8], seq_start: u64) {
        let added = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        self.next_offset = self.next_offset.saturating_add(added);
        if self.bytes.is_empty() {
            self.oldest_seq = seq_start;
        }
        self.bytes.extend(bytes.iter().copied());
        while self.bytes.len() > self.limit {
            self.evict_one();
        }
    }

    fn evict_one(&mut self) -> bool {
        let removed = self.bytes.pop_front().is_some();
        if removed {
            self.truncated = true;
            self.oldest_seq = self.oldest_seq.saturating_add(1);
        }
        removed
    }

    fn start_offset(&self) -> u64 {
        self.next_offset
            .saturating_sub(u64::try_from(self.bytes.len()).unwrap_or(u64::MAX))
    }

    fn snapshot_from(&self, requested_offset: Option<u64>) -> LogSnapshot {
        let start = self.start_offset();
        let gap = requested_offset.is_some_and(|offset| offset < start);
        let copy_from = requested_offset
            .unwrap_or(start)
            .max(start)
            .min(self.next_offset);
        let skip = usize::try_from(copy_from.saturating_sub(start)).unwrap_or(self.bytes.len());
        let bytes = self.bytes.iter().skip(skip).copied().collect();
        LogSnapshot {
            bytes,
            offset: copy_from,
            next_offset: self.next_offset,
            truncated: self.truncated,
            gap,
            eof: self.eof,
        }
    }
}

struct LogStore {
    stdout: RingLog,
    stderr: RingLog,
    total_limit: usize,
    stdout_error: bool,
    stderr_error: bool,
    /// Set by a real drainer that stopped reading at its own deadline
    /// (stop request, cancellation or process deadline) instead of reaching
    /// EOF. That stopped read still signals `DrainDone` so cleanup can join,
    /// but it abandoned unread output and is never natural completion.
    abandoned: bool,
    next_seq: u64,
    /// Test-only deterministic producer for an already-owned handle's real
    /// drain failure. The drainer thread observes it when the child reaches
    /// EOF, so the failure is produced by the actual owned drainer, not a
    /// fabricated `Quiescent` or a detached error value.
    #[cfg(all(test, unix))]
    force_drain_error: bool,
}

impl LogStore {
    fn new(stdout_limit: usize, stderr_limit: usize, total_limit: usize) -> Self {
        Self {
            stdout: RingLog::new(stdout_limit),
            stderr: RingLog::new(stderr_limit),
            total_limit,
            stdout_error: false,
            stderr_error: false,
            abandoned: false,
            next_seq: 0,
            #[cfg(all(test, unix))]
            force_drain_error: false,
        }
    }

    fn append(&mut self, stream: LogStream, bytes: &[u8]) {
        let seq_start = self.next_seq;
        self.next_seq = self
            .next_seq
            .saturating_add(u64::try_from(bytes.len()).unwrap_or(0));
        match stream {
            LogStream::Stdout => self.stdout.append(bytes, seq_start),
            LogStream::Stderr => self.stderr.append(bytes, seq_start),
        }
        while self.stdout.bytes.len() + self.stderr.bytes.len() > self.total_limit {
            let evict_stdout = match (self.stdout.bytes.front(), self.stderr.bytes.front()) {
                (Some(_), None) => true,
                (None, Some(_)) => false,
                (Some(_), Some(_)) => self.stdout.oldest_seq <= self.stderr.oldest_seq,
                (None, None) => break,
            };
            if evict_stdout {
                self.stdout.evict_one();
            } else {
                self.stderr.evict_one();
            }
        }
    }

    fn mark_eof(&mut self, stream: LogStream) {
        match stream {
            LogStream::Stdout => self.stdout.eof = true,
            LogStream::Stderr => self.stderr.eof = true,
        }
    }

    fn mark_error(&mut self, stream: LogStream) {
        match stream {
            LogStream::Stdout => self.stdout_error = true,
            LogStream::Stderr => self.stderr_error = true,
        }
    }

    fn snapshot(&self, stream: LogStream, requested_offset: Option<u64>) -> LogSnapshot {
        match stream {
            LogStream::Stdout => self.stdout.snapshot_from(requested_offset),
            LogStream::Stderr => self.stderr.snapshot_from(requested_offset),
        }
    }

    fn has_error(&self, stream: LogStream) -> bool {
        match stream {
            LogStream::Stdout => self.stdout_error,
            LogStream::Stderr => self.stderr_error,
        }
    }

    fn mark_abandoned(&mut self) {
        self.abandoned = true;
    }

    fn is_abandoned(&self) -> bool {
        self.abandoned
    }
}

fn retryable_write(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::WouldBlock
            | std::io::ErrorKind::Interrupted
            | std::io::ErrorKind::TimedOut
    )
}

struct DrainFinish(Arc<DrainDone>);

impl Drop for DrainFinish {
    fn drop(&mut self) {
        self.0.signal();
    }
}

type StdinCloseObserver = Arc<dyn Fn(Instant) + Send + Sync>;

struct StdinState {
    writer: InterruptibleWriter<StdinPipe>,
    #[cfg(windows)]
    windows_write: super::windows_stdio::CancellableWrite,
    closed: AtomicBool,
    initial_payload: bool,
    close_after_initial: bool,
    initial_writer: Mutex<Option<JoinHandle<()>>>,
    initial_error: Mutex<Option<BoundedProcessError>>,
    cancellation: CancellationToken,
    deadline: Instant,
    done: Arc<DrainDone>,
    /// The handle's one absolute teardown cutoff. The close wait re-observes
    /// it on every iteration so a late-installed instant shortens a parked
    /// close instead of letting its captured ordinary grace run out.
    final_cutoff: Arc<Mutex<Option<Instant>>>,
    /// Observation of the absolute cutoff the close join really used.
    close_observer: Mutex<Option<StdinCloseObserver>>,
}

#[cfg(not(windows))]
type StdinPipe = std::process::ChildStdin;
#[cfg(windows)]
type StdinPipe = super::windows_stdio::CancellableWrite;

impl StdinState {
    fn new(
        writer: std::process::ChildStdin,
        initial: Vec<u8>,
        close_after_initial: bool,
        cancellation: CancellationToken,
        deadline: Instant,
        final_cutoff: Arc<Mutex<Option<Instant>>>,
    ) -> Result<Arc<Self>, std::io::Error> {
        #[cfg(unix)]
        super::shared::set_pipe_nonblocking(&writer)?;
        #[cfg(windows)]
        let windows_write = super::windows_stdio::CancellableWrite::from_stdin(writer);
        #[cfg(windows)]
        let writer = windows_write.clone();
        #[cfg(not(windows))]
        let writer = writer;
        let initial_payload = !initial.is_empty();
        let done = DrainDone::new();
        let state = Arc::new(Self {
            writer: InterruptibleWriter::new(writer),
            #[cfg(windows)]
            windows_write,
            closed: AtomicBool::new(false),
            initial_payload,
            close_after_initial,
            initial_writer: Mutex::new(None),
            initial_error: Mutex::new(None),
            cancellation,
            deadline,
            done,
            final_cutoff,
            close_observer: Mutex::new(None),
        });
        if !initial.is_empty() {
            let worker_state = Arc::clone(&state);
            let handle = thread::Builder::new()
                .name("bounded-process-stdin".to_owned())
                .spawn(move || {
                    let _done = DrainFinish(Arc::clone(&worker_state.done));
                    let result = worker_state.write_payload(&initial);
                    if worker_state.close_after_initial {
                        worker_state.force_close_writer();
                    }
                    if let Err(error) = result
                        && !matches!(error, BoundedProcessError::StdinClosed)
                    {
                        *worker_state
                            .initial_error
                            .lock()
                            .unwrap_or_else(|error| error.into_inner()) = Some(error);
                    }
                })?;
            *state
                .initial_writer
                .lock()
                .unwrap_or_else(|error| error.into_inner()) = Some(handle);
        } else {
            state.done.signal();
        }
        Ok(state)
    }

    fn force_close_writer(&self) {
        self.writer.close();
        #[cfg(windows)]
        self.windows_write.close();
    }

    fn cleanup_cutoff(&self) -> Option<Instant> {
        *self
            .final_cutoff
            .lock()
            .unwrap_or_else(|error| error.into_inner())
    }

    fn has_initial_payload(&self) -> bool {
        self.initial_payload
    }

    fn write(&self, bytes: &[u8]) -> Result<usize, BoundedProcessError> {
        if bytes.len() > MAX_STDIN_WRITE_BYTES {
            return Err(BoundedProcessError::StdinTooLarge);
        }
        self.write_payload(bytes)?;
        Ok(bytes.len())
    }

    fn write_payload(&self, bytes: &[u8]) -> Result<(), BoundedProcessError> {
        let mut written = 0;
        while written < bytes.len() {
            if self.closed.load(Ordering::Acquire) {
                return Err(BoundedProcessError::StdinClosed);
            }
            if self.cancellation.is_cancelled() {
                return Err(BoundedProcessError::Cancelled);
            }
            let now = Instant::now();
            if now >= self.deadline {
                return Err(BoundedProcessError::DeadlineElapsed);
            }
            let result = self.writer.write_bytes(&bytes[written..]);
            match result {
                Ok(0) => {
                    return Err(BoundedProcessError::StdinWriteFailed { os_code: None });
                }
                Ok(count) => written += count,
                Err(error) if retryable_write(&error) => {
                    thread::sleep(self.deadline.saturating_duration_since(now).min(WAIT_SLICE));
                }
                Err(error) => {
                    return Err(BoundedProcessError::StdinWriteFailed {
                        os_code: error.raw_os_error(),
                    });
                }
            }
        }
        Ok(())
    }

    fn close(&self) -> Result<(), BoundedProcessError> {
        self.close_until(Instant::now() + CLEANUP_GRACE, false)
    }

    fn close_within(&self, cutoff: Instant) -> Result<(), BoundedProcessError> {
        // A bounded teardown already fixed one absolute cutoff. Waiting on a
        // shorter local floor here would make the stdin proof fail before that
        // cutoff and disagree with every other cleanup participant.
        self.close_until(cutoff, true)
    }

    /// Closes stdin and joins the initial writer only when it really finished.
    ///
    /// The ordinary path (`require_proof == false`) keeps its historical
    /// success: a slow worker is not an IO failure. A bounded teardown
    /// (`require_proof == true`) reports `WorkerFailed` instead of claiming a
    /// completed close it could not prove. In both cases a worker that missed
    /// the deadline keeps its join handle here: it stays owned (the caller's
    /// worker accounting is unchanged) and the destructor can never block on a
    /// detached timed-out join.
    fn close_until(
        &self,
        wait_deadline: Instant,
        require_proof: bool,
    ) -> Result<(), BoundedProcessError> {
        if let Some(observer) = self
            .close_observer
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone()
        {
            observer(wait_deadline);
        }
        self.closed.store(true, Ordering::Release);
        self.force_close_writer();
        // Re-observe the handle's shared cutoff on every iteration. A teardown
        // may install it after this ordinary close already started, and that
        // shorter instant must end the wait exactly as it ends every other
        // cleanup participant.
        if !self
            .done
            .wait_until_observed(wait_deadline, &|| self.cleanup_cutoff())
        {
            return if require_proof {
                Err(BoundedProcessError::WorkerFailed)
            } else {
                Ok(())
            };
        }
        if let Some(handle) = self
            .initial_writer
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .take()
        {
            let _ = handle.join();
        }
        if let Some(error) = self
            .initial_error
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone()
        {
            return Err(error);
        }
        Ok(())
    }
}

impl Drop for StdinState {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Release);
        self.force_close_writer();
        self.done
            .wait_until_observed(Instant::now() + CLEANUP_GRACE, &|| self.cleanup_cutoff());
        let _ = self
            .initial_writer
            .get_mut()
            .unwrap_or_else(|error| error.into_inner())
            .take();
    }
}

#[cfg(target_os = "linux")]
mod linux_pidfd {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::sync::atomic::Ordering;

    use super::ProcessStatus;

    pub(super) struct PidFd {
        fd: OwnedFd,
    }

    impl PidFd {
        pub(super) fn open(pid: u32) -> std::io::Result<Self> {
            #[cfg(target_os = "linux")]
            if super::PIDFD_OPEN_FAILURES
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |remaining| {
                    (remaining > 0).then(|| remaining - 1)
                })
                .is_ok()
            {
                return Err(std::io::Error::from_raw_os_error(libc::EAGAIN));
            }
            let pid = libc::pid_t::try_from(pid).map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::InvalidInput, "pid out of range")
            })?;
            // SAFETY: `pid` is a kernel pid we just spawned or observed; flags 0
            // request a new pidfd. On success the syscall returns a fresh fd
            // exclusively owned by the caller.
            let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
            if fd < 0 {
                return Err(std::io::Error::last_os_error());
            }
            let fd = i32::try_from(fd).map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::InvalidInput, "pidfd out of range")
            })?;
            Ok(Self {
                // SAFETY: `fd` is a newly opened pidfd; from_raw_fd takes exclusive
                // ownership and will close it on Drop.
                fd: unsafe { OwnedFd::from_raw_fd(fd) },
            })
        }

        /// The raw pidfd, for the shared ownership-checked group signal.
        pub(super) fn raw_fd(&self) -> std::os::unix::io::RawFd {
            self.fd.as_raw_fd()
        }

        pub(super) fn send_signal(&self, signal: libc::c_int) -> std::io::Result<()> {
            // SAFETY: `self.fd` is a live pidfd we exclusively own. A null
            // siginfo with flags 0 sends `signal` to that process.
            let rc = unsafe {
                libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    self.fd.as_raw_fd(),
                    signal,
                    std::ptr::null::<libc::c_void>(),
                    0,
                )
            };
            if rc < 0 {
                Err(std::io::Error::last_os_error())
            } else {
                Ok(())
            }
        }

        pub(super) fn observe_exit_wnowait(&self) -> std::io::Result<Option<ProcessStatus>> {
            super::waitid_wnowait(libc::P_PIDFD, self.fd.as_raw_fd() as libc::id_t)
        }
    }
}

#[cfg(unix)]
fn waitid_wnowait(
    idtype: libc::idtype_t,
    id: libc::id_t,
) -> std::io::Result<Option<ProcessStatus>> {
    // SAFETY: siginfo_t is a C union POD; zeroing is the documented
    // pre-waitid initialization so kernel-filled fields can be distinguished.
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    // SAFETY: `info` is a writable zeroed siginfo. `idtype`/`id` name a live
    // pid or pidfd. WNOHANG|WNOWAIT observe without reaping.
    let rc = unsafe {
        libc::waitid(
            idtype,
            id,
            &mut info,
            libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
        )
    };
    if rc < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: waitid succeeded. si_pid is defined for WEXITED results; 0 means
    // no child changed state.
    let pid = unsafe { info.si_pid() };
    if pid <= 0 {
        return Ok(None);
    }
    // SAFETY: si_pid > 0 so the kernel filled CLD_* status; si_status is the
    // exit code or signal.
    let status = unsafe { info.si_status() };
    Ok(Some(match info.si_code {
        libc::CLD_EXITED => ProcessStatus::Exited { code: Some(status) },
        libc::CLD_KILLED | libc::CLD_DUMPED => ProcessStatus::Signaled { signal: status },
        _ => ProcessStatus::Unknown,
    }))
}

/// Observes whether `pid` exited, without reaping it.
///
/// `waitid(WNOWAIT)` keeps the root an owned zombie, so its process-group id
/// stays reserved for the ownership-checked group signal that follows. A
/// reaping observation here would free the pid and force the group decision to
/// skip its signal (`ECHILD`), leaving the descendants alive.
#[cfg(unix)]
fn observe_pid_wnowait(pid: u32) -> std::io::Result<Option<ProcessStatus>> {
    let pid = libc::pid_t::try_from(pid)
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "pid out of range"))?;
    waitid_wnowait(libc::P_PID, pid as libc::id_t)
}

#[cfg(windows)]
fn observe_handle_without_reaping(child: &Child) -> std::io::Result<Option<ProcessStatus>> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::{HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT};
    use windows_sys::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject};

    let handle = child.as_raw_handle() as HANDLE;
    let waited = unsafe { WaitForSingleObject(handle, 0) };
    match waited {
        WAIT_OBJECT_0 => {
            let mut code = 0u32;
            if unsafe { GetExitCodeProcess(handle, &mut code) } == 0 {
                return Err(std::io::Error::last_os_error());
            }
            // WAIT_OBJECT_0 means the process is signaled/exited. 259 is a
            // valid exit code (STILL_ACTIVE is only meaningful before wait).
            Ok(Some(ProcessStatus::Exited {
                code: Some(code as i32),
            }))
        }
        WAIT_TIMEOUT => Ok(None),
        _ => Err(std::io::Error::last_os_error()),
    }
}

fn retryable_read(error: &std::io::Error) -> bool {
    retryable_write(error)
}

struct DrainDone {
    completed: AtomicBool,
    lock: Mutex<bool>,
    cv: Condvar,
}

impl DrainDone {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            completed: AtomicBool::new(false),
            lock: Mutex::new(false),
            cv: Condvar::new(),
        })
    }

    fn signal(&self) {
        self.completed.store(true, Ordering::Release);
        let mut done = self.lock.lock().unwrap_or_else(|error| error.into_inner());
        *done = true;
        self.cv.notify_all();
    }

    fn is_completed(&self) -> bool {
        self.completed.load(Ordering::Acquire)
    }

    fn wait_until(&self, deadline: Instant) -> bool {
        self.wait_until_observed(deadline, &|| None)
    }

    /// Waits until `deadline`, but re-observes a stored absolute cutoff on
    /// every iteration. A teardown that installs its cutoff while this waiter
    /// is parked must shorten the wait instead of letting the original grace
    /// run to completion.
    fn wait_until_observed<F>(&self, deadline: Instant, stored_cutoff: &F) -> bool
    where
        F: Fn() -> Option<Instant>,
    {
        if self.is_completed() {
            return true;
        }
        let mut done = self.lock.lock().unwrap_or_else(|error| error.into_inner());
        while !*done {
            let now = Instant::now();
            let deadline = stored_cutoff().map_or(deadline, |cutoff| deadline.min(cutoff));
            if now >= deadline {
                return false;
            }
            let (guard, timed) = self
                .cv
                .wait_timeout(
                    done,
                    deadline.saturating_duration_since(now).min(WAIT_SLICE),
                )
                .unwrap_or_else(|error| error.into_inner());
            done = guard;
            if timed.timed_out() && Instant::now() >= deadline {
                return *done;
            }
        }
        true
    }
}

struct InterruptibleReader<R> {
    inner: Mutex<Option<R>>,
    closed: AtomicBool,
}

impl<R: Read> InterruptibleReader<R> {
    fn new(reader: R) -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(Some(reader)),
            closed: AtomicBool::new(false),
        })
    }

    fn take_io(&self) -> Option<R> {
        if self.closed.load(Ordering::Acquire) {
            return None;
        }
        self.inner
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .take()
    }

    fn put_io(&self, io: R) {
        if self.closed.load(Ordering::Acquire) {
            return;
        }
        let mut guard = self.inner.lock().unwrap_or_else(|error| error.into_inner());
        if self.closed.load(Ordering::Acquire) {
            return;
        }
        *guard = Some(io);
    }

    fn read_bytes(&self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let Some(mut reader) = self.take_io() else {
            return Ok(0);
        };
        let result = reader.read(buffer);
        self.put_io(reader);
        result
    }

    fn close(&self) {
        self.closed.store(true, Ordering::Release);
        let _ = self
            .inner
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .take();
    }
}

struct InterruptibleWriter<W> {
    inner: Mutex<Option<W>>,
    closed: AtomicBool,
}

impl<W: Write> InterruptibleWriter<W> {
    fn new(writer: W) -> Self {
        Self {
            inner: Mutex::new(Some(writer)),
            closed: AtomicBool::new(false),
        }
    }

    fn take_io(&self) -> Option<W> {
        if self.closed.load(Ordering::Acquire) {
            return None;
        }
        self.inner
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .take()
    }

    fn put_io(&self, io: W) {
        if self.closed.load(Ordering::Acquire) {
            return;
        }
        let mut guard = self.inner.lock().unwrap_or_else(|error| error.into_inner());
        if self.closed.load(Ordering::Acquire) {
            return;
        }
        *guard = Some(io);
    }

    fn write_bytes(&self, buffer: &[u8]) -> std::io::Result<usize> {
        let Some(mut writer) = self.take_io() else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "stdin is closed",
            ));
        };
        let result = writer.write(buffer);
        self.put_io(writer);
        result
    }

    fn close(&self) {
        self.closed.store(true, Ordering::Release);
        let _ = self
            .inner
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .take();
    }
}

struct StreamDrainer {
    join: Option<JoinHandle<()>>,
    done: Arc<DrainDone>,
    closer: Arc<dyn Fn() + Send + Sync>,
}

impl StreamDrainer {
    fn close(&self) {
        (self.closer)();
    }
}

fn spawn_drainer<R: Read + Send + 'static>(
    name: &'static str,
    reader: R,
    stream: LogStream,
    logs: Arc<Mutex<LogStore>>,
    stop: Arc<AtomicBool>,
    cancellation: CancellationToken,
    deadline: Instant,
) -> Result<StreamDrainer, std::io::Error> {
    let reader = InterruptibleReader::new(reader);
    let done = DrainDone::new();
    let thread_reader = Arc::clone(&reader);
    let thread_done = Arc::clone(&done);
    let join = thread::Builder::new()
        .name(name.to_owned())
        .spawn(move || {
            let mut buffer = [0u8; 8192];
            let finish = |error: bool, abandoned: bool| {
                let mut logs = logs.lock().unwrap_or_else(|error| error.into_inner());
                if error {
                    logs.mark_error(stream);
                }
                if abandoned {
                    // Recorded under the same log synchronization, before the
                    // DrainDone signal below, so the proof can never observe a
                    // stopped read as natural EOF completion.
                    logs.mark_abandoned();
                }
                logs.mark_eof(stream);
            };
            let mut stop_deadline = None;
            loop {
                if stop_deadline.is_none()
                    && (stop.load(Ordering::Acquire)
                        || cancellation.is_cancelled()
                        || Instant::now() >= deadline)
                {
                    stop_deadline = Some(Instant::now() + CLEANUP_GRACE);
                }
                if let Some(stop_deadline) = stop_deadline
                    && Instant::now() >= stop_deadline
                {
                    finish(false, true);
                    thread_done.signal();
                    return;
                }
                match thread_reader.read_bytes(&mut buffer) {
                    Ok(0) => {
                        #[cfg(all(test, unix))]
                        let forced = logs
                            .lock()
                            .unwrap_or_else(|error| error.into_inner())
                            .force_drain_error;
                        #[cfg(not(all(test, unix)))]
                        let forced = false;
                        finish(forced, false);
                        thread_done.signal();
                        return;
                    }
                    Ok(read) => {
                        logs.lock()
                            .unwrap_or_else(|error| error.into_inner())
                            .append(stream, &buffer[..read]);
                    }
                    Err(error) if retryable_read(&error) => {
                        if stop_deadline.is_some() {
                            finish(false, true);
                            thread_done.signal();
                            return;
                        }
                        thread::sleep(
                            deadline
                                .saturating_duration_since(Instant::now())
                                .min(WAIT_SLICE),
                        );
                    }
                    Err(_) => {
                        finish(true, false);
                        thread_done.signal();
                        return;
                    }
                }
            }
        })?;
    Ok(StreamDrainer {
        join: Some(join),
        done,
        closer: Arc::new(move || reader.close()),
    })
}

/// Joins whatever drainers completed by `cutoff` and returns the unfinished
/// ones so ownership stays with the caller for a later proof attempt.
///
/// `stored_cutoff` is re-read before every wait so a teardown cutoff installed
/// after the join started still bounds it.
fn join_stream_drainers<F>(
    drainers: Vec<StreamDrainer>,
    cutoff: Option<Instant>,
    stored_cutoff: F,
) -> (Result<(), BoundedProcessError>, Vec<StreamDrainer>)
where
    F: Fn() -> Option<Instant>,
{
    // One teardown owns exactly one absolute instant. A shorter local floor
    // here would make a pending drainer report `WorkerFailed` before the
    // shared budget expired and disagree with every other cleanup participant.
    let mut result = Ok(());
    let mut remaining = Vec::new();
    for mut drainer in drainers {
        let wait_deadline = match stored_cutoff() {
            Some(stored) => cutoff
                .unwrap_or_else(|| Instant::now() + CLEANUP_GRACE)
                .min(stored),
            None => cutoff.unwrap_or_else(|| Instant::now() + CLEANUP_GRACE),
        };
        if !drainer
            .done
            .wait_until_observed(wait_deadline, &stored_cutoff)
        {
            drainer.close();
            let close_deadline = match stored_cutoff() {
                Some(stored) => cutoff
                    .unwrap_or_else(|| Instant::now() + CLEANUP_GRACE)
                    .min(stored),
                None => cutoff.unwrap_or_else(|| Instant::now() + CLEANUP_GRACE),
            };
            if !drainer
                .done
                .wait_until_observed(close_deadline, &stored_cutoff)
            {
                if result.is_ok() {
                    result = Err(BoundedProcessError::WorkerFailed);
                }
                remaining.push(drainer);
                continue;
            }
        }
        if drainer.done.is_completed() {
            if let Some(join) = drainer.join.take()
                && join.join().is_err()
                && result.is_ok()
            {
                result = Err(BoundedProcessError::WorkerFailed);
            }
        } else {
            remaining.push(drainer);
        }
    }
    (result, remaining)
}

fn wait_child_until(
    process: &ProcessInner,
    child: &mut Child,
    deadline: Instant,
) -> Result<ProcessStatus, BoundedProcessError> {
    loop {
        // A late teardown cutoff owns this wait too: re-observe the one shared
        // instant every iteration rather than keeping the captured grace.
        let deadline = process.effective_deadline(deadline);
        let observed = {
            // The reap frees the pid; the exit sweep's group observation and
            // numeric group signal are serialized against it. Never block past
            // this wait's own deadline for that ordering.
            let Some(_serial) = reap_serial_before(deadline) else {
                return Err(BoundedProcessError::DeadlineElapsed);
            };
            child.try_wait()
        };
        match observed {
            Ok(Some(status)) => return Ok(ProcessStatus::from_exit_status(status)),
            Ok(None) => {
                let now = Instant::now();
                if now >= deadline {
                    return Err(BoundedProcessError::DeadlineElapsed);
                }
                thread::sleep(deadline.saturating_duration_since(now).min(WAIT_SLICE));
            }
            Err(error) => {
                return Err(BoundedProcessError::WaitFailed {
                    os_code: error.raw_os_error(),
                });
            }
        }
    }
}

fn allocate_process_handle() -> ProcessHandle {
    loop {
        let id = NEXT_PROCESS_HANDLE.fetch_add(1, Ordering::Relaxed);
        if id != 0 {
            return ProcessHandle { id, generation: id };
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum TreeCleanup {
    Pending,
    Cleaning,
    Cleaned,
}

/// Typed result of one attempt at the process tree's group decision.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum TreeCleanupOutcome {
    /// The group decision completed (signalled, or proven not to be ours) and
    /// the tree is `Cleaned`.
    Cleaned,
    /// The reap lock could not be taken before this attempt's cutoff, so no
    /// group decision was possible. The tree stays `Pending` and the root
    /// stays unreaped for a later attempt; this is never reported as clean.
    DecisionTimedOut,
    /// The ownership observation proved nothing (for example `EINTR`), so the
    /// numeric group signal was skipped. The tree stays `Pending` and the root
    /// stays unreaped for a later bounded attempt; this is never reported as
    /// clean, even though an exact pidfd signal may have been delivered.
    DecisionInconclusive,
    /// This attempt produced no proof: another owner is still cleaning the
    /// tree, or the test-only stall withheld the `Cleaned` proof after a real
    /// kill. The tree is not reported clean.
    Deferred,
}

struct ChildState {
    child: Option<Child>,
    terminal: Option<ProcessStatus>,
    reaped_before_deadline: bool,
    reaping: bool,
    tree_cleanup: TreeCleanup,
}

#[cfg(all(test, unix))]
#[derive(Default)]
struct TreeCleanupTestHooks {
    before_group_kill: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    on_wait_for_cleanup: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    on_reap: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    last_tree_kill_retained_zombie: AtomicBool,
}

struct DrainJoinState {
    joining: bool,
    /// A *completed* proof. A pending/timed-out attempt is never cached, so a
    /// later bounded cleanup can still establish the real proof.
    result: Option<Result<(), BoundedProcessError>>,
}

struct ProcessInner {
    handle: ProcessHandle,
    pid: u32,
    /// Exit-time visibility for this OS child, independent of the process
    /// table. Dropped with the last handle clone.
    spawn_registration: Option<SpawnRegistration>,
    #[cfg(windows)]
    job: Option<ProcessJob>,
    #[cfg(target_os = "linux")]
    pidfd: Mutex<Option<linux_pidfd::PidFd>>,
    deadline: Instant,
    child: Mutex<ChildState>,
    child_wake: Condvar,
    logs: Arc<Mutex<LogStore>>,
    stdin: Option<Arc<StdinState>>,
    drainers: Mutex<Vec<StreamDrainer>>,
    drainer_join: Mutex<DrainJoinState>,
    drainer_join_wake: Condvar,
    drain_stop: Arc<AtomicBool>,
    cancellation: CancellationToken,
    /// The single absolute cutoff of the teardown that owns this handle. The
    /// destructor reuses it instead of starting a fresh ordinary grace; the
    /// stdin close wait observes it through the same shared cell.
    final_cutoff: Arc<Mutex<Option<Instant>>>,
    /// Test-only proof withholding after a real tree kill.
    stall_tree_cleanup: bool,
    /// Test-only: force the destructor's final reap observation to look
    /// unproven after a successful group decision.
    #[cfg(any(test, feature = "workspace-io-fault"))]
    destructor_reap_unproven: AtomicBool,
    /// Test-only observation point for the ordinary (unbounded) drain join, so
    /// a concurrent bounded teardown can be measured while it is in progress.
    drain_join_observer: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    /// Test-only synchronization point fired from the foreground wait loop
    /// immediately before it parks. A test installs a late cutoff only after
    /// this fires, so the waiter is provably already inside the wait.
    #[cfg(test)]
    wait_loop_observer: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    #[cfg(all(test, unix))]
    test_hooks: TreeCleanupTestHooks,
}

impl ProcessInner {
    fn note_cutoff(&self, cutoff: Instant) {
        let mut stored = self
            .final_cutoff
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if stored.is_none_or(|existing| cutoff < existing) {
            *stored = Some(cutoff);
        }
    }

    fn cleanup_cutoff(&self) -> Option<Instant> {
        *self
            .final_cutoff
            .lock()
            .unwrap_or_else(|error| error.into_inner())
    }
    /// Earliest of the caller's deadline and the absolute teardown cutoff
    /// currently stored on this handle.
    ///
    /// Wait loops call this on every iteration: a cutoff installed by a
    /// concurrent teardown must shorten a wait that already started, including
    /// an ordinary harvest or drainer join.
    fn effective_deadline(&self, deadline: Instant) -> Instant {
        self.cleanup_cutoff()
            .map_or(deadline, |cutoff| deadline.min(cutoff))
    }

    fn map_wait_error(error: std::io::Error) -> BoundedProcessError {
        BoundedProcessError::WaitFailed {
            os_code: error.raw_os_error(),
        }
    }

    fn observe_root_exit_locked(
        &self,
        child: Option<&mut Child>,
    ) -> Result<Option<ProcessStatus>, BoundedProcessError> {
        #[cfg(target_os = "linux")]
        {
            let _ = child;
            let mut pidfd = self.pidfd.lock().unwrap_or_else(|error| error.into_inner());
            if pidfd.is_none() {
                // Retained handles remember the already acquired pidfd. If it
                // could not be obtained, retry once lazily here; a failed
                // retry degrades to the ordinary wait-status observation.
                *pidfd = linux_pidfd::PidFd::open(self.pid).ok();
            }
            if let Some(pidfd) = pidfd.as_ref() {
                return pidfd.observe_exit_wnowait().map_err(Self::map_wait_error);
            }
            drop(pidfd);
            // No pidfd is usable. The observation must still be non-reaping:
            // `waitid(WNOWAIT)` reports the exit while the root stays an owned
            // zombie, so the following group signal can still prove ownership
            // and kill the descendants. `Child::try_wait` is deliberately not
            // used here because it reaps the root, after which the group
            // decision sees `ECHILD` and must skip the signal.
            let Some(_serial) = reap_serial_before(self.effective_deadline(self.deadline)) else {
                return Ok(None);
            };
            observe_pid_wnowait(self.pid).map_err(Self::map_wait_error)
        }
        #[cfg(all(unix, not(target_os = "linux")))]
        {
            let _ = child;
            observe_pid_wnowait(self.pid).map_err(Self::map_wait_error)
        }
        #[cfg(windows)]
        {
            let child = child.ok_or(BoundedProcessError::WaitFailed { os_code: None })?;
            observe_handle_without_reaping(child).map_err(Self::map_wait_error)
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = child;
            Ok(None)
        }
    }

    fn lock_child(&self) -> MutexGuard<'_, ChildState> {
        self.child.lock().unwrap_or_else(|error| error.into_inner())
    }

    fn wait_while_cleaning<'a>(
        &'a self,
        mut state: MutexGuard<'a, ChildState>,
        cutoff: Instant,
    ) -> MutexGuard<'a, ChildState> {
        if state.tree_cleanup == TreeCleanup::Cleaning {
            #[cfg(all(test, unix))]
            self.run_on_wait_for_cleanup_hook();
        }
        let deadline = self.effective_deadline(self.deadline.min(cutoff));
        while state.tree_cleanup == TreeCleanup::Cleaning {
            // Re-observe the stored cutoff each iteration so a teardown that
            // installs it while this waiter is parked shortens the wait.
            let deadline = self.effective_deadline(deadline);
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            let (guard, wait_result) = self
                .child_wake
                .wait_timeout(state, remaining.min(WAIT_SLICE))
                .unwrap_or_else(|error| error.into_inner());
            state = guard;
            if wait_result.timed_out() && Instant::now() >= deadline {
                break;
            }
        }
        state
    }

    fn cleanup_tree_once(&self, cutoff: Instant) -> TreeCleanupOutcome {
        {
            let mut state = self.lock_child();
            loop {
                match state.tree_cleanup {
                    TreeCleanup::Cleaned => return TreeCleanupOutcome::Cleaned,
                    TreeCleanup::Cleaning => {
                        state = self.wait_while_cleaning(state, cutoff);
                        if state.tree_cleanup != TreeCleanup::Cleaned {
                            return TreeCleanupOutcome::Deferred;
                        }
                    }
                    TreeCleanup::Pending => {
                        state.tree_cleanup = TreeCleanup::Cleaning;
                        break;
                    }
                }
            }
        }
        self.drain_stop.store(true, Ordering::Release);
        #[cfg(all(test, unix))]
        self.run_before_group_kill_hook();
        #[cfg(windows)]
        if let Some(job) = &self.job {
            job.terminate();
        }
        #[cfg(unix)]
        {
            #[cfg(test)]
            {
                record_tree_kill_identity(self.pid);
                self.test_hooks
                    .last_tree_kill_retained_zombie
                    .store(proc_is_our_zombie(self.pid), Ordering::Release);
            }
            // Every process-group signal goes through the one
            // ownership-checked helper. It takes the reap lock, proves with
            // `waitid(WNOWAIT)` that this pid still names our unreaped child,
            // signals the numeric group only then, and always delivers the
            // exact pidfd signal. The exit sweep may already have reaped this
            // root; its old group number must never be signalled then.
            #[cfg(target_os = "linux")]
            let pidfd = self
                .pidfd
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .as_ref()
                .map(linux_pidfd::PidFd::raw_fd);
            #[cfg(not(target_os = "linux"))]
            let pidfd = None;
            let decision = signal_owned_group(self.pid, pidfd, cutoff);
            match decision {
                GroupDecision::NotDecided => {
                    // Another reaper holds the reap lock past this cutoff. No
                    // group decision was taken, so the tree cannot be called
                    // clean: keep it Pending (and the root unreaped) so a later
                    // bounded attempt can still decide, and report the reason.
                    let mut state = self.lock_child();
                    state.tree_cleanup = TreeCleanup::Pending;
                    self.child_wake.notify_all();
                    return TreeCleanupOutcome::DecisionTimedOut;
                }
                GroupDecision::Inconclusive => {
                    // The observation proved nothing about this root's group.
                    // The exact pidfd (when present) may have been signalled,
                    // but the numeric group was deliberately skipped because
                    // the pid might no longer name our group. The tree stays
                    // Pending and the leader unreaped so a later bounded
                    // attempt can verify ownership and kill the descendants.
                    let mut state = self.lock_child();
                    state.tree_cleanup = TreeCleanup::Pending;
                    self.child_wake.notify_all();
                    return TreeCleanupOutcome::DecisionInconclusive;
                }
                GroupDecision::Signalled | GroupDecision::Released => {}
            }
        }
        let mut state = self.lock_child();
        if let Some(child) = state.child.as_mut() {
            let _ = child.kill();
        }
        if self.stall_tree_cleanup {
            self.child_wake.notify_all();
            return TreeCleanupOutcome::Deferred;
        }
        state.tree_cleanup = TreeCleanup::Cleaned;
        self.child_wake.notify_all();
        TreeCleanupOutcome::Cleaned
    }

    fn harvest_if_exited(
        &self,
        cutoff: Instant,
    ) -> Result<Option<ProcessStatus>, BoundedProcessError> {
        let cutoff = self.effective_deadline(cutoff);
        {
            let mut state = self.lock_child();
            if let Some(status) = state.terminal {
                return Ok(Some(status));
            }
            if state.reaping {
                return Ok(None);
            }
            if self
                .observe_root_exit_locked(state.child.as_mut())?
                .is_none()
            {
                return Ok(None);
            }
        }
        let _ = self.cleanup_tree_once(self.effective_deadline(cutoff));
        let mut state = self.lock_child();
        if let Some(status) = state.terminal {
            return Ok(Some(status));
        }
        if state.reaping {
            return Ok(None);
        }
        state = self.wait_while_cleaning(state, self.effective_deadline(cutoff));
        if state.tree_cleanup != TreeCleanup::Cleaned {
            return Ok(None);
        }
        if let Some(status) = state.terminal {
            return Ok(Some(status));
        }
        if state.reaping {
            return Ok(None);
        }
        #[cfg(all(test, unix))]
        self.run_on_reap_hook();
        // Reap under the group-signal serialization lock: the exit sweep's
        // WNOWAIT observation and numeric group signal must not interleave
        // with this reap, which frees the pid and with it the group id.
        let reaped = {
            let Some(_serial) = reap_serial_before(self.effective_deadline(cutoff)) else {
                // Another reaper owns the group-signal decision past this
                // cutoff. Leaving the root for a later poll is safer than
                // blocking the cleanup past its own boundary.
                return Ok(None);
            };
            match state.child.as_mut() {
                Some(child) => child.try_wait().map_err(Self::map_wait_error)?,
                None => return Ok(state.terminal),
            }
        };
        let Some(status) = reaped.map(ProcessStatus::from_exit_status) else {
            return Ok(None);
        };
        state.child.take();
        state.terminal = Some(status);
        state.reaped_before_deadline = Instant::now() < self.deadline;
        self.child_wake.notify_all();
        Ok(Some(status))
    }

    fn try_wait(&self) -> Result<Option<ProcessStatus>, BoundedProcessError> {
        // A teardown that owns this handle fixes one absolute cutoff. Harvest
        // and the drainer join re-observe it on every wait, so a cutoff
        // installed after this call started still shortens both.
        let status = self.harvest_if_exited(self.deadline)?;
        if status.is_some() {
            // Re-read after harvesting: the cutoff may have arrived while the
            // waiter was parked inside harvest.
            match self.cleanup_cutoff() {
                Some(cutoff) => {
                    let _ = self.join_drainers_before(cutoff);
                }
                None => {
                    let _ = self.join_drainers();
                }
            }
        }
        Ok(status)
    }

    /// Pure completion observation of one already-owned handle. It reports the
    /// status of a root that this non-reaping observation saw exit, and only
    /// after the handle's exact stdout/stderr drainers reached their natural
    /// EOF completion; a drain error recorded by that real drainer is
    /// propagated instead of dropped, and a drainer stopped at its own
    /// deadline is pending, never proof. It never signals the tree, stops or
    /// closes a drainer, closes stdin, reaps the root, removes state, advances a
    /// generation or retires a view, and it never waits for another thread's
    /// tree cleanup. The exited root stays an owned zombie so the later
    /// authorized cleanup keeps its kill and group identity constraints. The
    /// caller's remaining `deadline` bounds the natural drain completion
    /// observation; a non-exited or undrained child is `Ok(None)`, never
    /// proof.
    fn completion_proof_terminal(
        &self,
        deadline: Instant,
    ) -> Result<Option<ProcessStatus>, BoundedProcessError> {
        let status = {
            let mut state = self.lock_child();
            if let Some(status) = state.terminal {
                // An authorized path already reaped this handle.
                Some(status)
            } else if state.reaping || state.tree_cleanup == TreeCleanup::Cleaning {
                // Another owner is reaping or cleaning this handle. The pure
                // observation neither waits on it nor interferes with it.
                return Ok(None);
            } else {
                self.observe_root_exit_locked(state.child.as_mut())?
            }
        };
        let Some(status) = status else {
            return Ok(None);
        };
        if !self.proof_drainers_within(deadline)? {
            return Ok(None);
        }
        Ok(Some(status))
    }

    /// Natural output-drain proof over this handle's exact drainers. It waits
    /// only until `deadline`, never sets `drain_stop`, never closes a drainer,
    /// never takes a drainer's join handle away from the cleanup path, and
    /// reports true only when every owned drainer reached a natural EOF
    /// completion. A drain error recorded by the real drainer thread is
    /// propagated with priority, never turned into pending. A drainer that
    /// stopped reading at its own deadline signals the same completion but
    /// abandoned unread output; that is pending, never success, and pending
    /// work is not cached. The bounded completion handles are cloned and the
    /// drainers mutex is released before waiting, so this pure observation
    /// never holds the lock a concurrent authorized join needs.
    fn proof_drainers_within(&self, deadline: Instant) -> Result<bool, BoundedProcessError> {
        let done_handles: Vec<Arc<DrainDone>> = {
            let drainers = self
                .drainers
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            drainers
                .iter()
                .map(|drainer| Arc::clone(&drainer.done))
                .collect()
        };
        let mut completed = true;
        for done in &done_handles {
            let effective = self.effective_deadline(deadline);
            if !done.wait_until_observed(effective, &|| self.cleanup_cutoff()) {
                completed = false;
            }
        }
        for stream in [LogStream::Stdout, LogStream::Stderr] {
            if self
                .logs
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .has_error(stream)
            {
                return Err(BoundedProcessError::DrainFailed { stream });
            }
        }
        if self
            .logs
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .is_abandoned()
        {
            return Ok(false);
        }
        Ok(completed)
    }

    /// Authorized cleanup proof of one handle this path already killed: the
    /// existing harvest path reaps the child that kill produced and the
    /// cleanup drain join closes its exact output drainers within the existing
    /// cleanup grace. A signaled group therefore still ends as a real reap
    /// instead of remaining candidate proof forever.
    fn cleanup_proof_terminal(
        &self,
        cutoff: Instant,
    ) -> Result<Option<ProcessStatus>, BoundedProcessError> {
        self.note_cutoff(cutoff);
        let status = self.harvest_if_exited(cutoff)?;
        if status.is_some() {
            self.join_drainers_before(cutoff)?;
        }
        Ok(status)
    }

    fn poll(&self) -> Result<Option<ProcessStatus>, BoundedProcessError> {
        if self.cancellation.is_cancelled() {
            self.kill_process_tree()?;
            let _ = self.reap_after_stop();
            return Err(BoundedProcessError::Cancelled);
        }
        if Instant::now() >= self.deadline {
            // A control observation must not relabel an exit already reaped
            // under the original process clock. Unknown or late exits still
            // follow the process deadline path.
            let state = self.lock_child();
            if state.reaped_before_deadline {
                return Ok(state.terminal);
            }
            drop(state);
            self.kill_process_tree()?;
            let _ = self.reap_after_stop();
            return Err(BoundedProcessError::DeadlineElapsed);
        }
        if let Some(status) = self.try_wait()? {
            return Ok(Some(status));
        }
        Ok(None)
    }

    fn wait_until_with_hook<F>(
        &self,
        deadline: Instant,
        is_cancelled: F,
    ) -> Result<ProcessStatus, BoundedProcessError>
    where
        F: Fn() -> bool,
    {
        loop {
            // A teardown may install its absolute cutoff while this waiter is
            // parked. Re-observe it every iteration instead of trusting the
            // caller's captured deadline; the sleep is sliced so the new
            // instant is noticed within one wait slice.
            let deadline = self.effective_deadline(deadline);
            if self.cancellation.is_cancelled() || is_cancelled() {
                self.kill_process_tree()?;
                let _ = self.reap_after_stop();
                return Err(BoundedProcessError::Cancelled);
            }
            let now = Instant::now();
            if now >= deadline {
                self.kill_process_tree()?;
                let _ = self.reap_after_stop();
                return Err(BoundedProcessError::DeadlineElapsed);
            }
            if let Some(status) = self.try_wait()? {
                self.reap()?;
                return Ok(status);
            }
            #[cfg(test)]
            if let Some(observer) = self
                .wait_loop_observer
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .as_ref()
            {
                observer();
            }
            thread::sleep(deadline.saturating_duration_since(now).min(WAIT_SLICE));
        }
    }

    fn reap(&self) -> Result<ProcessStatus, BoundedProcessError> {
        // Once a teardown fixed the absolute cutoff, the ordinary reap is
        // that teardown's wait: its tree-cleaner contention, terminal
        // observation, stdin close and drainer join all stay inside the one
        // stored instant.
        if let Some(cutoff) = self.cleanup_cutoff() {
            return self.reap_within(cutoff);
        }
        self.cleanup_tree_once(self.effective_deadline(self.deadline));
        let status = loop {
            // A teardown may install its cutoff while this ordinary reap is
            // already running; every wait in this iteration observes that
            // same instant, and a cutoff shorter than the process deadline
            // ends the loop instead of starting a fresh ordinary grace.
            let deadline = self.effective_deadline(self.deadline);
            {
                let state = self.child.lock().unwrap_or_else(|error| error.into_inner());
                if let Some(status) = state.terminal {
                    break status;
                }
                if state.reaping {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    let (guard, wait_result) = self
                        .child_wake
                        .wait_timeout(state, remaining.min(WAIT_SLICE))
                        .unwrap_or_else(|error| error.into_inner());
                    drop(guard);
                    if wait_result.timed_out() && Instant::now() >= deadline {
                        return Err(BoundedProcessError::DeadlineElapsed);
                    }
                    continue;
                }
            }

            if self.cancellation.is_cancelled() {
                self.kill_process_tree()?;
            }
            if Instant::now() >= deadline {
                self.kill_process_tree()?;
            }

            if let Some(status) = self.harvest_if_exited(deadline)? {
                break status;
            }

            if Instant::now() >= deadline {
                let child = {
                    let mut state = self.lock_child();
                    if let Some(status) = state.terminal {
                        break status;
                    }
                    if state.tree_cleanup == TreeCleanup::Cleaning {
                        state = self.wait_while_cleaning(state, deadline);
                    }
                    if let Some(status) = state.terminal {
                        break status;
                    }
                    if state.tree_cleanup != TreeCleanup::Cleaned {
                        return Err(BoundedProcessError::DeadlineElapsed);
                    }
                    if state.reaping {
                        let remaining = deadline.saturating_duration_since(Instant::now());
                        let (guard, wait_result) = self
                            .child_wake
                            .wait_timeout(state, remaining.min(WAIT_SLICE))
                            .unwrap_or_else(|error| error.into_inner());
                        drop(guard);
                        if wait_result.timed_out() && Instant::now() >= deadline {
                            return Err(BoundedProcessError::DeadlineElapsed);
                        }
                        continue;
                    }
                    state.reaping = true;
                    state.child.take()
                };
                if let Some(mut child) = child {
                    let result = wait_child_until(
                        self,
                        &mut child,
                        self.effective_deadline(Instant::now() + CLEANUP_GRACE),
                    );
                    let mut state = self.child.lock().unwrap_or_else(|error| error.into_inner());
                    state.reaping = false;
                    match result {
                        Ok(status) => {
                            state.terminal = Some(status);
                            self.child_wake.notify_all();
                            break status;
                        }
                        Err(error) => {
                            state.child = Some(child);
                            self.child_wake.notify_all();
                            return Err(error);
                        }
                    }
                }
            }

            thread::sleep(
                deadline
                    .saturating_duration_since(Instant::now())
                    .min(WAIT_SLICE),
            );
        };

        // The reap may itself have observed a cutoff installed by a concurrent
        // teardown. Close stdin and join drainers against that stored instant
        // instead of starting an ordinary grace beyond it.
        let cutoff = self.cleanup_cutoff();
        let stdin_result = match (&self.stdin, cutoff) {
            (Some(stdin), Some(cutoff)) => stdin.close_within(cutoff),
            (Some(stdin), None) => stdin.close(),
            (None, _) => Ok(()),
        };
        self.drain_stop.store(true, Ordering::Release);
        let drain_result = match cutoff {
            Some(cutoff) => self.join_drainers_before(cutoff),
            None => self.join_drainers(),
        };
        match (stdin_result, drain_result) {
            (Err(error), _) => Err(error),
            (Ok(()), Err(error)) => Err(error),
            (Ok(()), Ok(())) => Ok(status),
        }
    }

    /// Reaps after a foreground wait observed a stop. A teardown that already
    /// fixed the one absolute cleanup cutoff owns that wait: an ordinary reap
    /// would start fresh stdin and drainer grace beyond the cutoff the rest of
    /// the teardown is measured against.
    fn reap_after_stop(&self) -> Result<ProcessStatus, BoundedProcessError> {
        match self.cleanup_cutoff() {
            Some(cutoff) => self.reap_within(cutoff),
            None => self.reap(),
        }
    }

    /// Bounded reap used by the destructor and by cleanup after its ordinary
    /// deadline already passed. Every wait uses the caller's absolute cutoff;
    /// a kill and a non-blocking exit observation are still attempted so a
    /// killed child is reaped when the kernel already has its status.
    fn reap_within(&self, cutoff: Instant) -> Result<ProcessStatus, BoundedProcessError> {
        self.note_cutoff(cutoff);
        // Another teardown may already have fixed an earlier instant. Use the
        // stored minimum, not the later argument that happened to arrive here.
        let cutoff = self.cleanup_cutoff().unwrap_or(cutoff);
        self.cleanup_tree_once(cutoff);
        let status = loop {
            // Re-observe the one shared instant on every iteration so a
            // cutoff installed while this reap is parked shortens its wait.
            let cutoff = self.effective_deadline(cutoff);
            if let Some(status) = self.lock_child().terminal {
                break status;
            }
            if let Some(status) = self.harvest_if_exited(cutoff)? {
                break status;
            }
            let now = Instant::now();
            if now >= cutoff {
                return Err(BoundedProcessError::DeadlineElapsed);
            }
            thread::sleep(cutoff.saturating_duration_since(now).min(WAIT_SLICE));
        };
        let cutoff = self.cleanup_cutoff().unwrap_or(cutoff);
        let stdin_result = match &self.stdin {
            Some(stdin) => stdin.close_within(cutoff),
            None => Ok(()),
        };
        self.drain_stop.store(true, Ordering::Release);
        let drain_result = self.join_drainers_before(cutoff);
        match (stdin_result, drain_result) {
            (Err(error), _) => Err(error),
            (Ok(()), Err(error)) => Err(error),
            (Ok(()), Ok(())) => Ok(status),
        }
    }

    fn join_drainers(&self) -> Result<(), BoundedProcessError> {
        self.join_drainers_until(None)
    }

    /// Joins the output drainers under the caller's absolute cutoff: a bounded
    /// cleanup never starts a fresh ordinary grace after the cutoff, and it
    /// never blocks on another owner's unbounded join.
    fn join_drainers_before(&self, cutoff: Instant) -> Result<(), BoundedProcessError> {
        self.note_cutoff(cutoff);
        self.join_drainers_until(Some(cutoff))
    }

    fn join_drainers_until(&self, cutoff: Option<Instant>) -> Result<(), BoundedProcessError> {
        self.drain_stop.store(true, Ordering::Release);
        let mut state = self
            .drainer_join
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if let Some(result) = &state.result {
            return result.clone();
        }
        if state.joining {
            // One waiter owns the join. Another owner may already be inside it;
            // wait for that handoff without a bound while no cutoff exists, and
            // immediately switch to the stored absolute cutoff if a teardown
            // installs one while this waiter is parked.
            loop {
                if let Some(result) = &state.result {
                    return result.clone();
                }
                if !state.joining {
                    break;
                }
                let bound = cutoff.into_iter().chain(self.cleanup_cutoff()).min();
                match bound {
                    None => {
                        state = self
                            .drainer_join_wake
                            .wait_timeout(state, WAIT_SLICE)
                            .unwrap_or_else(|error| error.into_inner())
                            .0;
                    }
                    Some(bound) => {
                        let now = Instant::now();
                        if now >= bound {
                            return Err(BoundedProcessError::WorkerFailed);
                        }
                        let (guard, timed_out) = self
                            .drainer_join_wake
                            .wait_timeout(
                                state,
                                bound.saturating_duration_since(now).min(WAIT_SLICE),
                            )
                            .unwrap_or_else(|error| error.into_inner());
                        state = guard;
                        if let Some(result) = &state.result {
                            return result.clone();
                        }
                        if timed_out.timed_out() && Instant::now() >= bound {
                            return Err(BoundedProcessError::WorkerFailed);
                        }
                    }
                }
            }
        }
        state.joining = true;
        drop(state);
        if cutoff.is_none() && self.cleanup_cutoff().is_none() {
            let observer = self
                .drain_join_observer
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .clone();
            if let Some(observer) = observer {
                observer();
            }
        }
        let taken = self
            .drainers
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .drain(..)
            .collect::<Vec<_>>();
        let (mut result, remaining) = join_stream_drainers(taken, cutoff, || self.cleanup_cutoff());
        if result.is_ok() {
            for stream in [LogStream::Stdout, LogStream::Stderr] {
                if self
                    .logs
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .has_error(stream)
                {
                    result = Err(BoundedProcessError::DrainFailed { stream });
                    break;
                }
            }
        }
        let pending = !remaining.is_empty();
        {
            let mut state = self
                .drainer_join
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            state.joining = false;
            if !pending && !matches!(result, Err(BoundedProcessError::WorkerFailed)) {
                state.result = Some(result.clone());
            }
            if pending {
                self.drainers
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .extend(remaining);
            }
            self.drainer_join_wake.notify_all();
        }
        if pending {
            return Err(BoundedProcessError::WorkerFailed);
        }
        result
    }

    fn kill_process_tree(&self) -> Result<(), BoundedProcessError> {
        // A stored teardown cutoff owns this wait too: waiting for another
        // tree cleaner must not extend past the absolute instant the whole
        // teardown is measured against.
        let cutoff = self.cleanup_cutoff().unwrap_or(self.deadline);
        self.cleanup_tree_once(cutoff);
        Ok(())
    }

    fn snapshot(&self, stream: LogStream, offset: Option<u64>) -> LogSnapshot {
        self.logs
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .snapshot(stream, offset)
    }

    #[cfg(all(test, unix))]
    fn run_hook(hook: &Mutex<Option<Arc<dyn Fn() + Send + Sync>>>) {
        let hook = hook
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone();
        if let Some(hook) = hook {
            hook();
        }
    }

    #[cfg(all(test, unix))]
    fn run_before_group_kill_hook(&self) {
        Self::run_hook(&self.test_hooks.before_group_kill);
    }

    #[cfg(all(test, unix))]
    fn run_on_wait_for_cleanup_hook(&self) {
        Self::run_hook(&self.test_hooks.on_wait_for_cleanup);
    }

    #[cfg(all(test, unix))]
    fn run_on_reap_hook(&self) {
        Self::run_hook(&self.test_hooks.on_reap);
    }
}

impl Drop for ProcessInner {
    fn drop(&mut self) {
        // Never start a fresh ordinary grace here: when a teardown already
        // stored its absolute cutoff, the destructor must finish inside that
        // same budget (an expired cutoff means no further waiting).
        let cutoff = self
            .cleanup_cutoff()
            .unwrap_or_else(|| Instant::now() + CLEANUP_GRACE);
        self.note_cutoff(cutoff);
        self.cancellation.cancel();
        self.drain_stop.store(true, Ordering::Release);
        let _ = self.cleanup_tree_once(cutoff);
        if let Some(stdin) = &self.stdin {
            let _ = stdin.close_within(cutoff);
        }
        // Test-only: the unproven-observation seam still performs the real
        // group decision, but neither harvests nor reaps the leader here, so
        // the decided-but-unproven branch below is exercised before the
        // bounded reclaimer takes over.
        #[cfg(any(test, feature = "workspace-io-fault"))]
        let force_unproven_teardown = self.destructor_reap_unproven.load(Ordering::SeqCst);
        #[cfg(not(any(test, feature = "workspace-io-fault")))]
        let force_unproven_teardown = false;
        if !force_unproven_teardown {
            let _ = self.reap_within(cutoff);
        }
        let state = self
            .child
            .get_mut()
            .unwrap_or_else(|error| error.into_inner());
        // The destructor obeys the same decision-before-reap rule as every
        // other reaper. Releasing the leader frees its pid and with it the
        // process-group id, so a trial wait may only run after the group
        // decision proved the tree ours and signalled it.
        let decided = state.tree_cleanup == TreeCleanup::Cleaned;
        let mut unreaped_child = None;
        if let Some(mut child) = state.child.take() {
            if !decided {
                // No group decision was taken: descendants may still be alive.
                // Keep the leader unreaped so the group id stays reserved.
                unreaped_child = Some(child);
            } else {
                // Serialize the final reap with the exit sweep's group
                // observation and numeric group signal, bounded by this
                // teardown's cutoff. A successful decision proves the tree was
                // signalled, not that this owner observed the reap: if the
                // wait cannot prove it, the handle keeps true ownership below
                // instead of reporting a clean tree.
                let observed = if force_unproven_teardown {
                    None
                } else {
                    reap_serial_before(cutoff).map(|_serial| child.try_wait())
                };
                match observed {
                    Some(Ok(Some(_))) => {}
                    _ => unreaped_child = Some(child),
                }
            }
        }
        // On every unproven branch the child and its exit-sweep registration
        // are handed to the bounded reclaimer together. The registration is
        // what keeps the sweep able to name the tree; dropping it on an
        // unproven teardown would forget a live child. The reclaimer drops it
        // only after an independently proven disappearance, so a long-lived
        // caller does not accumulate unreachable records.
        #[cfg(unix)]
        match (unreaped_child, self.spawn_registration.take()) {
            (Some(child), Some(registration)) => {
                spawn_registry::retain_unproven(self.pid, child, registration);
            }
            // Defensive: an unproven child without a registration can only be
            // kept alive by leaking its handle, exactly as before.
            (Some(child), None) => std::mem::forget(child),
            (None, Some(registration)) => drop(registration),
            (None, None) => {}
        }
        // Non-Unix keeps its pre-existing cleanup semantics: there is no
        // process-group registration to reclaim, so an unproven leader is
        // leaked to keep its group id reserved, and the registration is
        // forgotten exactly when no group decision was taken.
        #[cfg(not(unix))]
        match (unreaped_child, self.spawn_registration.take()) {
            (Some(child), Some(registration)) => {
                if !decided {
                    std::mem::forget(registration);
                }
                std::mem::forget(child);
            }
            (Some(child), None) => std::mem::forget(child),
            (None, Some(registration)) => {
                if !decided {
                    std::mem::forget(registration);
                }
            }
            (None, None) => {}
        }
        let _ = self.join_drainers_before(cutoff);
    }
}

/// Stable opaque process identity containing a non-reused generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ProcessHandle {
    id: u64,
    generation: u64,
}

impl ProcessHandle {
    pub fn id(self) -> u64 {
        self.id
    }

    pub fn generation(self) -> u64 {
        self.generation
    }
}

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn run_job_attach_and_resume<A, R, T>(
    attach: A,
    resume: R,
    terminate_on_failure: T,
) -> std::io::Result<()>
where
    A: FnOnce() -> std::io::Result<()>,
    R: FnOnce() -> std::io::Result<()>,
    T: FnOnce(),
{
    if let Err(error) = attach() {
        terminate_on_failure();
        return Err(error);
    }
    if let Err(error) = resume() {
        terminate_on_failure();
        return Err(error);
    }
    Ok(())
}

#[cfg(unix)]
fn configure_confined_cwd(
    command: &mut std::process::Command,
    directory: &ConfinedDirectory,
    proc_fd_dir: &std::path::Path,
) -> std::io::Result<Option<std::os::fd::OwnedFd>> {
    #[cfg(not(target_os = "linux"))]
    let _ = proc_fd_dir;
    let fd = directory.as_raw_fd();
    #[cfg(target_os = "linux")]
    let retained = {
        use std::os::fd::{AsRawFd, FromRawFd};
        // Both std spawn routes install piped stdio before changing cwd. Keep
        // low-numbered directory descriptors out of that remapping namespace.
        let duplicate = if fd <= libc::STDERR_FILENO {
            // SAFETY: fcntl only duplicates the retained descriptor, atomically
            // setting CLOEXEC. Its successful return is a new owned descriptor.
            let duplicate = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3) };
            if duplicate < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Some(unsafe { std::os::fd::OwnedFd::from_raw_fd(duplicate) })
        } else {
            None
        };
        let fd = duplicate.as_ref().map_or(fd, AsRawFd::as_raw_fd);
        if let Some(path) = trusted_proc_fd_path(fd, proc_fd_dir) {
            // No pre_exec callback: std can use its supported posix_spawn chdir
            // action. The caller retains both the directory and any duplicate
            // until spawn returns; CLOEXEC closes them only after chdir.
            command.current_dir(path);
            return Ok(duplicate);
        }
        duplicate
    };
    #[cfg(target_os = "linux")]
    let fd = {
        use std::os::fd::AsRawFd;
        retained.as_ref().map_or(fd, AsRawFd::as_raw_fd)
    };
    // SAFETY: `fchdir` is async-signal-safe. The caller retains the directory
    // (and any low-fd duplicate) until spawn returns. Never fall back to the
    // original pathname, which may have been renamed or replaced.
    unsafe {
        command.pre_exec(move || {
            if libc::fchdir(fd) != 0 {
                Err(std::io::Error::last_os_error())
            } else {
                Ok(())
            }
        });
    }
    #[cfg(target_os = "linux")]
    return Ok(retained);
    #[cfg(not(target_os = "linux"))]
    Ok(None)
}

#[cfg(target_os = "linux")]
fn trusted_proc_fd_path(fd: std::os::fd::RawFd, proc_fd_dir: &std::path::Path) -> Option<PathBuf> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::MetadataExt;

    let proc_directory = std::fs::File::open(proc_fd_dir).ok()?;
    let mut filesystem = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: fstatfs initializes the provided storage on success. The proc
    // directory is held open for the check, and no borrowed descriptor closes.
    if unsafe { libc::fstatfs(proc_directory.as_raw_fd(), filesystem.as_mut_ptr()) } != 0 {
        return None;
    }
    if unsafe { filesystem.assume_init() }.f_type != libc::PROC_SUPER_MAGIC {
        return None;
    }
    let path = proc_fd_dir.join(fd.to_string());
    let actual = std::fs::metadata(&path).ok()?;
    let mut held = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: the caller retains fd; fstat initializes the storage on success.
    if unsafe { libc::fstat(fd, held.as_mut_ptr()) } != 0 {
        return None;
    }
    let held = unsafe { held.assume_init() };
    (actual.is_dir() && actual.dev() == held.st_dev && actual.ino() == held.st_ino).then_some(path)
}

fn unbounded_deadline() -> Instant {
    Instant::now() + Duration::from_secs(365 * 24 * 60 * 60)
}

/// A background-capable bounded process object.
pub struct BoundedProcess {
    handle: BoundedProcessHandle,
}

impl Deref for BoundedProcess {
    type Target = BoundedProcessHandle;
    fn deref(&self) -> &BoundedProcessHandle {
        &self.handle
    }
}

impl fmt::Debug for BoundedProcess {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BoundedProcess")
            .field("handle", &self.handle.process.handle)
            .field("pid", &self.handle.process.pid)
            .finish_non_exhaustive()
    }
}

impl BoundedProcess {
    /// Spawns a process with native argv semantics and bounded piped stdio.
    pub fn spawn(request: BoundedProcessRequest) -> Result<Self, BoundedProcessError> {
        Self::spawn_internal(request, false)
    }

    fn spawn_for_exec(request: BoundedProcessRequest) -> Result<Self, BoundedProcessError> {
        Self::spawn_internal(request, true)
    }

    fn spawn_internal(
        mut request: BoundedProcessRequest,
        close_after_initial: bool,
    ) -> Result<Self, BoundedProcessError> {
        request
            .validate()
            .map_err(BoundedProcessError::InvalidRequest)?;
        let now = Instant::now();
        let deadline = request.effective_deadline(now)?;
        if request
            .cancellation_token
            .as_ref()
            .is_some_and(CancellationToken::is_cancelled)
        {
            return Err(BoundedProcessError::Cancelled);
        }

        let confined_cwd = request.confined_cwd.clone();
        #[cfg(unix)]
        let mut confined_cwd_descriptor = None;
        // The packaged `tools serve` path may end with `std::process::exit`,
        // which cannot join a worker parked between the successful spawn and
        // its pid record. On that path the direct child is a pre-exec gate
        // that cannot run tool code until the registry has recorded its pid.
        #[cfg(target_os = "linux")]
        let mut gate_channel = if request.exec_gate {
            Some(
                exec_gate::GateChannel::open()
                    .map_err(|error| BoundedProcessError::Spawn(spawn_error(&error)))?,
            )
        } else {
            None
        };
        #[cfg(target_os = "linux")]
        let mut command = if let Some(channel) = &gate_channel {
            let mut command = std::process::Command::new("/proc/self/exe");
            // The gate receives the exact target argv after a fixed prefix and
            // execs it in place. Its environment is the target environment and
            // its cwd is the target cwd, both already configured below.
            //
            // The control endpoint keeps the number the socketpair assigned;
            // `pre_exec` only clears `CLOEXEC` on this child's copy, so no
            // fixed descriptor (and no stdio/error-pipe slot) is assumed.
            command
                .arg(exec_gate::EXEC_GATE_ARG)
                .arg(channel.child_fd().to_string())
                .arg("--");
            command.args(&request.argv);
            command
        } else {
            let mut command = std::process::Command::new(&request.argv[0]);
            command.args(&request.argv[1..]);
            command
        };
        #[cfg(not(target_os = "linux"))]
        let mut command = {
            let mut command = std::process::Command::new(&request.argv[0]);
            command.args(&request.argv[1..]);
            command
        };
        if let Some(directory) = &confined_cwd {
            #[cfg(unix)]
            {
                confined_cwd_descriptor = configure_confined_cwd(
                    &mut command,
                    directory,
                    std::path::Path::new("/proc/self/fd"),
                )
                .map_err(|error| BoundedProcessError::Spawn(spawn_error(&error)))?;
            }
            #[cfg(not(unix))]
            {
                let _ = directory;
                return Err(BoundedProcessError::InvalidRequest(
                    ValidationError::ConfinedCwdUnsupported,
                ));
            }
        } else {
            let cwd =
                request
                    .resolved_cwd()
                    .cloned()
                    .ok_or(BoundedProcessError::InvalidRequest(
                        ValidationError::CwdRequired,
                    ))?;
            command.current_dir(cwd);
        }
        command.env_clear();
        command.envs(&request.env);
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(unix)]
        command.process_group(0);
        #[cfg(windows)]
        command.creation_flags(windows_sys::Win32::System::Threading::CREATE_SUSPENDED);
        #[cfg(target_os = "linux")]
        if let Some(channel) = &gate_channel {
            let child_fd = channel.child_fd();
            // SAFETY: the closure runs in the forked child between `fork` and
            // `exec` and performs only async-signal-safe descriptor operations.
            // It remaps the gate's control endpoint to a fixed descriptor so a
            // concurrent spawn can never inherit a non-`CLOEXEC` copy.
            unsafe {
                command.pre_exec(move || exec_gate::prepare_gate_child(child_fd));
            }
        }

        // The fence boundary runs after every fallible request validation and
        // cwd/environment setup, immediately before the syscall. A refusal here
        // leaves no child and no publication, so the caller may still
        // interrupt the token as unpublished.
        if let Some(before_spawn) = request.before_spawn.take() {
            before_spawn()?;
        }
        // Cross the exit-sweep fence immediately before the syscall. Once the
        // sweep latches `closing`, no new child may be created; a reservation
        // that wins this check is waited for by the sweep until it publishes.
        let Some(mut spawn_reservation) = spawn_registry::begin_spawn() else {
            return Err(BoundedProcessError::ShuttingDown);
        };
        let mut child = match command.spawn() {
            Ok(child) => child,
            Err(error) => {
                // Release the in-flight slot before returning: a waiting
                // sweep must not time out on a spawn that never happened.
                drop(spawn_reservation);
                return Err(BoundedProcessError::Spawn(spawn_error(&error)));
            }
        };
        #[cfg(target_os = "linux")]
        if let Some(channel) = gate_channel.as_mut() {
            // The parent must not keep the child endpoint open, or the
            // exec-success EOF can never be observed after the release.
            channel.close_child_end();
        }
        #[cfg(unix)]
        drop(confined_cwd_descriptor);
        drop(confined_cwd);
        let pid = child.id();
        // Irreversible native boundary: the OS child exists from this point on.
        //
        // This is the narrowest ownership window: the child exists but the
        // registry cannot name it yet. A test parks a worker exactly here to
        // prove the exit sweep accounts for a reservation that never records
        // its pid.
        #[cfg(any(test, feature = "workspace-io-fault"))]
        spawn_registry::pause_between_spawn_and_record_for_test(pid);
        // The pid becomes visible to the exit sweep here, before `on_spawned`
        // and before publication. A worker that is parked or dies between the
        // syscall and its publication therefore cannot hide a live child: the
        // sweep signals and reaps the recorded root directly, even when this
        // thread is gone by the time the process exits.
        //
        // `false` means the sweep's final drain already abandoned this
        // reservation; it terminated and reaped the pre-exec gate, so no tool
        // code can ever run under this spawn and no handle may be handed out.
        // The existing refusal flow still runs: the OS effect is recorded and
        // `publish` observes the tombstone.
        let recorded = spawn_reservation.record_spawned(pid);
        #[cfg(target_os = "linux")]
        if recorded {
            if let Some(mut channel) = gate_channel.take() {
                // Test-only: park at the registration-to-release seam, where
                // the exit sweep can drain and reap the exact reservation
                // before the release write.
                #[cfg(any(test, feature = "workspace-io-fault"))]
                spawn_registry::pause_between_record_and_release_for_test(pid);
                // Release the gate only after the registry names its pid. The
                // confirmation distinguishes a real `exec` (EOF), a typed exec
                // failure, a release that was never delivered, and an
                // ambiguous post-release result.
                match channel.release_and_confirm(pid) {
                    Ok(()) => {}
                    Err(failure) => {
                        // The release may have reached the tool only when the
                        // confirmation is ambiguous. A typed exec errno or a
                        // failed write proves that no tool code ran and must
                        // stay a spawn error even when the sweep owns the
                        // exact reservation.
                        let keep_effect = failure.may_have_reached_tool();
                        let cleanup = spawn_reservation.clean_up_failed_release(
                            pid,
                            child,
                            Instant::now() + CLEANUP_GRACE,
                        );
                        if keep_effect {
                            // The tool may have executed. Preserve the
                            // ledger's real-effect record even though this
                            // call fails.
                            if let Some(on_spawned) = request.on_spawned.take() {
                                on_spawned(pid);
                            }
                        }
                        #[cfg(any(test, feature = "workspace-io-fault"))]
                        note_gate_release_failure_for_test(pid, &failure, cleanup, keep_effect);
                        return Err(gate_release_failure_error(&failure, cleanup));
                    }
                }
            }
        } else {
            // The abandoned gate was killed and reaped by `record_spawned`.
            // Dropping the channel must never release it.
            drop(gate_channel.take());
        }
        // Record the real effect before any branch that can return. The OS
        // child existed, so a setup failure, a refused publication or an exit
        // sweep that already abandoned this reservation must all leave the
        // spawn recorded instead of reporting a call that never had an effect.
        // In the gated abandoned case the effect names the killed pre-exec
        // gate, which never ran tool code.
        if let Some(on_spawned) = request.on_spawned.take() {
            on_spawned(pid);
        }
        #[cfg(any(test, feature = "workspace-io-fault"))]
        spawn_registry::pause_between_spawn_and_publish_for_test(pid);
        // `None` means the exit sweep already abandoned this reservation: the
        // child was signalled and reaped by the sweep's final drain (or by this
        // publisher when its record landed after that drain), so this spawn
        // must refuse instead of handing out a dead handle.
        let Some(spawn_registration) = spawn_reservation.publish(pid) else {
            return Err(BoundedProcessError::ShuttingDown);
        };

        let logs = Arc::new(Mutex::new(LogStore::new(
            request.stdout_limit,
            request.stderr_limit,
            request.total_limit,
        )));
        let cancellation = request.cancellation_token.unwrap_or_default();
        let drain_stop = Arc::new(AtomicBool::new(false));
        // One absolute teardown instant is shared with the stdin writer, so a
        // cutoff installed while its close wait is parked shortens that wait
        // instead of letting the captured ordinary grace run out.
        let final_cutoff: Arc<Mutex<Option<Instant>>> = Arc::new(Mutex::new(None));
        let mut stdin_state: Option<Arc<StdinState>> = None;
        let mut drainers: Vec<StreamDrainer> = Vec::with_capacity(2);
        let retain_sink = request.retain_on_setup_failure.clone();
        let stall_tree_cleanup = request.stall_tree_cleanup;
        #[cfg(target_os = "linux")]
        let mut acquired_pidfd: Option<linux_pidfd::PidFd> = None;

        // Every failure below retains the real OS child (and any drainer that
        // already exists) through the caller's ownership sink. The child is
        // never forgotten: only an independently proven reap and worker exit
        // may release it.
        macro_rules! setup_failure {
            ($error:expr) => {{
                if let Some(sink) = &retain_sink {
                    let inner = ProcessInner {
                        handle: allocate_process_handle(),
                        pid,
                        spawn_registration: Some(spawn_registration),
                        #[cfg(windows)]
                        job: None,
                        #[cfg(target_os = "linux")]
                        pidfd: Mutex::new(acquired_pidfd.take()),
                        deadline,
                        child: Mutex::new(ChildState {
                            child: Some(child),
                            terminal: None,
                            reaped_before_deadline: false,
                            reaping: false,
                            tree_cleanup: TreeCleanup::Pending,
                        }),
                        child_wake: Condvar::new(),
                        logs: Arc::clone(&logs),
                        stdin: stdin_state.clone(),
                        drainers: Mutex::new(std::mem::take(&mut drainers)),
                        drainer_join: Mutex::new(DrainJoinState {
                            joining: false,
                            result: None,
                        }),
                        drainer_join_wake: Condvar::new(),
                        drain_stop: Arc::clone(&drain_stop),
                        cancellation: cancellation.clone(),
                        final_cutoff: Arc::clone(&final_cutoff),
                        stall_tree_cleanup,
                        #[cfg(any(test, feature = "workspace-io-fault"))]
                        destructor_reap_unproven: AtomicBool::new(false),
                        drain_join_observer: Mutex::new(None),
                        #[cfg(test)]
                        wait_loop_observer: Mutex::new(None),
                        #[cfg(all(test, unix))]
                        test_hooks: TreeCleanupTestHooks::default(),
                    };
                    *sink.lock().unwrap_or_else(|error| error.into_inner()) =
                        Some(BoundedProcessHandle {
                            process: Arc::new(inner),
                        });
                }
                return Err($error);
            }};
        }

        if request.post_spawn_failure {
            setup_failure!(BoundedProcessError::Spawn(SpawnError {
                kind: SpawnErrorKind::Other,
                os_code: None,
            }));
        }
        #[cfg(target_os = "linux")]
        match linux_pidfd::PidFd::open(pid) {
            Ok(pidfd) => acquired_pidfd = Some(pidfd),
            Err(error) => setup_failure!(BoundedProcessError::Spawn(spawn_error(&error))),
        }
        #[cfg(windows)]
        let job = match ProcessJob::attach_and_resume(&child) {
            Ok(job) => Some(job),
            Err(error) => setup_failure!(BoundedProcessError::Spawn(spawn_error(&error))),
        };
        let stdin = match child.stdin.take() {
            Some(stdin) => stdin,
            None => setup_failure!(BoundedProcessError::Spawn(SpawnError {
                kind: SpawnErrorKind::Other,
                os_code: None,
            })),
        };
        let stdout = match child.stdout.take() {
            Some(stdout) => stdout,
            None => setup_failure!(BoundedProcessError::Spawn(SpawnError {
                kind: SpawnErrorKind::Other,
                os_code: None,
            })),
        };
        let stderr = match child.stderr.take() {
            Some(stderr) => stderr,
            None => setup_failure!(BoundedProcessError::Spawn(SpawnError {
                kind: SpawnErrorKind::Other,
                os_code: None,
            })),
        };
        #[cfg(unix)]
        if let Err(error) = super::shared::set_pipe_nonblocking(&stdout) {
            setup_failure!(BoundedProcessError::Spawn(spawn_error(&error)));
        }
        #[cfg(unix)]
        if let Err(error) = super::shared::set_pipe_nonblocking(&stderr) {
            setup_failure!(BoundedProcessError::Spawn(spawn_error(&error)));
        }
        #[cfg(windows)]
        let stdout = match super::windows_stdio::CancellableRead::from_stdout(stdout) {
            Ok(stdout) => stdout,
            Err(error) => setup_failure!(BoundedProcessError::Spawn(spawn_error(&error))),
        };
        #[cfg(windows)]
        let stderr = match super::windows_stdio::CancellableRead::from_stderr(stderr) {
            Ok(stderr) => stderr,
            Err(error) => setup_failure!(BoundedProcessError::Spawn(spawn_error(&error))),
        };
        #[cfg(not(any(unix, windows)))]
        {
            setup_failure!(BoundedProcessError::Spawn(SpawnError {
                kind: SpawnErrorKind::Other,
                os_code: None,
            }));
        }

        stdin_state = match StdinState::new(
            stdin,
            request.stdin,
            close_after_initial,
            cancellation.clone(),
            deadline,
            Arc::clone(&final_cutoff),
        ) {
            Ok(state) => Some(state),
            Err(error) => setup_failure!(BoundedProcessError::Spawn(spawn_error(&error))),
        };
        match spawn_drainer(
            "bounded-process-stdout",
            stdout,
            LogStream::Stdout,
            Arc::clone(&logs),
            Arc::clone(&drain_stop),
            cancellation.clone(),
            deadline,
        ) {
            Ok(drainer) => drainers.push(drainer),
            Err(error) => setup_failure!(BoundedProcessError::Spawn(spawn_error(&error))),
        }
        if request.stderr_drainer_failure {
            let (_, remaining) =
                join_stream_drainers(drainers, Some(Instant::now() + CLEANUP_GRACE), || None);
            drainers = remaining;
            setup_failure!(BoundedProcessError::Spawn(SpawnError {
                kind: SpawnErrorKind::Other,
                os_code: None,
            }));
        }
        match spawn_drainer(
            "bounded-process-stderr",
            stderr,
            LogStream::Stderr,
            Arc::clone(&logs),
            Arc::clone(&drain_stop),
            cancellation.clone(),
            deadline,
        ) {
            Ok(drainer) => drainers.push(drainer),
            Err(error) => {
                // Retain the drainer that already started instead of dropping
                // its join handle: the retained handle's cleanup proves it.
                let (_, remaining) =
                    join_stream_drainers(drainers, Some(Instant::now() + CLEANUP_GRACE), || None);
                drainers = remaining;
                setup_failure!(BoundedProcessError::Spawn(spawn_error(&error)));
            }
        }

        let inner = Arc::new(ProcessInner {
            handle: allocate_process_handle(),
            pid,
            spawn_registration: Some(spawn_registration),
            #[cfg(windows)]
            job,
            #[cfg(target_os = "linux")]
            pidfd: Mutex::new(acquired_pidfd),
            deadline,
            child: Mutex::new(ChildState {
                child: Some(child),
                terminal: None,
                reaped_before_deadline: false,
                reaping: false,
                tree_cleanup: TreeCleanup::Pending,
            }),
            child_wake: Condvar::new(),
            logs,
            stdin: stdin_state,
            drainers: Mutex::new(drainers),
            drainer_join: Mutex::new(DrainJoinState {
                joining: false,
                result: None,
            }),
            drainer_join_wake: Condvar::new(),
            drain_stop,
            cancellation,
            final_cutoff,
            stall_tree_cleanup,
            #[cfg(any(test, feature = "workspace-io-fault"))]
            destructor_reap_unproven: AtomicBool::new(false),
            drain_join_observer: Mutex::new(None),
            #[cfg(test)]
            wait_loop_observer: Mutex::new(None),
            #[cfg(all(test, unix))]
            test_hooks: TreeCleanupTestHooks::default(),
        });
        Ok(Self {
            handle: BoundedProcessHandle { process: inner },
        })
    }

    fn inner(&self) -> &ProcessInner {
        &self.handle.process
    }
}

/// A cloneable lifecycle reference that keeps a background process alive.
#[derive(Clone)]
pub struct BoundedProcessHandle {
    process: Arc<ProcessInner>,
}

impl fmt::Debug for BoundedProcessHandle {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BoundedProcessHandle")
            .field("handle", &self.process.handle)
            .finish_non_exhaustive()
    }
}

impl BoundedProcess {
    pub fn lifecycle_handle(&self) -> BoundedProcessHandle {
        self.handle.clone()
    }
}

impl BoundedProcessHandle {
    pub fn handle(&self) -> ProcessHandle {
        self.process.handle
    }

    pub fn pid(&self) -> u32 {
        self.process.pid
    }

    pub fn deadline(&self) -> Instant {
        self.process.deadline
    }

    /// Absolute cleanup cutoff stored by a bounded teardown, if any.
    pub(crate) fn cleanup_cutoff(&self) -> Option<Instant> {
        self.process.cleanup_cutoff()
    }

    /// Installs the table's absolute shutdown cutoff on this retained handle.
    pub(crate) fn note_cleanup_cutoff(&self, cutoff: Instant) {
        self.process.note_cutoff(cutoff);
    }

    /// Installs an observation point for the cutoff this handle's stdin worker
    /// actually waits against.
    #[doc(hidden)]
    pub fn set_stdin_close_observer(&self, observer: StdinCloseObserver) {
        if let Some(stdin) = self.process.stdin.as_ref() {
            *stdin
                .close_observer
                .lock()
                .unwrap_or_else(|error| error.into_inner()) = Some(observer);
        }
    }

    /// True while this handle's initial-stdin writer has not completed.
    #[doc(hidden)]
    pub fn initial_stdin_pending_for_test(&self) -> bool {
        self.process
            .stdin
            .as_ref()
            .is_some_and(|stdin| !stdin.done.is_completed())
    }

    /// Test-only: force the destructor's final reap observation to look
    /// unproven after a successful group decision, so the retained-ownership
    /// branch is exercised deterministically.
    #[cfg(any(test, feature = "workspace-io-fault"))]
    #[doc(hidden)]
    pub fn force_destructor_reap_unproven_for_test(&self) {
        self.process
            .destructor_reap_unproven
            .store(true, Ordering::SeqCst);
    }

    pub fn try_wait(&self) -> Result<Option<ProcessStatus>, BoundedProcessError> {
        self.process.try_wait()
    }

    /// Pure, phase-independent completion proof for one owned handle: a
    /// non-reaping observation of an already-exited root plus the natural EOF
    /// completion of its stdout/stderr drainers bounded by `deadline`, with
    /// propagated drain errors and a stopped read reported as pending. It
    /// performs no kill, reap, drainer stop, stdin close or table change.
    pub(crate) fn completion_proof_terminal(
        &self,
        deadline: Instant,
    ) -> Result<Option<ProcessStatus>, BoundedProcessError> {
        self.process.completion_proof_terminal(deadline)
    }

    pub fn poll(&self) -> Result<Option<ProcessStatus>, BoundedProcessError> {
        self.process.poll()
    }

    pub fn wait_until(&self, deadline: Instant) -> Result<ProcessStatus, BoundedProcessError> {
        self.process
            .wait_until_with_hook(deadline.min(self.process.deadline), || false)
    }

    pub fn wait(&self, deadline: Option<Instant>) -> Result<ProcessStatus, BoundedProcessError> {
        match deadline {
            Some(deadline) => self.wait_until(deadline),
            None => self.wait_until(self.process.deadline),
        }
    }

    pub fn wait_forever(&self) -> Result<ProcessStatus, BoundedProcessError> {
        // No caller deadline: wait until the child exits or is cancelled.
        self.process
            .wait_until_with_hook(unbounded_deadline(), || false)
    }

    pub fn reap(&self) -> Result<ProcessStatus, BoundedProcessError> {
        self.process.reap()
    }

    pub fn terminal_status(&self) -> Option<ProcessStatus> {
        self.process
            .child
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .terminal
    }

    pub fn stdout_snapshot(&self) -> LogSnapshot {
        self.process.snapshot(LogStream::Stdout, None)
    }

    pub fn stderr_snapshot(&self) -> LogSnapshot {
        self.process.snapshot(LogStream::Stderr, None)
    }

    pub fn stdout_snapshot_from(&self, offset: u64) -> LogSnapshot {
        self.process.snapshot(LogStream::Stdout, Some(offset))
    }

    pub fn stderr_snapshot_from(&self, offset: u64) -> LogSnapshot {
        self.process.snapshot(LogStream::Stderr, Some(offset))
    }

    pub fn write_stdin(&self, bytes: &[u8]) -> Result<usize, BoundedProcessError> {
        if !bytes.is_empty()
            && bytes.len() <= MAX_STDIN_WRITE_BYTES
            && self.terminal_status().is_some()
        {
            return Err(BoundedProcessError::StdinClosed);
        }
        match &self.process.stdin {
            Some(stdin) => stdin.write(bytes),
            None => Err(BoundedProcessError::StdinClosed),
        }
    }

    pub fn close_stdin(&self) -> Result<(), BoundedProcessError> {
        match &self.process.stdin {
            Some(stdin) => stdin.close(),
            None => Ok(()),
        }
    }

    /// Closes stdin under the caller's absolute cleanup cutoff, reusing the
    /// earliest cutoff already stored on this handle.
    pub(crate) fn close_stdin_within(&self, cutoff: Instant) -> Result<(), BoundedProcessError> {
        self.process.note_cutoff(cutoff);
        let cutoff = self.process.cleanup_cutoff().unwrap_or(cutoff);
        match &self.process.stdin {
            Some(stdin) => stdin.close_within(cutoff),
            None => Ok(()),
        }
    }

    pub fn kill_process_tree(&self) -> Result<(), BoundedProcessError> {
        self.process.kill_process_tree()
    }

    /// Kills the process tree, bounding any wait for another cleaner by the
    /// same absolute cutoff used by the caller's cleanup proof.
    fn kill_process_tree_within(&self, cutoff: Instant) -> Result<(), BoundedProcessError> {
        // A timed-out group decision leaves the tree Pending; the caller's
        // bounded proof then reports `Ok(None)` instead of a false clean.
        let _ = self.process.cleanup_tree_once(cutoff);
        Ok(())
    }

    pub fn cancel(&self) {
        self.process.cancellation.cancel();
        let _ = self.process.kill_process_tree();
    }

    pub fn shutdown(&self) -> Result<(), BoundedProcessError> {
        self.cancel();
        // A teardown that already stored its absolute cutoff owns the stdin
        // close as well; the ordinary close would start a fresh 200 ms grace
        // beyond that instant.
        let close_result = match self.process.cleanup_cutoff() {
            Some(cutoff) => self.close_stdin_within(cutoff),
            None => self.close_stdin(),
        };
        let reap_result = self.reap();
        match (close_result, reap_result) {
            (_, Err(error)) => Err(error),
            (Err(error), Ok(_)) => Err(error),
            (Ok(()), Ok(_)) => Ok(()),
        }
    }

    /// Managed cleanup proof with an external upper bound. It keeps its own
    /// authorized tree kill and stdin close, then reaps the child that kill
    /// produced through the existing harvest path and joins its output drainers
    /// through the cleanup join. It reports the terminal status only once the
    /// child is reaped and drained within `cutoff`. `Ok(None)` means the proof
    /// was not established in time; the handle stays reachable for a retry. The
    /// producer deadline is never extended or refreshed.
    pub(crate) fn shutdown_within(
        &self,
        cutoff: Instant,
    ) -> Result<Option<ProcessStatus>, BoundedProcessError> {
        self.process.note_cutoff(cutoff);
        // `note_cutoff` keeps the earliest absolute cutoff already stored on
        // this handle. Every participant below must use that single stored
        // instant, not the later argument that happened to arrive here.
        let cutoff = self.process.cleanup_cutoff().unwrap_or(cutoff);
        self.kill_process_tree_within(cutoff)?;
        match self.close_stdin_within(cutoff) {
            Ok(())
            | Err(BoundedProcessError::StdinClosed)
            | Err(BoundedProcessError::StdinWriteFailed { .. }) => {}
            Err(error) => return Err(error),
        }
        loop {
            // A concurrent teardown can install an earlier absolute cutoff
            // after this loop fixed its first value. The inner proof helpers
            // observe the stored minimum on every call, so the outer retry
            // must re-read it too instead of waiting for a deadline that the
            // helper already rejected.
            let cutoff = self.process.cleanup_cutoff().unwrap_or(cutoff);
            // This authorized path really reaps the child its kill produced:
            // the drain join happens exactly when that terminal status is
            // observed, and a drain/worker failure is propagated as a failed
            // proof instead of being recorded as clean. Every wait uses the
            // same absolute cutoff.
            if let Some(status) = self.process.cleanup_proof_terminal(cutoff)? {
                return Ok(Some(status));
            }
            let now = Instant::now();
            if now >= cutoff {
                return Ok(None);
            }
            thread::sleep(WAIT_SLICE.min(cutoff.saturating_duration_since(now)));
        }
    }

    /// Test-only: withhold the tree-cleanup proof after the kill so a bounded
    /// teardown and the destructor can be measured against the same cutoff.
    #[doc(hidden)]
    pub fn set_drain_join_observer_for_test(&self, observer: Arc<dyn Fn() + Send + Sync>) {
        *self
            .process
            .drain_join_observer
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = Some(observer);
    }

    /// Test-only deterministic drain failure bound to this already-owned
    /// handle. The real drainer thread records the failure when the child
    /// reaches EOF.
    #[cfg(all(test, unix))]
    pub(crate) fn force_drain_error_for_test(&self) {
        self.process
            .logs
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .force_drain_error = true;
    }
}

/// Bounded foreground execution result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BoundedExecOutput {
    pub status: ProcessStatus,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub stdout_offset: u64,
    pub stdout_next_offset: u64,
    pub stdout_truncated: bool,
    pub stdout_gap: bool,
    pub stderr_offset: u64,
    pub stderr_next_offset: u64,
    pub stderr_truncated: bool,
    pub stderr_gap: bool,
}

/// Foreground failures preserve bounded output for timeout and cancellation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BoundedExecError {
    Spawn(BoundedProcessError),
    TimedOut(BoundedExecOutput),
    Cancelled(BoundedExecOutput),
    Failed(BoundedProcessError),
}

impl fmt::Display for BoundedExecError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Spawn(error) => write!(formatter, "process spawn error: {error}"),
            Self::TimedOut(_) => formatter.write_str("process timed out"),
            Self::Cancelled(_) => formatter.write_str("process was cancelled"),
            Self::Failed(error) => error.fmt(formatter),
        }
    }
}

impl std::error::Error for BoundedExecError {}

fn make_exec_output(process: &BoundedProcess, status: ProcessStatus) -> BoundedExecOutput {
    let stdout = process.stdout_snapshot();
    let stderr = process.stderr_snapshot();
    BoundedExecOutput {
        status,
        stdout: stdout.bytes,
        stderr: stderr.bytes,
        stdout_offset: stdout.offset,
        stdout_next_offset: stdout.next_offset,
        stdout_truncated: stdout.truncated,
        stdout_gap: stdout.gap,
        stderr_offset: stderr.offset,
        stderr_next_offset: stderr.next_offset,
        stderr_truncated: stderr.truncated,
        stderr_gap: stderr.gap,
    }
}

fn empty_exec_output() -> BoundedExecOutput {
    BoundedExecOutput {
        status: ProcessStatus::Unknown,
        stdout: Vec::new(),
        stderr: Vec::new(),
        stdout_offset: 0,
        stdout_next_offset: 0,
        stdout_truncated: false,
        stdout_gap: false,
        stderr_offset: 0,
        stderr_next_offset: 0,
        stderr_truncated: false,
        stderr_gap: false,
    }
}

fn exec_bounded_with_cancel_hook<F>(
    request: BoundedProcessRequest,
    is_cancelled: F,
) -> Result<BoundedExecOutput, BoundedExecError>
where
    F: Fn() -> bool,
{
    let process = match BoundedProcess::spawn_for_exec(request) {
        Ok(process) => process,
        Err(BoundedProcessError::Cancelled) => {
            return Err(BoundedExecError::Cancelled(empty_exec_output()));
        }
        Err(BoundedProcessError::DeadlineElapsed) => {
            return Err(BoundedExecError::TimedOut(empty_exec_output()));
        }
        Err(error) => return Err(BoundedExecError::Spawn(error)),
    };
    if process
        .inner()
        .stdin
        .as_ref()
        .is_some_and(|stdin| !stdin.has_initial_payload())
        && let Err(error) = process.close_stdin()
    {
        return Err(BoundedExecError::Failed(error));
    }
    let status = match process
        .inner()
        .wait_until_with_hook(process.deadline(), is_cancelled)
    {
        Ok(status) => status,
        Err(BoundedProcessError::DeadlineElapsed) => {
            let status = process.terminal_status().unwrap_or(ProcessStatus::Unknown);
            return Err(BoundedExecError::TimedOut(make_exec_output(
                &process, status,
            )));
        }
        Err(BoundedProcessError::Cancelled) => {
            let status = process.terminal_status().unwrap_or(ProcessStatus::Unknown);
            return Err(BoundedExecError::Cancelled(make_exec_output(
                &process, status,
            )));
        }
        Err(error) => return Err(BoundedExecError::Failed(error)),
    };
    if let Err(error) = process.reap() {
        return Err(BoundedExecError::Failed(error));
    }
    Ok(make_exec_output(&process, status))
}

/// Executes a bounded request in the foreground without invoking a shell.
pub fn exec_bounded(request: BoundedProcessRequest) -> Result<BoundedExecOutput, BoundedExecError> {
    exec_bounded_with_cancel_hook(request, || false)
}

/// Executes a request while an embedding-owned cancellation hook is polled.
pub(crate) fn exec_bounded_with_cancel_hook_for_host<F>(
    request: BoundedProcessRequest,
    is_cancelled: F,
) -> Result<BoundedExecOutput, BoundedExecError>
where
    F: Fn() -> bool,
{
    exec_bounded_with_cancel_hook(request, is_cancelled)
}

fn terminate_process_tree(process_id: u32) {
    #[cfg(all(test, unix))]
    record_tree_kill_identity(process_id);
    #[cfg(unix)]
    let _ = signal_owned_group(process_id, None, Instant::now() + CLEANUP_GRACE);
}

#[cfg(all(test, unix))]
fn proc_is_our_zombie(pid: u32) -> bool {
    let text = match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
        Ok(text) => text,
        Err(_) => return false,
    };
    let Some(close) = text.rfind(')') else {
        return false;
    };
    let mut fields = text[close + 1..].split_whitespace();
    let Some(state) = fields.next() else {
        return false;
    };
    let Some(ppid) = fields.next().and_then(|value| value.parse::<u32>().ok()) else {
        return false;
    };
    state == "Z" && ppid == std::process::id()
}

#[cfg(all(test, unix))]
fn record_tree_kill_identity(pid: u32) {
    LAST_TREE_KILL_RETAINED_ZOMBIE.with(|flag| flag.set(proc_is_our_zombie(pid)));
}

#[cfg(all(test, unix))]
thread_local! {
    static LAST_TREE_KILL_RETAINED_ZOMBIE: Cell<bool> = const { Cell::new(false) };
}

#[cfg(all(test, unix))]
pub struct TreeKillZombieProbe {
    _private: (),
}

#[cfg(all(test, unix))]
impl TreeKillZombieProbe {
    pub fn install() -> Self {
        LAST_TREE_KILL_RETAINED_ZOMBIE.with(|flag| flag.set(false));
        Self { _private: () }
    }

    pub fn retained(&self) -> bool {
        LAST_TREE_KILL_RETAINED_ZOMBIE.with(|flag| flag.get())
    }
}

#[cfg(all(test, unix))]
impl Drop for TreeKillZombieProbe {
    fn drop(&mut self) {
        LAST_TREE_KILL_RETAINED_ZOMBIE.with(|flag| flag.set(false));
    }
}

#[cfg(all(test, target_os = "linux"))]
mod held_cwd_tests {
    use super::super::confined_fs::ConfinedFsRoot;
    use super::*;
    use std::fs;
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};

    struct Fixture(PathBuf);

    impl Fixture {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!("held-cwd-{}", uuid::Uuid::new_v4()));
            fs::DirBuilder::new()
                .mode(0o700)
                .create(&path)
                .expect("private fixture");
            Self(path)
        }

        fn directory(&self) -> ConfinedDirectory {
            ConfinedFsRoot::new(&self.0)
                .expect("root")
                .open_directory("")
                .expect("held directory")
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn held_cwd_uses_standard_current_dir() {
        let fixture = Fixture::new();
        let directory = fixture.directory();
        let mut command = std::process::Command::new("/bin/pwd");
        let _retained = configure_confined_cwd(
            &mut command,
            &directory,
            std::path::Path::new("/proc/self/fd"),
        )
        .expect("configure");
        let cwd = command.get_current_dir().expect("std cwd route");
        assert!(cwd.starts_with("/proc/self/fd"));
        let actual = fs::metadata(cwd).expect("procfd identity");
        let expected = fs::metadata(&fixture.0).expect("root identity");
        assert_eq!(
            (actual.dev(), actual.ino()),
            (expected.dev(), expected.ino())
        );
        let output = command.output().expect("real configured command");
        assert!(output.status.success());
        assert_eq!(
            String::from_utf8(output.stdout).expect("pwd").trim(),
            fixture.0.to_str().expect("path")
        );
    }

    #[test]
    fn held_cwd_proc_validation_rejects_unavailable_and_forged_paths() {
        let fixture = Fixture::new();
        let directory = fixture.directory();
        let fake = fixture.0.join("fake-proc");
        fs::create_dir(&fake).expect("fake directory");
        std::os::unix::fs::symlink(&fixture.0, fake.join(directory.as_raw_fd().to_string()))
            .expect("same-identity impostor");
        assert!(trusted_proc_fd_path(directory.as_raw_fd(), &fake).is_none());
        assert!(trusted_proc_fd_path(directory.as_raw_fd(), &fixture.0.join("missing")).is_none());
        let file = fs::File::create(fixture.0.join("file")).expect("ordinary file");
        use std::os::fd::AsRawFd;
        assert!(
            trusted_proc_fd_path(file.as_raw_fd(), std::path::Path::new("/proc/self/fd")).is_none()
        );
    }

    #[test]
    fn held_cwd_retains_identity_after_root_rename_and_symlink_substitution() {
        let fixture = Fixture::new();
        let original = fixture.0.join("root");
        let renamed = fixture.0.join("renamed");
        let replacement = fixture.0.join("replacement");
        fs::create_dir(&original).expect("root");
        fs::create_dir(&replacement).expect("replacement");
        let root = ConfinedFsRoot::new(&original).expect("retained root");
        let directory = root.open_directory("").expect("held cwd");
        let mut fast = std::process::Command::new("/bin/pwd");
        let _fast_retained =
            configure_confined_cwd(&mut fast, &directory, std::path::Path::new("/proc/self/fd"))
                .expect("configure fast route");
        assert!(fast.get_current_dir().is_some());
        let mut fallback = std::process::Command::new("/bin/pwd");
        let _fallback_retained =
            configure_confined_cwd(&mut fallback, &directory, &fixture.0.join("no-proc"))
                .expect("configure fallback");
        assert!(fallback.get_current_dir().is_none());
        fs::rename(&original, &renamed).expect("rename authorized root");
        std::os::unix::fs::symlink(&replacement, &original).expect("replace path with symlink");
        assert!(
            !root.revalidate_binding(),
            "live root validation remains fail closed"
        );
        drop(root);
        for command in [&mut fast, &mut fallback] {
            let output = command.arg("-P").output().expect("held-directory spawn");
            assert!(output.status.success());
            assert_eq!(output.stdout, format!("{}\n", renamed.display()).as_bytes());
        }
        let output = exec_bounded(
            BoundedProcessRequest::new(vec![
                "/bin/sh".into(),
                "-c".into(),
                "for fd in /proc/self/fd/*; do test \"$fd\" -ef . && exit 81; done; pwd -P".into(),
            ])
            .with_confined_cwd(directory),
        )
        .expect("native held cwd without leaked directory descriptors");
        assert_eq!(output.status, ProcessStatus::Exited { code: Some(0) });
        assert_eq!(output.stdout, format!("{}\n", renamed.display()).as_bytes());
    }

    #[test]
    fn held_cwd_low_stdio_fds_survive_remap() {
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        const NAME: &str = "capabilities::vm_io::bounded_process::held_cwd_tests::held_cwd_low_stdio_fds_survive_remap";
        const PARENT: &str = "AGENT_HELD_CWD_PARENT";
        const LOW_FD: &str = "AGENT_HELD_CWD_LOW_FD";
        if let Ok(parent) = std::env::var(PARENT) {
            assert_eq!(
                parent.parse::<u32>().expect("parent PID"),
                unsafe { libc::getppid() } as u32
            );
            let target: i32 = std::env::var(LOW_FD)
                .expect("low fd")
                .parse()
                .expect("fd number");
            assert!((0..=2).contains(&target));
            let fixture = Fixture::new();
            let root = ConfinedFsRoot::new(&fixture.0).expect("root before stdio closure");
            let child_path = fixture.0.join("child");
            fs::create_dir(&child_path).expect("child cwd");
            struct RestoreStdio {
                saved: OwnedFd,
                target: i32,
            }
            impl Drop for RestoreStdio {
                fn drop(&mut self) {
                    // SAFETY: only this isolated exact-case child changes its
                    // stdio; the saved descriptor stays owned through dup2.
                    let _ = unsafe { libc::dup2(self.saved.as_raw_fd(), self.target) };
                }
            }
            // SAFETY: duplicate this child's stdio before closing its slot.
            let saved = unsafe { libc::fcntl(target, libc::F_DUPFD_CLOEXEC, 3) };
            assert!(saved >= 3);
            let restore = RestoreStdio {
                saved: unsafe { OwnedFd::from_raw_fd(saved) },
                target,
            };
            assert_eq!(unsafe { libc::close(target) }, 0);
            let directory = root
                .open_directory("child")
                .expect("directory in vacated stdio slot");
            assert_eq!(directory.as_raw_fd(), target);
            // The old raw-fd pre_exec route sees a pipe after stdio remapping.
            let mut old = std::process::Command::new("/bin/pwd");
            old.stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            unsafe {
                old.pre_exec(move || {
                    if libc::fchdir(target) == 0 {
                        Ok(())
                    } else {
                        Err(std::io::Error::last_os_error())
                    }
                });
            }
            assert_eq!(
                old.spawn()
                    .expect_err("old low-fd route must reject remapped pipe")
                    .raw_os_error(),
                Some(libc::ENOTDIR)
            );
            // Exercise both routes with the same low descriptor and real piped stdio.
            for proc_path in [
                PathBuf::from("/proc/self/fd"),
                fixture.0.join("missing-proc"),
            ] {
                let mut command = std::process::Command::new("/bin/pwd");
                command
                    .arg("-P")
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped());
                let duplicate = configure_confined_cwd(&mut command, &directory, &proc_path)
                    .expect("safe cwd setup")
                    .expect("retained low-fd duplicate");
                let fd = duplicate.as_raw_fd();
                assert!(fd >= 3);
                assert_ne!(
                    unsafe { libc::fcntl(fd, libc::F_GETFD) } & libc::FD_CLOEXEC,
                    0
                );
                let output = command.output().expect("safe low-fd spawn");
                assert!(output.status.success());
                assert_eq!(
                    output.stdout,
                    format!("{}\n", child_path.display()).as_bytes()
                );
                drop(duplicate);
                assert_eq!(unsafe { libc::fcntl(fd, libc::F_GETFD) }, -1);
                assert_eq!(
                    std::io::Error::last_os_error().raw_os_error(),
                    Some(libc::EBADF)
                );
            }
            let output = exec_bounded(
                BoundedProcessRequest::new(vec!["/bin/pwd".into(), "-P".into()])
                    .with_confined_cwd(directory.clone()),
            )
            .expect("native low-fd boundary");
            assert_eq!(
                output.stdout,
                format!("{}\n", child_path.display()).as_bytes()
            );
            drop(directory);
            drop(restore);
            assert!(unsafe { libc::fcntl(target, libc::F_GETFD) } >= 0);
            return;
        }
        let fixture = Fixture::new();
        for fd in 0..=2 {
            let mut request = BoundedProcessRequest::new(vec![
                std::env::current_exe()
                    .expect("test executable")
                    .to_string_lossy()
                    .into_owned(),
                NAME.into(),
                "--exact".into(),
            ])
            .with_cwd(&fixture.0)
            .with_timeout(Duration::from_secs(10))
            .with_env(PARENT, std::process::id().to_string())
            .with_env(LOW_FD, fd.to_string());
            for name in [
                "TMPDIR",
                "TMP",
                "TEMP",
                "TEMPDIR",
                "TEST_TMPDIR",
                "RUSTSCRIPT_AGENT_TEST_TMP",
                "RUSTSCRIPT_AGENT_TEST_TMPDIR",
            ] {
                if let Ok(value) = std::env::var(name) {
                    request = request.with_env(name, value);
                }
            }
            let output = exec_bounded(request).expect("bounded isolated low-fd child");
            assert_eq!(
                output.status,
                ProcessStatus::Exited { code: Some(0) },
                "isolated fd={fd} stdout={} stderr={}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            let stdout = String::from_utf8(output.stdout).expect("test summary");
            assert!(
                stdout.contains(&format!("test {NAME} ... ok")),
                "one exact named child must pass"
            );
            assert!(stdout.contains("test result: ok. 1 passed; 0 failed; 0 ignored;"));
        }
    }

    #[test]
    fn held_cwd_native_spawn_metadata_fixture() {
        let fixture = Fixture::new();
        let output = exec_bounded(
            BoundedProcessRequest::new(vec!["/bin/pwd".into(), "-P".into()])
                .with_confined_cwd(fixture.directory()),
        )
        .expect("native confined pwd");
        assert_eq!(
            output.stdout,
            format!("{}\n", fixture.0.display()).as_bytes()
        );
    }
}

#[cfg(all(test, target_os = "linux"))]
mod drainer_handoff_tests {
    use super::*;

    #[test]
    fn pending_ordinary_join_is_taken_over_instead_of_parking_forever() {
        let request = BoundedProcessRequest::new(vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            "sleep 1; printf handed-off".to_string(),
        ])
        .with_cwd(std::env::temp_dir());
        let process = BoundedProcess::spawn(request).expect("spawn");
        let handle = process.lifecycle_handle();

        // Model an ordinary join owner that has taken the join and will return
        // pending without caching a result.
        {
            let mut state = handle
                .process
                .drainer_join
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            state.joining = true;
        }

        let (tx, rx) = std::sync::mpsc::channel();
        let waiter = {
            let handle = handle.clone();
            std::thread::spawn(move || {
                let result = handle.process.join_drainers();
                let _ = tx.send(result.is_err());
            })
        };

        // Give the waiter time to observe `joining` and block on the wake
        // condvar, then finish the owner as pending (clear `joining`, no
        // result) and notify exactly as the production join does.
        std::thread::sleep(Duration::from_millis(50));
        {
            let mut state = handle
                .process
                .drainer_join
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            state.joining = false;
            handle.process.drainer_join_wake.notify_all();
        }

        let outcome = rx.recv_timeout(Duration::from_secs(3));
        assert!(
            outcome.is_ok(),
            "the waiter parked forever after the pending handoff"
        );
        let _ = waiter.join();

        handle.kill_process_tree().expect("kill");
        let _ = handle.shutdown();
    }

    #[test]
    fn foreground_wait_cancel_reaps_within_the_stored_teardown_cutoff() {
        let request = BoundedProcessRequest::new(vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            "sleep 5".to_string(),
        ])
        .with_cwd(std::env::temp_dir());
        let process = BoundedProcess::spawn(request).expect("spawn");
        let handle = process.lifecycle_handle();
        // A teardown already fixed this one absolute cutoff. A foreground wait
        // that observes the cancellation afterwards must reap inside it, not
        // start fresh stdin/drainer grace beyond it.
        let cutoff = Instant::now() + Duration::from_millis(120);
        handle.note_cleanup_cutoff(cutoff);
        // This drainer never completes on its own; the ordinary reap would
        // burn two fresh 200ms graces on it after the cutoff.
        let done = DrainDone::new();
        handle
            .process
            .drainers
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .push(StreamDrainer {
                join: None,
                done,
                closer: Arc::new(|| {}),
            });
        handle.process.cancellation.cancel();
        let started = Instant::now();
        let result = handle.wait_forever();
        let elapsed = started.elapsed();
        assert!(
            matches!(result, Err(BoundedProcessError::Cancelled)),
            "the foreground wait must report its cancellation: {result:?}"
        );
        assert!(
            elapsed < Duration::from_millis(350),
            "foreground cancellation reap escaped the stored cutoff: {elapsed:?}"
        );
        let _ = handle.shutdown();
    }

    #[test]
    fn tree_cleaner_contention_waits_only_against_the_stored_teardown_cutoff() {
        let request = BoundedProcessRequest::new(vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            "sleep 5".to_string(),
        ])
        .with_cwd(std::env::temp_dir())
        .with_timeout(Duration::from_secs(1));
        let process = BoundedProcess::spawn(request).expect("spawn");
        let handle = process.lifecycle_handle();
        let cutoff = Instant::now() + Duration::from_millis(120);
        handle.note_cleanup_cutoff(cutoff);
        // Another owner is already inside the tree cleanup and has not
        // published its proof yet. The teardown that arrives later must wait
        // for it only until its own stored cutoff, not the process deadline.
        {
            let mut state = handle.process.lock_child();
            state.tree_cleanup = TreeCleanup::Cleaning;
        }
        handle.process.cancellation.cancel();
        let started = Instant::now();
        let result = handle.poll();
        let elapsed = started.elapsed();
        assert!(
            matches!(result, Err(BoundedProcessError::Cancelled)),
            "the cancelled poll must still report cancellation: {result:?}"
        );
        assert!(
            elapsed < Duration::from_millis(500),
            "tree-cleaner contention escaped the stored cutoff: {elapsed:?}"
        );
        // Release the modelled cleaner and complete the real teardown.
        {
            let mut state = handle.process.lock_child();
            state.tree_cleanup = TreeCleanup::Pending;
            handle.process.child_wake.notify_all();
        }
        handle
            .process
            .cleanup_tree_once(Instant::now() + Duration::from_secs(1));
        let _ = handle
            .process
            .reap_within(Instant::now() + Duration::from_secs(1));
    }

    #[test]
    fn normal_exit_after_teardown_joins_and_reaps_within_the_stored_cutoff() {
        let request = BoundedProcessRequest::new(vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            "printf ready".to_string(),
        ])
        .with_cwd(std::env::temp_dir())
        .with_timeout(Duration::from_secs(5));
        let process = BoundedProcess::spawn(request).expect("spawn");
        let handle = process.lifecycle_handle();
        let cutoff = Instant::now() + Duration::from_millis(120);
        handle.note_cleanup_cutoff(cutoff);
        // This drainer never completes on its own. The ordinary exit branch
        // would join it without any bound after the teardown fixed its cutoff.
        let done = DrainDone::new();
        handle
            .process
            .drainers
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .push(StreamDrainer {
                join: None,
                done: Arc::clone(&done),
                closer: Arc::new(|| {}),
            });
        let (tx, rx) = std::sync::mpsc::channel();
        let started = Instant::now();
        let waiter = {
            let handle = handle.clone();
            std::thread::spawn(move || {
                let _ = tx.send(handle.wait_forever());
            })
        };
        let result = rx.recv_timeout(Duration::from_secs(3));
        let elapsed = started.elapsed();
        assert!(
            result.is_ok(),
            "the normal-exit branch parked beyond the stored teardown cutoff"
        );
        assert!(
            matches!(
                result.expect("waiter result"),
                Err(BoundedProcessError::WorkerFailed)
            ),
            "a drainer that misses the cutoff must be retained as pending"
        );
        assert!(
            elapsed < Duration::from_millis(500),
            "normal-exit reap escaped the stored cutoff: {elapsed:?}"
        );
        done.signal();
        waiter.join().expect("waiter");
        let _ = handle.shutdown();
    }

    /// Raises when a test hook entered; the test can install a cutoff after
    /// the wait already started.
    #[derive(Default)]
    struct Signal {
        fired: (Mutex<bool>, Condvar),
    }

    impl Signal {
        fn raise(&self) {
            *self
                .fired
                .0
                .lock()
                .unwrap_or_else(|error| error.into_inner()) = true;
            self.fired.1.notify_all();
        }

        fn wait(&self) {
            let mut fired = self
                .fired
                .0
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            let deadline = Instant::now() + Duration::from_secs(10);
            while !*fired {
                let remaining = deadline.saturating_duration_since(Instant::now());
                assert!(!remaining.is_zero(), "hook was never entered");
                let (guard, _) = self
                    .fired
                    .1
                    .wait_timeout(fired, remaining)
                    .unwrap_or_else(|error| error.into_inner());
                fired = guard;
            }
        }
    }

    #[test]
    fn late_cutoff_shortens_an_in_progress_harvest_wait() {
        let request = BoundedProcessRequest::new(vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            "exit 0".to_string(),
        ])
        .with_cwd(std::env::temp_dir())
        .with_timeout(Duration::from_secs(5));
        let process = BoundedProcess::spawn(request).expect("spawn");
        let handle = process.lifecycle_handle();
        // Let the root exit, then model another owner still cleaning its tree.
        std::thread::sleep(Duration::from_millis(100));
        {
            let mut state = handle.process.lock_child();
            state.tree_cleanup = TreeCleanup::Cleaning;
        }
        let entered = Arc::new(Signal::default());
        *handle
            .process
            .test_hooks
            .on_wait_for_cleanup
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = Some({
            let entered = Arc::clone(&entered);
            Arc::new(move || entered.raise())
        });
        let (tx, rx) = std::sync::mpsc::channel();
        let waiter = {
            let handle = handle.clone();
            std::thread::spawn(move || {
                let _ = tx.send(handle.try_wait());
            })
        };
        entered.wait();
        // The waiter is already parked in `wait_while_cleaning` against its
        // ordinary five-second process deadline. A teardown now installs a much
        // shorter absolute cutoff.
        let started = Instant::now();
        handle.note_cleanup_cutoff(Instant::now() + Duration::from_millis(50));
        let result = rx.recv_timeout(Duration::from_millis(1_000));
        // Release the modelled cleaner so a regressed waiter can finish.
        {
            let mut state = handle.process.lock_child();
            state.tree_cleanup = TreeCleanup::Pending;
            handle.process.child_wake.notify_all();
        }
        let elapsed = started.elapsed();
        assert!(
            result.is_ok(),
            "the harvest waited on its old deadline instead of the late cutoff"
        );
        assert_eq!(
            result.expect("harvest result"),
            Ok(None),
            "an unproven tree cleanup stays pending"
        );
        assert!(
            elapsed < Duration::from_millis(300),
            "a late-installed cutoff must shorten an in-progress harvest: {elapsed:?}"
        );
        waiter.join().expect("waiter");
        handle
            .process
            .cleanup_tree_once(Instant::now() + Duration::from_secs(1));
        let _ = handle
            .process
            .reap_within(Instant::now() + Duration::from_secs(1));
    }

    #[test]
    fn late_cutoff_shortens_an_in_progress_ordinary_join() {
        let request = BoundedProcessRequest::new(vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            "exit 0".to_string(),
        ])
        .with_cwd(std::env::temp_dir())
        .with_timeout(Duration::from_secs(5));
        let process = BoundedProcess::spawn(request).expect("spawn");
        let handle = process.lifecycle_handle();
        // This drainer never completes; the ordinary exit path joins it with
        // a fresh 200 ms grace.
        let done = DrainDone::new();
        handle
            .process
            .drainers
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .push(StreamDrainer {
                join: None,
                done: Arc::clone(&done),
                closer: Arc::new(|| {}),
            });
        let entered = Arc::new(Signal::default());
        let hook_entered = Arc::clone(&entered);
        *handle
            .process
            .drain_join_observer
            .lock()
            .unwrap_or_else(|error| error.into_inner()) =
            Some(Arc::new(move || hook_entered.raise()));
        let (tx, rx) = std::sync::mpsc::channel();
        let waiter = {
            let handle = handle.clone();
            std::thread::spawn(move || {
                let _ = tx.send(handle.wait_forever());
            })
        };
        entered.wait();
        // The join already computed its ordinary grace. Installing a shorter
        // absolute cutoff now must end it at that instant, not after the full
        // 200 ms grace.
        let started = Instant::now();
        handle.note_cleanup_cutoff(Instant::now() + Duration::from_millis(40));
        let result = rx.recv_timeout(Duration::from_millis(1_000));
        done.signal();
        let elapsed = started.elapsed();
        assert!(
            result.is_ok(),
            "the ordinary join ignored the late cutoff: {elapsed:?}"
        );
        assert!(
            matches!(
                result.expect("join result"),
                Err(BoundedProcessError::WorkerFailed)
            ),
            "a drainer that misses the late cutoff must stay pending"
        );
        assert!(
            elapsed < Duration::from_millis(200),
            "a late-installed cutoff must shorten an in-progress ordinary join: {elapsed:?}"
        );
        waiter.join().expect("waiter");
        let _ = handle.shutdown();
    }

    #[test]
    fn shutdown_routes_stdin_close_through_the_stored_cutoff() {
        let request = BoundedProcessRequest::new(vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            "sleep 30".to_string(),
        ])
        .with_cwd(std::env::temp_dir())
        .with_timeout(Duration::from_secs(5))
        // A large payload into a child that never reads it stalls the initial
        // stdin writer inside its pipe.
        .with_stdin(vec![b'x'; 512 * 1024]);
        let process = BoundedProcess::spawn_internal(request, true).expect("spawn");
        let handle = process.lifecycle_handle();
        let deadline = Instant::now() + Duration::from_secs(5);
        while handle
            .process
            .stdin
            .as_ref()
            .is_some_and(|stdin| stdin.done.is_completed())
        {
            assert!(Instant::now() < deadline, "stdin writer never started");
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(
            handle.process.stdin.is_some(),
            "the fixture must own an initial stdin writer"
        );
        // Observe the exact wait deadline the stdin close actually used.
        let (tx, rx) = std::sync::mpsc::channel();
        handle.set_stdin_close_observer(Arc::new(move |wait_deadline| {
            let _ = tx.send(wait_deadline);
        }));
        // A teardown already fixed its absolute cutoff. The ordinary close
        // would start a fresh 200 ms grace instead of using this instant.
        let cutoff = Instant::now() + Duration::from_millis(40);
        handle.note_cleanup_cutoff(cutoff);
        let result = handle.shutdown();
        let observed = rx
            .recv_timeout(Duration::from_secs(5))
            .expect("stdin close observer must fire");
        assert_eq!(
            observed, cutoff,
            "shutdown must route the stdin close through the stored cutoff"
        );
        let _ = result;
    }

    #[test]
    fn late_cutoff_shortens_an_already_parked_foreground_wait() {
        let request = BoundedProcessRequest::new(vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            "sleep 30".to_string(),
        ])
        .with_cwd(std::env::temp_dir())
        .with_timeout(Duration::from_secs(5));
        let process = BoundedProcess::spawn(request).expect("spawn");
        let handle = process.lifecycle_handle();
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        *handle
            .process
            .wait_loop_observer
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = Some(Arc::new(move || {
            let _ = entered_tx.send(());
        }));
        let (tx, rx) = std::sync::mpsc::channel();
        let waiter = {
            let handle = handle.clone();
            std::thread::spawn(move || {
                let deadline = Instant::now() + Duration::from_secs(5);
                let _ = tx.send(handle.wait_until(deadline));
            })
        };
        // The waiter has entered the foreground wait loop: do not install the
        // cutoff until that synchronization point fired.
        entered_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("waiter must enter its wait loop");
        let started = Instant::now();
        handle.note_cleanup_cutoff(Instant::now() + Duration::from_millis(50));
        let result = rx.recv_timeout(Duration::from_millis(500));
        let elapsed = started.elapsed();
        assert!(
            result.is_ok(),
            "the already-parked foreground wait ignored the late cutoff: {elapsed:?}"
        );
        assert!(
            matches!(
                result.expect("foreground wait result"),
                Err(BoundedProcessError::DeadlineElapsed)
            ),
            "the stored cutoff must end the wait"
        );
        assert!(
            elapsed < Duration::from_millis(250),
            "a late-installed cutoff must shorten an already-parked wait: {elapsed:?}"
        );
        waiter.join().expect("foreground waiter");
        let _ = handle.shutdown();
    }

    #[test]
    fn outer_cleanup_retry_reobserves_a_shortened_absolute_cutoff() {
        let request = BoundedProcessRequest::new(vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            "sleep 30".to_string(),
        ])
        .with_cwd(std::env::temp_dir())
        .with_timeout(Duration::from_secs(5))
        .with_tree_cleanup_stall_for_test();
        let process = BoundedProcess::spawn(request).expect("spawn");
        let handle = process.lifecycle_handle();
        let outer_cutoff = Instant::now() + Duration::from_millis(1_200);
        let shortened = Instant::now() + Duration::from_millis(120);
        let installer = {
            let handle = handle.clone();
            std::thread::spawn(move || {
                // The outer loop has already captured its first cutoff here;
                // a concurrent teardown installs the shorter one.
                std::thread::sleep(Duration::from_millis(20));
                handle.note_cleanup_cutoff(shortened);
            })
        };
        let started = Instant::now();
        let proof = handle
            .shutdown_within(outer_cutoff)
            .expect("bounded cleanup proof");
        let elapsed = started.elapsed();
        installer.join().expect("cutoff installer");
        assert!(proof.is_none(), "the child is still alive at the cutoff");
        assert!(
            elapsed < Duration::from_millis(600),
            "the outer retry kept waiting for its first cutoff after the inner proof observed the shorter one: {elapsed:?}"
        );
        let _ = handle.shutdown();
    }
}

#[cfg(test)]
mod drainer_join_tests {
    use super::*;
    use std::sync::atomic::AtomicBool;

    /// The output-drain join is a separate cleanup participant from the stdin
    /// writer. It must wait against the one stored teardown cutoff instead of
    /// closing a pending drainer on a shorter local floor and reporting
    /// `WorkerFailed` before the shared budget expired.
    #[test]
    fn pending_drainer_joins_against_the_single_stored_cutoff() {
        let done = DrainDone::new();
        let closed = Arc::new(AtomicBool::new(false));
        let thread_done = Arc::clone(&done);
        let thread_closed = Arc::clone(&closed);
        let join = thread::spawn(move || {
            while !thread_closed.load(Ordering::Acquire) {
                thread::sleep(Duration::from_millis(2));
            }
            thread_done.signal();
        });
        let drainer = StreamDrainer {
            join: Some(join),
            done: Arc::clone(&done),
            closer: Arc::new(move || closed.store(true, Ordering::Release)),
        };
        let cutoff = Instant::now() + Duration::from_millis(600);
        let started = Instant::now();
        let (result, remaining) = join_stream_drainers(vec![drainer], Some(cutoff), || None);
        let elapsed = started.elapsed();
        assert!(
            elapsed >= Duration::from_millis(550),
            "the drain join closed a pending drainer before the stored cutoff: {elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_millis(1_000),
            "the drain join escaped the stored cutoff: {elapsed:?}"
        );
        assert!(
            matches!(result, Err(BoundedProcessError::WorkerFailed)),
            "a drainer that could not finish inside the cutoff must be retained: {result:?}"
        );
        assert_eq!(
            remaining.len(),
            1,
            "the unfinished drainer must stay owned for a later proof"
        );
    }
}

#[cfg(all(test, target_os = "linux"))]
mod gate_release_failure_tests {
    use super::*;
    use crate::capabilities::vm_io::exec_gate::GateReleaseError;

    use spawn_registry::FailedReleaseCleanup;

    #[test]
    fn a_confirmed_exec_errno_is_a_spawn_failure_without_an_effect() {
        let failure = GateReleaseError::ExecFailed(std::io::Error::from_raw_os_error(libc::ENOENT));
        assert!(!failure.may_have_reached_tool());
        for cleanup in [
            FailedReleaseCleanup::Reaped,
            FailedReleaseCleanup::Retained,
            FailedReleaseCleanup::Transferred,
        ] {
            let error = gate_release_failure_error(&failure, cleanup);
            assert!(
                matches!(
                    error,
                    BoundedProcessError::Spawn(SpawnError {
                        kind: SpawnErrorKind::NotFound,
                        ..
                    })
                ),
                "a confirmed exec errno must stay a typed spawn failure for {cleanup:?}: {error:?}"
            );
        }
    }

    #[test]
    fn a_failed_release_write_is_a_spawn_failure_without_an_effect() {
        let failure =
            GateReleaseError::NotReleased(std::io::Error::from(std::io::ErrorKind::BrokenPipe));
        assert!(!failure.may_have_reached_tool());
        for cleanup in [
            FailedReleaseCleanup::Reaped,
            FailedReleaseCleanup::Retained,
            FailedReleaseCleanup::Transferred,
        ] {
            let error = gate_release_failure_error(&failure, cleanup);
            assert!(
                matches!(error, BoundedProcessError::Spawn(_)),
                "a release that was never delivered must not become a shutdown error: {error:?}"
            );
        }
    }

    #[test]
    fn an_ambiguous_release_keeps_its_effect_and_the_swept_result_stays_closing() {
        let failure =
            GateReleaseError::Ambiguous(std::io::Error::from(std::io::ErrorKind::InvalidData));
        assert!(failure.may_have_reached_tool());
        let transferred = gate_release_failure_error(&failure, FailedReleaseCleanup::Transferred);
        assert!(
            matches!(transferred, BoundedProcessError::ShuttingDown),
            "an ambiguous result transferred to the sweep keeps the existing closing result: {transferred:?}"
        );
        for cleanup in [FailedReleaseCleanup::Reaped, FailedReleaseCleanup::Retained] {
            let error = gate_release_failure_error(&failure, cleanup);
            assert!(
                matches!(error, BoundedProcessError::Spawn(_)),
                "an ambiguous result cleaned up by its owner is a spawn failure: {error:?}"
            );
        }
    }
}

/// The ordinary cleanup path may only report a tree clean after a real
/// ownership decision.
///
/// An inconclusive `waitid(WNOWAIT)` (the shape an interrupted syscall
/// produces) proves nothing about the root, so the numeric group signal must
/// be skipped. The attempt must keep the tree `Pending` and the leader
/// unreaped/owned, and a later bounded attempt with a real observation must
/// terminate the owned tree, descendants included.
#[cfg(all(test, unix))]
mod group_decision_tests {
    use super::*;

    fn wait_for_pid_file(path: &std::path::Path) -> u32 {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Ok(text) = std::fs::read_to_string(path)
                && let Ok(pid) = text.trim().parse::<u32>()
            {
                return pid;
            }
            assert!(
                Instant::now() < deadline,
                "pid file never appeared: {}",
                path.display()
            );
            thread::sleep(Duration::from_millis(5));
        }
    }

    fn process_exists(pid: u32) -> bool {
        unsafe { libc::kill(pid as libc::pid_t, 0) == 0 }
    }

    fn wait_gone(pid: u32, what: &str) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while process_exists(pid) {
            assert!(
                Instant::now() < deadline,
                "{what} must be terminated by the bounded retry: pid={pid}"
            );
            thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn inconclusive_group_observation_keeps_the_tree_pending_until_a_bounded_retry() {
        let base = std::env::temp_dir().join(format!(
            "bounded-inconclusive-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock after epoch")
                .as_nanos()
        ));
        std::fs::create_dir_all(&base).expect("inconclusive base");
        // The root leads its own process group; the shell keeps a live
        // descendant in that same group.
        let request = BoundedProcessRequest::new(vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            "sleep 300 & printf '%s' $! > desc.pid; printf '%s' $$ > root.pid; wait".to_string(),
        ])
        .with_cwd(base.clone());
        let process = BoundedProcess::spawn(request).expect("spawn owned fixture");
        let handle = process.lifecycle_handle();
        let root = wait_for_pid_file(&base.join("root.pid"));
        let descendant = wait_for_pid_file(&base.join("desc.pid"));
        assert!(
            process_exists(root) && process_exists(descendant),
            "the owned fixture must be alive before the attempt: root={root} descendant={descendant}"
        );

        // Exactly one observation of this exact root is forced to prove
        // nothing. No other process can consume it.
        force_inconclusive_group_observation_once_for_test(root);
        let first = handle
            .process
            .cleanup_tree_once(Instant::now() + Duration::from_secs(1));
        assert_eq!(
            first,
            TreeCleanupOutcome::DecisionInconclusive,
            "an inconclusive observation must not report a cleaned tree"
        );
        {
            let state = handle.process.lock_child();
            assert_eq!(
                state.tree_cleanup,
                TreeCleanup::Pending,
                "the tree must stay pending for a bounded retry"
            );
            assert!(
                state.child.is_some(),
                "the leader must stay unreaped and owned after an inconclusive observation"
            );
        }
        assert!(
            process_exists(root),
            "the leader must not be released after an inconclusive observation: pid={root}"
        );
        assert!(
            process_exists(descendant),
            "the descendant must stay owned by a pending tree: pid={descendant}"
        );

        // The bounded retry now observes the real (unreaped) root, signals
        // the numeric group and only then reports the tree clean.
        let second = handle
            .process
            .cleanup_tree_once(Instant::now() + Duration::from_secs(2));
        assert_eq!(
            second,
            TreeCleanupOutcome::Cleaned,
            "a real observation on the bounded retry must decide the tree"
        );
        let _ = handle
            .process
            .reap_within(Instant::now() + Duration::from_secs(2));
        wait_gone(descendant, "the owned descendant");
        wait_gone(root, "the owned leader");

        let _ = handle.shutdown();
        let _ = std::fs::remove_dir_all(&base);
    }
}
