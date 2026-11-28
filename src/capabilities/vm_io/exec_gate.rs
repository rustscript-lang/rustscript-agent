//! Linux-only pre-execution gate for the packaged MCP stdio tool path.
//!
//! The packaged `tools serve` path ends with `std::process::exit`, which cannot
//! join a worker parked between the successful OS spawn and the exit sweep's
//! pid record. This module closes that window without blocking
//! [`std::process::Command::spawn`]: the direct child is a small gate that
//! blocks on a parent-bound control socket before it executes any tool code.
//!
//! The parent records the gate's pid in the spawn registry and only then
//! writes the release byte. The gate replaces itself with the exact tool argv
//! (`exec` in place), so the recorded pid, pidfd, process group, cwd, closed
//! environment and stdio all stay valid. If the parent disappears before the
//! release, the socket reaches EOF and the gate exits without executing
//! anything: no unregistered process can have user-code descendants.
//!
//! Descriptor discipline: the control socket is created `CLOEXEC`. The child
//! end survives only as descriptor 3, remapped inside `pre_exec` so concurrent
//! spawns in the multithreaded parent never inherit a non-`CLOEXEC` copy. The
//! parent endpoint stays `CLOEXEC` and is closed with the channel.
//!
//! Exec failure semantics are preserved: the gate marks its control descriptor
//! `CLOEXEC` immediately before `exec`, so the parent reads EOF when the tool
//! really executed and a bounded errno payload when it did not.

use std::ffi::{OsStr, OsString};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::process::CommandExt;

/// Internal argv marker that switches the packaged binary into gate mode.
///
/// It is parsed before the public CLI, so it never appears in help or in the
/// admitted invocation set.
pub const EXEC_GATE_ARG: &str = "--rustscript-agent-exec-gate-v1";

/// The only value that releases the gate.
const GATE_RELEASE_BYTE: u8 = b'G';
/// Exit code used when the gate is denied (EOF, short read, no parent).
const GATE_DENIED_EXIT: i32 = 126;
/// Exit code used after a real exec failure was reported.
const GATE_EXEC_FAILED_EXIT: i32 = 127;

/// One parent-bound control channel for a gated spawn.
pub struct GateChannel {
    /// The parent's endpoint: it writes the release byte and reads the exec
    /// result.
    parent: OwnedFd,
    /// The child's endpoint until `close_child_end` runs after the spawn. The
    /// parent must not keep this open, or the exec-success EOF can never be
    /// observed.
    child: Option<OwnedFd>,
}

/// Why a released gate did not confirm a successful exec.
///
/// The distinction is part of the effect contract: a confirmed errno or a
/// release that was never delivered proves that no tool code ran, while an
/// ambiguous confirmation must conservatively assume that `exec` may have
/// reached the tool.
#[derive(Debug)]
pub enum GateReleaseError {
    /// The release byte could not be written. The gate never received it, so
    /// no tool code can have run.
    NotReleased(io::Error),
    /// The gate reported the exact errno from a failed `exec`.
    ExecFailed(io::Error),
    /// The release byte was written but the confirmation was neither a clean
    /// exec EOF nor a complete errno payload.
    Ambiguous(io::Error),
}

impl GateReleaseError {
    /// The underlying transport or exec error.
    pub fn io(&self) -> &io::Error {
        match self {
            Self::NotReleased(error) | Self::ExecFailed(error) | Self::Ambiguous(error) => error,
        }
    }

    /// Whether the release may have reached the tool.
    ///
    /// Only an ambiguous post-release result qualifies. A write failure and a
    /// typed exec errno both prove that no tool code executed.
    pub fn may_have_reached_tool(&self) -> bool {
        matches!(self, Self::Ambiguous(_))
    }
}

/// Classifies a completed confirmation payload.
///
/// A zero errno can only be a protocol violation: the gate writes an errno
/// only after a failed `exec`.
fn classify_confirmation(
    payload: &[u8; std::mem::size_of::<i32>()],
    filled: usize,
) -> Result<(), GateReleaseError> {
    if filled == 0 {
        // Exec succeeded: the gate's `CLOEXEC` descriptor closed.
        return Ok(());
    }
    if filled < payload.len() {
        // A partial payload can never be a real exec error.
        return Err(GateReleaseError::Ambiguous(io::Error::from(
            io::ErrorKind::InvalidData,
        )));
    }
    // The native endianness is shared by both ends of this same-host channel.
    let errno = i32::from_ne_bytes(*payload);
    if errno == 0 {
        return Err(GateReleaseError::Ambiguous(io::Error::from(
            io::ErrorKind::InvalidData,
        )));
    }
    Err(GateReleaseError::ExecFailed(io::Error::from_raw_os_error(
        errno,
    )))
}

impl GateChannel {
    /// Creates a connected, `CLOEXEC` control channel.
    pub fn open() -> io::Result<Self> {
        let mut fds = [0 as RawFd; 2];
        // SAFETY: `fds` is a valid two-element out-array; `SOCK_CLOEXEC` makes
        // both endpoints close-on-exec atomically.
        let result = unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
                0,
                fds.as_mut_ptr(),
            )
        };
        if result != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: socketpair returned two fresh owned descriptors.
        let parent = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        // SAFETY: same as above for the second descriptor.
        let child = unsafe { OwnedFd::from_raw_fd(fds[1]) };
        // Keep both endpoints out of the stdio remapping range: std installs
        // piped stdio on 0..=2 before it runs our pre-exec closure.
        Ok(Self {
            parent: raise_above_stdio(parent)?,
            child: Some(raise_above_stdio(child)?),
        })
    }

    /// The descriptor number the gate must receive.
    pub fn child_fd(&self) -> RawFd {
        self.child
            .as_ref()
            .expect("gate child end is open until after spawn")
            .as_raw_fd()
    }

    /// Drops the parent's copy of the child endpoint after a successful spawn.
    pub fn close_child_end(&mut self) {
        self.child.take();
    }

    /// Releases the gate and waits for its exec confirmation.
    ///
    /// `Ok(())` means the gate reached `exec` (its `CLOEXEC` control
    /// descriptor closed). [`GateReleaseError`] preserves the difference
    /// between a confirmed exec errno, a release that was never delivered, and
    /// an ambiguous post-release result; the caller decides how to retain or
    /// discard the child.
    pub fn release_and_confirm(&mut self, pid: u32) -> Result<(), GateReleaseError> {
        #[cfg(not(any(test, feature = "workspace-io-fault")))]
        let _ = pid;
        write_all(self.parent.as_raw_fd(), &[GATE_RELEASE_BYTE])
            .map_err(GateReleaseError::NotReleased)?;
        #[cfg(any(test, feature = "workspace-io-fault"))]
        {
            pause_after_release_for_test(pid);
            if std::env::var_os("RUSTSCRIPT_AGENT_TEST_GATE_FORCE_AMBIGUOUS").is_some() {
                // Fault injection for the post-release confirmation only: the
                // release byte was really written, so the tool may execute.
                return Err(GateReleaseError::Ambiguous(io::Error::from(
                    io::ErrorKind::InvalidData,
                )));
            }
        }
        let mut payload = [0u8; std::mem::size_of::<i32>()];
        let mut filled = 0;
        while filled < payload.len() {
            // SAFETY: the destination is inside `payload` and the length is the
            // remaining capacity.
            let read = unsafe {
                libc::read(
                    self.parent.as_raw_fd(),
                    payload[filled..].as_mut_ptr().cast(),
                    payload.len() - filled,
                )
            };
            if read == 0 {
                return classify_confirmation(&payload, filled);
            }
            if read < 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                // The release was written, so an unreadable confirmation is
                // ambiguous rather than proof that the tool did not run.
                return Err(GateReleaseError::Ambiguous(error));
            }
            filled += read as usize;
        }
        classify_confirmation(&payload, filled)
    }
}

/// Test-only: park the releasing worker after the release byte was written and
/// before the confirmation is read.
///
/// This is the seam where the exit sweep can drain and reap the exact
/// reservation: a later failure cleanup must not signal or reap it. Inert
/// unless the process was started with the park-file variable.
#[cfg(any(test, feature = "workspace-io-fault"))]
fn pause_after_release_for_test(pid: u32) {
    let Some(park) = std::env::var_os("RUSTSCRIPT_AGENT_TEST_GATE_AFTER_RELEASE_PARK_FILE") else {
        return;
    };
    if std::path::Path::new(&park).exists() {
        return;
    }
    // The worker writes its child pid so the test can inspect the exact
    // process that the sweep owns.
    if std::fs::write(&park, pid.to_string()).is_err() {
        return;
    }
    let Some(release) = std::env::var_os("RUSTSCRIPT_AGENT_TEST_GATE_AFTER_RELEASE_RELEASE_FILE")
    else {
        return;
    };
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while !std::path::Path::new(&release).exists() && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
}

/// Descriptor-remapping helper for the gated child.
///
/// The caller passes the exact endpoint number in the gate's argv, so no fixed
/// descriptor is assumed: the child only clears `CLOEXEC` on its own forked
/// copy. Every concurrent spawn still sees the parent's `CLOEXEC` original, so
/// no non-`CLOEXEC` copy can leak into an unrelated child. `fcntl` is
/// async-signal-safe.
pub fn prepare_gate_child(fd: RawFd) -> io::Result<()> {
    // SAFETY: `fcntl` with `F_SETFD` only changes this descriptor's flags.
    if unsafe { libc::fcntl(fd, libc::F_SETFD, 0) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Runs the gate when this process was started in gate mode.
///
/// Returns `None` for every ordinary invocation, so the public CLI is parsed
/// exactly as before.
pub fn run_if_requested() -> Option<i32> {
    let args: Vec<OsString> = std::env::args_os().collect();
    if args.get(1).map(OsString::as_os_str) != Some(OsStr::new(EXEC_GATE_ARG)) {
        return None;
    }
    Some(run_gate(&args))
}

fn run_gate(args: &[OsString]) -> i32 {
    let Some(control) = args
        .get(2)
        .and_then(|value| value.to_str())
        .and_then(|value| value.parse::<RawFd>().ok())
    else {
        return GATE_DENIED_EXIT;
    };
    if args.get(3).map(OsString::as_os_str) != Some(OsStr::new("--")) || args.len() < 5 {
        return GATE_DENIED_EXIT;
    }
    if args[4].is_empty() {
        return GATE_DENIED_EXIT;
    }

    // EOF-denies: nothing below this point can run unless the parent that
    // recorded this process wrote the single release byte.
    let mut release = [0u8; 1];
    loop {
        // SAFETY: `release` is a valid one-byte destination on `control`.
        let read = unsafe { libc::read(control, release.as_mut_ptr().cast(), 1) };
        if read == 1 {
            break;
        }
        if read < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
        }
        // EOF, a read error, or a short read: the parent is gone or never
        // granted ownership.
        return GATE_DENIED_EXIT;
    }
    if release[0] != GATE_RELEASE_BYTE {
        return GATE_DENIED_EXIT;
    }

    // A successful exec closes this descriptor; an exec failure writes its
    // errno so the parent can return a typed spawn error instead of an
    // ambiguous ordinary tool exit.
    // SAFETY: `fcntl` with `F_SETFD` only changes this descriptor's flags.
    if unsafe { libc::fcntl(control, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
        return GATE_EXEC_FAILED_EXIT;
    }

    // The cwd, environment and stdio were configured by the parent on this
    // process; `exec` inherits all of them unchanged. `Command::exec` also
    // performs the same `PATH` resolution and passes the exact `argv[0]` the
    // parent supplied.
    let error = std::process::Command::new(&args[4]).args(&args[5..]).exec();
    let errno = error.raw_os_error().unwrap_or(libc::EIO);
    let payload = errno.to_ne_bytes();
    // SAFETY: best-effort bounded error report on the owned control socket.
    unsafe {
        libc::write(control, payload.as_ptr().cast(), payload.len());
    }
    GATE_EXEC_FAILED_EXIT
}

fn raise_above_stdio(fd: OwnedFd) -> io::Result<OwnedFd> {
    if fd.as_raw_fd() > libc::STDERR_FILENO {
        return Ok(fd);
    }
    // SAFETY: `F_DUPFD_CLOEXEC` returns a new owned descriptor above stdio.
    let raised = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 3) };
    if raised < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raised` is a fresh owned descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(raised) })
}

fn write_all(fd: RawFd, mut bytes: &[u8]) -> io::Result<()> {
    while !bytes.is_empty() {
        // SAFETY: `bytes` is a valid readable slice for the given length.
        let written = unsafe { libc::write(fd, bytes.as_ptr().cast(), bytes.len()) };
        if written < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        if written == 0 {
            return Err(io::Error::from(io::ErrorKind::WriteZero));
        }
        bytes = &bytes[written as usize..];
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn confirmation_classifies_eof_as_exec_success() {
        assert!(classify_confirmation(&[0u8; 4], 0).is_ok());
    }

    #[test]
    fn confirmation_classifies_a_complete_errno_as_a_confirmed_exec_failure() {
        let errno = libc::ENOENT;
        let result = classify_confirmation(&errno.to_ne_bytes(), 4);
        let failure = result.expect_err("a complete errno must not confirm exec success");
        assert!(
            matches!(failure, GateReleaseError::ExecFailed(ref error) if error.raw_os_error() == Some(errno)),
            "unexpected classification: {failure:?}"
        );
        assert!(!failure.may_have_reached_tool());
    }

    #[test]
    fn confirmation_classifies_partial_and_zero_payloads_as_ambiguous() {
        let payload = libc::ENOENT.to_ne_bytes();
        for filled in [1usize, 2, 3] {
            let failure = classify_confirmation(&payload, filled)
                .expect_err("a partial payload cannot be a real exec error");
            assert!(
                matches!(failure, GateReleaseError::Ambiguous(_)),
                "a partial payload must stay ambiguous: {failure:?}"
            );
            assert!(failure.may_have_reached_tool());
        }
        let failure =
            classify_confirmation(&0i32.to_ne_bytes(), 4).expect_err("errno zero is not an error");
        assert!(
            matches!(failure, GateReleaseError::Ambiguous(_)),
            "errno zero can only be a protocol violation: {failure:?}"
        );
        assert!(failure.may_have_reached_tool());
    }

    #[test]
    fn a_failed_release_write_is_never_treated_as_released() {
        let failure = GateReleaseError::NotReleased(io::Error::from(io::ErrorKind::BrokenPipe));
        assert!(!failure.may_have_reached_tool());
        assert_eq!(
            failure.io().kind(),
            io::ErrorKind::BrokenPipe,
            "the exact transport error must be preserved"
        );
    }
}
