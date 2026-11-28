//! Pipe and process-group helpers used by the vendored bounded-process backend.
//!
//! Process-group signalling lives in `bounded_process` itself: every numeric
//! group signal must pass the shared ownership check, so there is deliberately
//! no helper here that could bypass it.

#[cfg(unix)]
pub(super) fn set_pipe_nonblocking(pipe: &impl std::os::fd::AsRawFd) -> std::io::Result<()> {
    let fd = pipe.as_raw_fd();
    // SAFETY: `fd` is borrowed from a live child-pipe object for the duration
    // of each fcntl call; no ownership is transferred.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: same valid borrowed descriptor, with the existing flags retained.
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(windows)]
pub(super) fn set_pipe_nonblocking(
    _pipe: &impl std::os::windows::io::AsRawHandle,
) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "Windows child pipes require cancellable I/O rather than PIPE_NOWAIT",
    ))
}
