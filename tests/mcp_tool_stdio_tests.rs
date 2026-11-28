//! Packaged `tools serve --stdio` process contract.
//!
//! These tests drive the real binary over its real standard streams: stdout
//! must carry protocol bytes only, diagnostics must stay on stderr, and an
//! orderly stdin close must terminate owned children within a bounded grace.

use std::fs;
use std::path::PathBuf;
use std::process::{ExitStatus, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

#[cfg(unix)]
use std::os::fd::OwnedFd;
#[cfg(unix)]
use std::os::unix::net::UnixStream;

use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::sync::Mutex;
use tokio::task::JoinHandle;

static NEXT_FIXTURE: AtomicU64 = AtomicU64::new(0);

struct Fixture {
    parent: PathBuf,
    root: PathBuf,
}

impl Fixture {
    fn new(label: &str) -> Self {
        let sequence = NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed);
        let base = std::env::var_os("RUSTSCRIPT_AGENT_TEST_TMP")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let parent = base.join(format!(
            "mcp-stdio-{label}-{}-{sequence}",
            std::process::id()
        ));
        let root = parent.join("workspace");
        fs::create_dir_all(&root).expect("create stdio fixture");
        Self { parent, root }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.parent);
    }
}

fn binary() -> &'static str {
    env!("CARGO_BIN_EXE_rustscript-agent")
}

struct ChildServer {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
    stderr: Arc<Mutex<Vec<u8>>>,
    stderr_task: Option<JoinHandle<()>>,
    next_id: i64,
}

impl ChildServer {
    async fn spawn(args: &[&str]) -> Self {
        Self::spawn_with_env(args, &[]).await
    }

    async fn spawn_with_env(args: &[&str], envs: &[(&str, &str)]) -> Self {
        let mut command = Command::new(binary());
        command.args(args);
        for (key, value) in envs {
            command.env(key, value);
        }
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap_or_else(|error| panic!("spawn {}: {error}", binary()));
        let stdin = child.stdin.take().expect("child stdin");
        let stdout = BufReader::new(child.stdout.take().expect("child stdout"));
        let mut stderr_pipe = child.stderr.take().expect("child stderr");
        let stderr = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&stderr);
        let stderr_task = tokio::spawn(async move {
            let mut buffer = Vec::new();
            let _ = stderr_pipe.read_to_end(&mut buffer).await;
            *sink.lock().await = buffer;
        });
        Self {
            child,
            stdin: Some(stdin),
            stdout,
            stderr,
            stderr_task: Some(stderr_task),
            next_id: 1,
        }
    }

    async fn send(&mut self, message: Value) {
        let mut line = serde_json::to_vec(&message).expect("serialize");
        line.push(b'\n');
        let stdin = self.stdin.as_mut().expect("stdin still open");
        stdin.write_all(&line).await.expect("write child stdin");
        stdin.flush().await.expect("flush child stdin");
    }

    async fn read(&mut self) -> Option<Value> {
        let mut line = String::new();
        // The debug-build executor compiles the bundled RSS dispatch program
        // during construction, so the first protocol response can take tens of
        // seconds on a loaded host. The bound is generous but finite.
        let read = tokio::time::timeout(Duration::from_secs(90), self.stdout.read_line(&mut line))
            .await
            .expect("timed out waiting for the tool server")
            .expect("read child stdout");
        if read == 0 {
            return None;
        }
        let message: Value =
            serde_json::from_str(line.trim_end()).expect("stdout line was not JSON");
        assert_eq!(
            message["jsonrpc"],
            json!("2.0"),
            "stdout carried a non-protocol line: {line:?}"
        );
        Some(message)
    }

    async fn request(&mut self, method: &str, params: Option<Value>) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        let mut message = json!({"jsonrpc": "2.0", "id": id, "method": method});
        if let Some(params) = params {
            message["params"] = params;
        }
        self.send(message).await;
        loop {
            let response = self.read().await.expect("server responded");
            if response.get("id") == Some(&json!(id)) {
                return response;
            }
        }
    }

    async fn initialize(&mut self) -> Value {
        let response = self
            .request(
                "initialize",
                Some(json!({
                    "protocolVersion": "2025-06-18",
                    "capabilities": {},
                    "clientInfo": {"name": "mcp-stdio-tests", "version": "1"},
                })),
            )
            .await;
        self.send(json!({"jsonrpc": "2.0", "method": "notifications/initialized"}))
            .await;
        response
    }

    fn close_stdin(&mut self) {
        self.stdin.take();
    }

    async fn finish(mut self, timeout: Duration) -> Finished {
        let status: ExitStatus = tokio::time::timeout(timeout, self.child.wait())
            .await
            .expect("tool server exited within the bounded grace")
            .expect("wait for tool server");
        let mut remainder = String::new();
        self.stdout
            .read_to_string(&mut remainder)
            .await
            .expect("drain child stdout");
        for line in remainder.lines() {
            let value: Value = serde_json::from_str(line)
                .unwrap_or_else(|_| panic!("stdout carried a non-protocol line: {line:?}"));
            assert_eq!(value["jsonrpc"], json!("2.0"), "line={line:?}");
        }
        let stderr_task = self.stderr_task.take().expect("stderr task");
        let _ = tokio::time::timeout(Duration::from_secs(5), stderr_task).await;
        let stderr = String::from_utf8_lossy(&self.stderr.lock().await).into_owned();
        Finished {
            status,
            stderr,
            stdout_remainder: remainder,
        }
    }
}

impl Drop for ChildServer {
    fn drop(&mut self) {
        let _ = self.child.start_kill();
    }
}

struct Finished {
    status: ExitStatus,
    stderr: String,
    stdout_remainder: String,
}

#[tokio::test]
async fn packaged_stdio_server_serves_the_catalog_and_exits_cleanly_on_eof() {
    let fixture = Fixture::new("serve");
    fs::write(fixture.root.join("hello.txt"), "hello\n").expect("hello file");
    let workspace = fixture.root.to_string_lossy().into_owned();
    let mut child =
        ChildServer::spawn(&["tools", "serve", "--stdio", "--workspace", &workspace]).await;

    let init = child.initialize().await;
    assert_eq!(
        init["result"]["capabilities"],
        json!({"tools": {}}),
        "initialize={init}"
    );

    let list = child.request("tools/list", Some(json!({}))).await;
    let names: Vec<&str> = list["result"]["tools"]
        .as_array()
        .expect("tools")
        .iter()
        .map(|tool| tool["name"].as_str().expect("name"))
        .collect();
    assert_eq!(
        names,
        vec![
            "read_file",
            "search_files",
            "write_file",
            "patch",
            "terminal",
            "process"
        ]
    );

    let call = child
        .request(
            "tools/call",
            Some(json!({"name": "read_file", "arguments": {"path": "hello.txt"}})),
        )
        .await;
    assert_eq!(call["result"]["isError"], json!(false));
    assert_eq!(call["result"]["content"][0]["text"], json!("hello\n"));

    child.close_stdin();
    let finished = child.finish(Duration::from_secs(30)).await;
    assert!(
        finished.status.success(),
        "status={:?} stderr={}",
        finished.status,
        finished.stderr
    );
    assert!(
        finished.stdout_remainder.is_empty(),
        "EOF must not add stdout bytes: {:?}",
        finished.stdout_remainder
    );
    assert!(
        finished.stderr.contains("cleanup=clean"),
        "stderr={}",
        finished.stderr
    );
    assert!(
        finished.stderr.contains("quit=closed"),
        "stderr={}",
        finished.stderr
    );
    assert!(
        finished.stderr.lines().all(|line| line.len() <= 512),
        "diagnostics are bounded: {}",
        finished.stderr
    );
}

#[tokio::test]
async fn packaged_stdio_server_rejects_invalid_startup_without_writing_stdout() {
    let fixture = Fixture::new("invalid-startup");
    let relative = "relative/workspace";
    let relative = ChildServer::spawn(&["tools", "serve", "--stdio", "--workspace", relative])
        .await
        .finish(Duration::from_secs(10))
        .await;
    assert!(!relative.status.success());
    assert_eq!(relative.status.code(), Some(2));
    assert!(relative.stdout_remainder.is_empty());
    assert!(
        relative.stderr.contains("cli_workspace_invalid"),
        "stderr={}",
        relative.stderr
    );

    let missing = fixture.parent.join("not-there");
    let missing = missing.to_string_lossy().into_owned();
    let missing = ChildServer::spawn(&["tools", "serve", "--stdio", "--workspace", &missing])
        .await
        .finish(Duration::from_secs(10))
        .await;
    assert_eq!(missing.status.code(), Some(1));
    assert!(missing.stdout_remainder.is_empty());
    assert!(
        missing.stderr.contains("tools_workspace_unresolvable"),
        "stderr={}",
        missing.stderr
    );

    let unknown = ChildServer::spawn(&[
        "tools",
        "serve",
        "--stdio",
        "--workspace",
        "/tmp",
        "--socket",
    ])
    .await
    .finish(Duration::from_secs(10))
    .await;
    assert_eq!(unknown.status.code(), Some(2));
    assert!(unknown.stdout_remainder.is_empty());
    assert!(
        unknown.stderr.contains("cli_arguments_invalid"),
        "stderr={}",
        unknown.stderr
    );
}

#[tokio::test]
async fn packaged_stdio_server_cancels_a_running_call_and_cleans_up() {
    let fixture = Fixture::new("cancel");
    let workspace = fixture.root.to_string_lossy().into_owned();
    let mut child =
        ChildServer::spawn(&["tools", "serve", "--stdio", "--workspace", &workspace]).await;
    child.initialize().await;

    let id = child.next_id;
    child.next_id += 1;
    child
        .send(json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": {
                "name": "terminal",
                "arguments": {
                    "argv": [
                        "/bin/sh",
                        "-c",
                        "printf started > started.txt; sleep 30; printf done > done.txt"
                    ]
                }
            }
        }))
        .await;

    let started = fixture.root.join("started.txt");
    tokio::time::timeout(Duration::from_secs(10), async {
        while !started.exists() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the tool call reached its child process");

    child
        .send(json!({
            "jsonrpc": "2.0",
            "method": "notifications/cancelled",
            "params": {"requestId": id, "reason": "stdio test cancellation"}
        }))
        .await;
    tokio::time::sleep(Duration::from_millis(500)).await;

    let ping = child.request("ping", None).await;
    assert_eq!(ping["result"], json!({}));
    assert!(
        !fixture.root.join("done.txt").exists(),
        "cancellation must stop the running child before it completes"
    );

    child.close_stdin();
    let finished = child.finish(Duration::from_secs(15)).await;
    assert!(
        finished.status.success(),
        "status={:?} stderr={}",
        finished.status,
        finished.stderr
    );
    assert!(
        finished.stderr.contains("cleanup=clean"),
        "stderr={}",
        finished.stderr
    );
    assert!(!fixture.root.join("done.txt").exists());
}

/// Half-close stdin while stdout is never drained: pending response writes
/// hold rmcp's writer lock, so shutdown must abandon the transport and exit
/// within the cleanup deadline instead of waiting for that lock forever.
#[tokio::test]
async fn stdin_eof_with_a_stalled_stdout_reader_exits_within_the_cleanup_deadline() {
    let fixture = Fixture::new("stalled-stdout");
    let workspace = fixture.root.to_string_lossy().into_owned();
    let mut child = Command::new(binary())
        .args([
            "tools",
            "serve",
            "--stdio",
            "--workspace",
            &workspace,
            "--process-cleanup-timeout-ms",
            "500",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap_or_else(|error| panic!("spawn {}: {error}", binary()));
    let mut stdin = child.stdin.take().expect("child stdin");
    let mut stdout = BufReader::new(child.stdout.take().expect("child stdout"));
    let mut stderr_pipe = child.stderr.take().expect("child stderr");
    let stderr_task = tokio::spawn(async move {
        let mut bytes = Vec::new();
        let _ = stderr_pipe.read_to_end(&mut bytes).await;
        bytes
    });

    let mut initialize = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "stalled-stdout-test", "version": "1"}
        }
    }))
    .expect("serialize initialize");
    initialize.push(b'\n');
    stdin
        .write_all(&initialize)
        .await
        .expect("write initialize");
    stdin.flush().await.expect("flush initialize");
    let mut response = String::new();
    tokio::time::timeout(Duration::from_secs(90), stdout.read_line(&mut response))
        .await
        .expect("tool server initialized")
        .expect("read initialize response");
    assert!(response.contains("\"result\""), "initialize={response}");

    // Queue enough catalog responses to fill the stdout pipe, then stop
    // reading. The peer deliberately never drains them.
    for id in 2..134 {
        let mut request = serde_json::to_vec(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/list",
            "params": {}
        }))
        .expect("serialize tools/list");
        request.push(b'\n');
        stdin.write_all(&request).await.expect("write tools/list");
    }
    stdin.flush().await.expect("flush tools/list");
    drop(stdin);

    let status = tokio::time::timeout(Duration::from_secs(20), child.wait())
        .await
        .expect("stalled stdout peer must not hold the server past its cleanup deadline")
        .expect("wait for tool server");
    assert!(status.success(), "status={status:?}");
    let stderr = String::from_utf8_lossy(&stderr_task.await.expect("stderr task")).into_owned();
    // The peer queues more requests than the bounded reader can hold, so the
    // input side terminates either by the observed EOF or by the terminal
    // overflow latch. Both are the non-lifetime exit path under test.
    assert!(
        stderr.contains("quit=closed") || stderr.contains("quit=input_terminated"),
        "stderr={stderr}"
    );
    assert!(
        !stderr.contains("quit=lifetime_elapsed"),
        "the stalled writer path must not wait for the server lifetime: {stderr}"
    );
    // Keep the unread stdout end alive until the wait above completed.
    drop(stdout);
}

/// A non-FIFO stdin forces rmcp's blocking stdio fallback, whose pending read
/// cannot be cancelled. Lifetime expiry must still exit the process within a
/// bound instead of leaving the CLI runtime waiting on that read.
#[cfg(unix)]
#[tokio::test]
async fn blocking_stdio_fallback_exits_after_lifetime_expiry() {
    let fixture = Fixture::new("blocking-stdin");
    let workspace = fixture.root.to_string_lossy().into_owned();
    let (parent, child_stdin) = UnixStream::pair().expect("unix socketpair");
    let mut child = Command::new(binary())
        .args([
            "tools",
            "serve",
            "--stdio",
            "--workspace",
            &workspace,
            "--server-lifetime-ms",
            "500",
            "--process-cleanup-timeout-ms",
            "500",
        ])
        .stdin(Stdio::from(OwnedFd::from(child_stdin)))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env("RUSTSCRIPT_AGENT_TEST_READY_MARKER", "1")
        .kill_on_drop(true)
        .spawn()
        .unwrap_or_else(|error| panic!("spawn {}: {error}", binary()));
    // Readiness is measured before the tight teardown deadline: construction
    // compiles the bundled dispatch program and is not part of the lifetime
    // bound under test.
    let mut stderr_reader = BufReader::new(child.stderr.take().expect("child stderr"));
    let mut stderr = String::new();
    tokio::time::timeout(Duration::from_secs(90), async {
        loop {
            let mut line = String::new();
            let read = stderr_reader
                .read_line(&mut line)
                .await
                .expect("read child stderr");
            if read == 0 {
                panic!("stderr closed before the readiness marker: {stderr}");
            }
            stderr.push_str(&line);
            if line.contains("tools serve ready") {
                return;
            }
        }
    })
    .await
    .expect("the tool server became ready");
    // Keep the peer end open with no data so the blocking read stays pending.
    let _parent = parent;

    let status = tokio::time::timeout(Duration::from_secs(15), child.wait())
        .await
        .expect("the blocking-stdin fallback must not outlive the lifetime bound")
        .expect("wait for tool server");
    assert!(status.success(), "status={status:?}");
    let mut remainder = Vec::new();
    stderr_reader
        .read_to_end(&mut remainder)
        .await
        .expect("drain child stderr");
    stderr.push_str(&String::from_utf8_lossy(&remainder));
    assert!(stderr.contains("quit=lifetime_elapsed"), "stderr={stderr}");
}

/// A rejected initialization message can carry free-form peer text. Neither
/// the server nor the CLI may echo it to stderr; only the stable code is
/// emitted.
#[tokio::test]
async fn rejected_initialization_does_not_echo_peer_data() {
    let fixture = Fixture::new("init-redaction");
    let workspace = fixture.root.to_string_lossy().into_owned();
    let mut child =
        ChildServer::spawn(&["tools", "serve", "--stdio", "--workspace", &workspace]).await;
    let marker = "peer-marker-f3c1a7d9e4b2";
    child
        .send(json!({
            "jsonrpc": "2.0",
            "method": "notifications/cancelled",
            "params": {
                "requestId": 1,
                "reason": marker,
                "metadata": {"detail": marker}
            }
        }))
        .await;
    child.close_stdin();

    // Executor construction compiles the bundled dispatch program before the
    // server reads stdin (~14 s in a debug build alone, longer under the full
    // target's parallel load), so the exit bound must cover construction plus
    // the rejected handshake teardown.
    let finished = child.finish(Duration::from_secs(90)).await;
    assert_eq!(
        finished.status.code(),
        Some(1),
        "status={:?}",
        finished.status
    );
    assert!(
        !finished.stderr.contains(marker),
        "peer-derived initialization detail leaked to stderr: {}",
        finished.stderr
    );
    assert!(
        finished.stderr.contains("tools_initialize_failed"),
        "stderr={}",
        finished.stderr
    );
    assert_eq!(
        finished.stderr.matches("tools_initialize_failed").count(),
        1,
        "the binary must not print the fixed code a second time: {}",
        finished.stderr
    );
    assert!(
        finished.stdout_remainder.is_empty(),
        "stdout={:?}",
        finished.stdout_remainder
    );
}

/// EOF must be observed even when rmcp never polls the reader again. This
/// peer closes stdin while the initialize response is stalled behind a full
/// stdout pipe; only the independent reader pump can see the close.
#[cfg(unix)]
#[tokio::test]
async fn initialization_write_stall_still_observes_eof_and_exits() {
    use std::io::Write as _;

    let fixture = Fixture::new("init-stalled-writer");
    let workspace = fixture.root.to_string_lossy().into_owned();
    let (parent_end, mut child_end) = UnixStream::pair().expect("socketpair");
    // Fill the direction the child writes (child end -> parent end) in
    // non-blocking mode, then hand the fd back blocking.
    child_end
        .set_nonblocking(true)
        .expect("nonblocking child end");
    let filler = vec![b'x'; 8192];
    loop {
        match child_end.write(&filler) {
            Ok(0) => break,
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(error) => panic!("fill stdout socket: {error}"),
        }
    }
    // Give the fd back to the child in blocking mode: the filled buffer is
    // what must stall its writes, not O_NONBLOCK.
    child_end
        .set_nonblocking(false)
        .expect("blocking child end");
    let mut child = Command::new(binary())
        .args([
            "tools",
            "serve",
            "--stdio",
            "--workspace",
            &workspace,
            "--process-cleanup-timeout-ms",
            "300",
        ])
        .env("RUSTSCRIPT_AGENT_TEST_READY_MARKER", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::from(OwnedFd::from(child_end)))
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap_or_else(|error| panic!("spawn {}: {error}", binary()));
    let mut stdin = child.stdin.take().expect("child stdin");
    let mut initialize = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "init-stall-test", "version": "1"}
        }
    }))
    .expect("serialize initialize");
    initialize.push(b'\n');
    stdin
        .write_all(&initialize)
        .await
        .expect("write initialize");
    stdin.flush().await.expect("flush initialize");

    // Readiness is measured separately from the teardown deadline: executor
    // construction compiles the bundled dispatch program and can take tens of
    // seconds. Only after the server announces it is serving do we close
    // stdin and apply the tight stall bound.
    let mut stderr_reader = BufReader::new(child.stderr.take().expect("child stderr"));
    let mut stderr = String::new();
    tokio::time::timeout(Duration::from_secs(90), async {
        loop {
            let mut line = String::new();
            let read = stderr_reader
                .read_line(&mut line)
                .await
                .expect("read child stderr");
            if read == 0 {
                panic!("stderr closed before the readiness marker: {stderr}");
            }
            stderr.push_str(&line);
            if line.contains("tools serve ready") {
                return;
            }
        }
    })
    .await
    .expect("the tool server became ready");

    // Close stdin while the handshake response write is stalled.
    drop(stdin);
    let status = tokio::time::timeout(Duration::from_secs(15), child.wait())
        .await
        .expect("an initialization write stall must not wait for the server lifetime")
        .expect("wait for tool server");
    assert!(status.success(), "status={status:?}");
    let mut remainder = Vec::new();
    stderr_reader
        .read_to_end(&mut remainder)
        .await
        .expect("drain child stderr");
    stderr.push_str(&String::from_utf8_lossy(&remainder));
    assert!(stderr.contains("quit=closed"), "stderr={stderr}");
    assert!(stderr.contains("cleanup=clean"), "stderr={stderr}");
    // Keep the unread end open until the wait above completed.
    drop(parent_end);
}

/// A peer that floods invalid requests and then stops reading stdout makes
/// rmcp flush an invalid-request response inside `receive`. EOF arrives while
/// that receive is blocked; the independent pump must still end the server
/// within the cleanup budget instead of the server lifetime.
#[tokio::test]
async fn invalid_request_flush_with_a_stalled_reader_still_exits_on_eof() {
    let fixture = Fixture::new("invalid-flush-stall");
    let workspace = fixture.root.to_string_lossy().into_owned();
    let mut child = ChildServer::spawn(&[
        "tools",
        "serve",
        "--stdio",
        "--workspace",
        &workspace,
        "--process-cleanup-timeout-ms",
        "300",
    ])
    .await;
    child.initialize().await;

    let mut stdin = child.stdin.take().expect("child stdin");
    let writer = tokio::spawn(async move {
        for id in 1_000..6_000u64 {
            let mut line = serde_json::to_vec(&json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": 3
            }))
            .expect("serialize invalid request");
            line.push(b'\n');
            if stdin.write_all(&line).await.is_err() {
                break;
            }
        }
        let _ = stdin.flush().await;
        // Dropping closes stdin: the pump observes EOF even though rmcp is
        // blocked on the stalled stdout writer.
    });

    // Never read stdout: the response pipe fills and the invalid-request
    // flush (or the writer lock) blocks inside receive.
    let status = tokio::time::timeout(Duration::from_secs(20), child.child.wait())
        .await
        .expect("an invalid-request flush stall must not wait for the server lifetime")
        .expect("wait for tool server");
    assert!(status.success(), "status={status:?}");
    writer.abort();
    let stderr_task = child.stderr_task.take().expect("stderr task");
    let _ = tokio::time::timeout(Duration::from_secs(5), stderr_task).await;
    let stderr = String::from_utf8_lossy(&child.stderr.lock().await).into_owned();
    assert!(
        stderr.contains("quit=closed") || stderr.contains("quit=input_terminated"),
        "stderr={stderr}"
    );
}

/// A stalled stderr sink must not hold the process past its cleanup bound.
/// The diagnostic queue is drained by its own thread; a blocked write can only
/// fill that bounded queue.
#[cfg(unix)]
#[tokio::test]
async fn stalled_stderr_sink_does_not_extend_the_exit_bound() {
    use std::io::Write as _;

    let fixture = Fixture::new("stalled-stderr");
    let workspace = fixture.root.to_string_lossy().into_owned();
    let (read_end, mut write_end) = UnixStream::pair().expect("socketpair");
    // Pre-fill the direction the child writes before it starts, in
    // non-blocking mode; O_NONBLOCK is shared by the duplicated child fd, so
    // it must be cleared again before the spawn.
    write_end
        .set_nonblocking(true)
        .expect("nonblocking stderr end");
    let filler = vec![b'x'; 8192];
    loop {
        match write_end.write(&filler) {
            Ok(0) => break,
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(error) => panic!("fill stderr socket: {error}"),
        }
    }
    write_end
        .set_nonblocking(false)
        .expect("blocking stderr end");
    let mut child = Command::new(binary())
        .args([
            "tools",
            "serve",
            "--stdio",
            "--workspace",
            &workspace,
            "--process-cleanup-timeout-ms",
            "300",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::from(OwnedFd::from(write_end)))
        .kill_on_drop(true)
        .spawn()
        .unwrap_or_else(|error| panic!("spawn {}: {error}", binary()));

    // The bound covers executor construction plus the stalled teardown; the
    // differential is that a synchronous stderr write never finishes at all.
    drop(child.stdin.take());
    let status = tokio::time::timeout(Duration::from_secs(60), child.wait())
        .await
        .expect("a stalled stderr sink must not defeat the cleanup bound")
        .expect("wait for tool server");
    assert!(status.success(), "status={status:?}");
    // Keep the unread stderr end open until the wait above completed.
    drop(read_end);
}

/// Enabling the tracing event path must never copy peer payloads into stderr
/// or an embedding subscriber's log. rmcp logs full requests and notifications
/// at debug/info, so its target is filtered before any subscriber sees it.
#[tokio::test]
async fn peer_payloads_never_reach_enabled_logs() {
    let fixture = Fixture::new("log-redaction");
    let workspace = fixture.root.to_string_lossy().into_owned();
    let marker = "log-marker-b7e41c2d9a";
    let mut child = ChildServer::spawn_with_env(
        &["tools", "serve", "--stdio", "--workspace", &workspace],
        &[("RUSTSCRIPT_AGENT_TOOLS_TRACE", "1")],
    )
    .await;
    child.initialize().await;
    // A valid notification: rmcp logs the whole notification at info.
    child
        .send(json!({
            "jsonrpc": "2.0",
            "method": "notifications/roots/list_changed",
            "params": {"marker": marker, "detail": marker}
        }))
        .await;
    // Well-formed JSON that is not a valid request: rmcp logs the raw line at
    // debug and answers with Invalid Request.
    child
        .send(json!({
            "jsonrpc": "2.0",
            "id": 77,
            "method": 3,
            "marker": marker
        }))
        .await;
    let invalid = child.read().await.expect("invalid request response");
    assert_eq!(invalid["error"]["code"], json!(-32600));
    child.close_stdin();
    let finished = child.finish(Duration::from_secs(30)).await;
    assert!(finished.status.success(), "status={:?}", finished.status);
    assert!(
        !finished.stderr.contains(marker),
        "peer payload leaked into enabled logs: {}",
        finished.stderr
    );
    assert!(
        finished
            .stderr
            .contains("rustscript-agent tool server starting"),
        "the trace event path must have been enabled: {}",
        finished.stderr
    );
}

/// With TRACE enabled and stderr completely full, startup must still reach
/// the watchdog and the reader pump, and an EOF must stop the server within
/// the bounded teardown window. A synchronous log write would block the only
/// serving thread before the watchdog exists.
#[cfg(unix)]
#[tokio::test]
async fn trace_startup_with_a_full_stderr_sink_still_reaches_bounded_cleanup() {
    use std::io::Write as _;

    let fixture = Fixture::new("trace-stalled-stderr");
    let workspace = fixture.root.to_string_lossy().into_owned();
    let (read_end, mut write_end) = UnixStream::pair().expect("socketpair");
    write_end
        .set_nonblocking(true)
        .expect("nonblocking stderr end");
    let filler = vec![b'x'; 8192];
    loop {
        match write_end.write(&filler) {
            Ok(0) => break,
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(error) => panic!("fill stderr socket: {error}"),
        }
    }
    write_end
        .set_nonblocking(false)
        .expect("blocking stderr end");
    let ready = fixture.parent.join("ready");
    let mut child = Command::new(binary())
        .args([
            "tools",
            "serve",
            "--stdio",
            "--workspace",
            &workspace,
            "--server-lifetime-ms",
            "60000",
            "--process-cleanup-timeout-ms",
            "300",
        ])
        .env("RUSTSCRIPT_AGENT_TOOLS_TRACE", "1")
        .env("RUSTSCRIPT_AGENT_TEST_READY_FILE", &ready)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::from(OwnedFd::from(write_end)))
        .kill_on_drop(true)
        .spawn()
        .unwrap_or_else(|error| panic!("spawn {}: {error}", binary()));
    let stdin = child.stdin.take().expect("child stdin");

    // Readiness is separate from teardown: construction compiles the bundled
    // dispatch program, which is not part of the bound under test.
    let ready_deadline = tokio::time::Instant::now() + Duration::from_secs(90);
    while !ready.exists() {
        assert!(
            tokio::time::Instant::now() < ready_deadline,
            "the server never reached serving with TRACE logging enabled"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // From readiness the bound is tight. Every log record is blocked behind
    // the full stderr sink; only the bounded diagnostic queue may absorb it.
    let triggered = std::time::Instant::now();
    drop(stdin);
    let status = tokio::time::timeout(Duration::from_secs(10), child.wait())
        .await
        .expect("TRACE logging must not extend the bounded teardown")
        .expect("wait for tool server");
    assert!(
        triggered.elapsed() <= Duration::from_secs(10),
        "teardown took {:?}",
        triggered.elapsed()
    );
    assert!(status.success(), "status={status:?}");
    // Keep the unread stderr end open until the wait above completed.
    drop(read_end);
}

/// A worker parked after the OS spawn but before its pid is registered must
/// still be covered by the production exit sweep. The sweep latches the spawn
/// fence, waits for the in-flight reservation to publish, and then signals the
/// child it can now see; no process survives the exit.
#[cfg(all(unix, feature = "workspace-io-fault"))]
#[tokio::test]
async fn exit_sweep_covers_a_spawn_parked_before_registration() {
    let fixture = Fixture::new("exit-parked-spawn");
    let workspace = fixture.root.to_string_lossy().into_owned();
    let park = fixture.parent.join("parked.pid");
    let release = fixture.parent.join("release.park");
    let sweep = fixture.parent.join("sweep.started");
    let park_env = park.to_string_lossy().into_owned();
    let release_env = release.to_string_lossy().into_owned();
    let sweep_env = sweep.to_string_lossy().into_owned();
    let mut child = ChildServer::spawn_with_env(
        &[
            "tools",
            "serve",
            "--stdio",
            "--workspace",
            &workspace,
            "--server-lifetime-ms",
            "60000",
            "--process-cleanup-timeout-ms",
            "300",
        ],
        &[
            ("RUSTSCRIPT_AGENT_TEST_SPAWN_PARK_FILE", &park_env),
            ("RUSTSCRIPT_AGENT_TEST_SPAWN_RELEASE_FILE", &release_env),
            ("RUSTSCRIPT_AGENT_TEST_SWEEP_MARKER", &sweep_env),
        ],
    )
    .await;
    child.initialize().await;

    let id = child.next_id;
    child
        .send(json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": {
                "name": "terminal",
                "arguments": {"argv": ["/bin/sh", "-c", "exec sleep 300"]}
            }
        }))
        .await;

    let park_deadline = std::time::Instant::now() + Duration::from_secs(20);
    while !park.exists() {
        assert!(
            std::time::Instant::now() < park_deadline,
            "the worker never reached the post-spawn reservation window"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let pid: u32 = fs::read_to_string(&park)
        .expect("parked pid file")
        .trim()
        .parse()
        .expect("parked pid");

    // Close stdin, then wait until the production exit path has entered the
    // sweep. The worker is intentionally still parked: the sweep must wait for
    // the in-flight spawn rather than drain an empty snapshot.
    child.close_stdin();
    let sweep_deadline = std::time::Instant::now() + Duration::from_secs(30);
    while !sweep.exists() {
        assert!(
            std::time::Instant::now() < sweep_deadline,
            "the production exit sweep never started"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    // Give a fence-less sweep time to return and the process time to exit.
    tokio::time::sleep(Duration::from_millis(200)).await;
    fs::write(&release, b"release").expect("release parked spawn");
    let finished = child.finish(Duration::from_secs(15)).await;

    let gone_deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        let alive = unsafe { libc::kill(pid as libc::pid_t, 0) == 0 };
        if !alive {
            break;
        }
        assert!(
            std::time::Instant::now() < gone_deadline,
            "a child parked before registration must not survive the exit sweep; status={:?} stderr={}",
            finished.status,
            finished.stderr
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// The production exit path stops a live foreground child and every
/// descendant that shares its process group.
#[cfg(unix)]
#[tokio::test]
async fn exit_stops_a_live_child_and_its_descendant() {
    let fixture = Fixture::new("exit-live-tree");
    let workspace = fixture.root.to_string_lossy().into_owned();
    let mut child = ChildServer::spawn(&[
        "tools",
        "serve",
        "--stdio",
        "--workspace",
        &workspace,
        "--process-cleanup-timeout-ms",
        "300",
    ])
    .await;
    child.initialize().await;

    let id = child.next_id;
    child
        .send(json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": {
                "name": "terminal",
                "arguments": {
                    "argv": [
                        "/bin/sh",
                        "-c",
                        "sleep 300 & printf '%s' $! > descendant.pid; printf '%s' $$ > child.pid; exec sleep 300"
                    ]
                }
            }
        }))
        .await;

    let read_pid = |name: &str| -> u32 {
        let deadline = std::time::Instant::now() + Duration::from_secs(20);
        loop {
            if let Ok(text) = fs::read_to_string(fixture.root.join(name))
                && let Ok(pid) = text.trim().parse::<u32>()
            {
                return pid;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "the {name} pid file never appeared"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    };
    let root = read_pid("child.pid");
    let descendant = read_pid("descendant.pid");

    child.close_stdin();
    let _finished = child.finish(Duration::from_secs(20)).await;

    let gone_deadline = std::time::Instant::now() + Duration::from_secs(5);
    for pid in [root, descendant] {
        loop {
            let alive = unsafe { libc::kill(pid as libc::pid_t, 0) == 0 };
            if !alive {
                break;
            }
            assert!(
                std::time::Instant::now() < gone_deadline,
                "pid {pid} survived the production exit path"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

/// A reservation that publishes after the sweep's two-second deadline must
/// still be signalled and reaped before the process exits. The old sweep
/// drained its snapshot and returned at the deadline, so this child survived.
/// A sentinel proves no unrelated process is signalled.
#[cfg(all(unix, feature = "workspace-io-fault"))]
#[tokio::test]
async fn exit_sweep_signals_a_reservation_that_publishes_after_the_deadline() {
    let fixture = Fixture::new("exit-late-publish");
    let workspace = fixture.root.to_string_lossy().into_owned();
    let park = fixture.parent.join("late.pid");
    let release = fixture.parent.join("release.late");
    let sweep = fixture.parent.join("late.sweep");
    let park_env = park.to_string_lossy().into_owned();
    let release_env = release.to_string_lossy().into_owned();
    let sweep_env = sweep.to_string_lossy().into_owned();
    let mut child = ChildServer::spawn_with_env(
        &[
            "tools",
            "serve",
            "--stdio",
            "--workspace",
            &workspace,
            "--server-lifetime-ms",
            "60000",
            "--process-cleanup-timeout-ms",
            "300",
        ],
        &[
            ("RUSTSCRIPT_AGENT_TEST_SPAWN_PARK_FILE", &park_env),
            ("RUSTSCRIPT_AGENT_TEST_SPAWN_RELEASE_FILE", &release_env),
            ("RUSTSCRIPT_AGENT_TEST_SWEEP_MARKER", &sweep_env),
        ],
    )
    .await;
    child.initialize().await;

    let id = child.next_id;
    child
        .send(json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": {
                "name": "terminal",
                "arguments": {"argv": ["/bin/sh", "-c", "exec sleep 300"]}
            }
        }))
        .await;

    let park_deadline = std::time::Instant::now() + Duration::from_secs(20);
    while !park.exists() {
        assert!(
            std::time::Instant::now() < park_deadline,
            "the worker never reached the post-spawn reservation window"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let pid: u32 = fs::read_to_string(&park)
        .expect("parked pid file")
        .trim()
        .parse()
        .expect("parked pid");

    let mut sentinel = std::process::Command::new("/bin/sleep")
        .arg("300")
        .spawn()
        .expect("sentinel process");

    child.close_stdin();
    let sweep_deadline = std::time::Instant::now() + Duration::from_secs(30);
    while !sweep.exists() {
        assert!(
            std::time::Instant::now() < sweep_deadline,
            "the production exit sweep never started"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    // Release the reservation only after the sweep's soft deadline (2 s), and
    // inside its hard cap.
    tokio::time::sleep(Duration::from_millis(2200)).await;
    fs::write(&release, b"release").expect("release late spawn");
    let finished = child.finish(Duration::from_secs(20)).await;

    let gone_deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        let alive = unsafe { libc::kill(pid as libc::pid_t, 0) == 0 };
        if !alive {
            break;
        }
        assert!(
            std::time::Instant::now() < gone_deadline,
            "a reservation published after the deadline must still be signalled; status={:?} stderr={}",
            finished.status,
            finished.stderr
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        unsafe { libc::kill(sentinel.id() as libc::pid_t, 0) == 0 },
        "an unrelated process must never be signalled"
    );
    let _ = sentinel.kill();
    let _ = sentinel.wait();
    assert!(
        finished.stderr.contains("exit sweep: retained="),
        "the sweep result must be a diagnostic, not only an exit status: {}",
        finished.stderr
    );
}

/// A constructor failure must use the bounded writer that is started before
/// construction: a full, unread stderr pipe must not block the process.
#[cfg(unix)]
#[tokio::test]
async fn constructor_failure_is_bounded_when_stderr_is_stalled() {
    use std::io::Write as _;

    let fixture = Fixture::new("constructor-stalled");
    let missing = fixture.parent.join("missing-workspace");
    let missing = missing.to_string_lossy().into_owned();
    let (read_end, mut write_end) = UnixStream::pair().expect("socketpair");
    write_end
        .set_nonblocking(true)
        .expect("nonblocking stderr end");
    let filler = vec![b'x'; 8192];
    loop {
        match write_end.write(&filler) {
            Ok(0) => break,
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(error) => panic!("fill stderr socket: {error}"),
        }
    }
    write_end
        .set_nonblocking(false)
        .expect("blocking stderr end");
    let child = Command::new(binary())
        .args(["tools", "serve", "--stdio", "--workspace", &missing])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::from(OwnedFd::from(write_end)))
        .kill_on_drop(true)
        .spawn()
        .unwrap_or_else(|error| panic!("spawn {}: {error}", binary()));
    let status = tokio::time::timeout(Duration::from_secs(10), child.wait_with_output())
        .await
        .expect("a constructor refusal must not block on a stalled stderr")
        .expect("wait for tool server");
    assert!(!status.status.success());
    drop(read_end);

    // With a drained stderr, the same failure still carries the stable code.
    let output = Command::new(binary())
        .args(["tools", "serve", "--stdio", "--workspace", &missing])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .await
        .expect("run tool server constructor failure");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("tools_workspace_unresolvable"),
        "the constructor failure must reach stderr: {stderr}"
    );
}

/// The teardown proof must survive diagnostic-queue pressure at the exact
/// moment it is emitted. The pipe is full and unread, and the test floods the
/// queue with TRACE-like lines; the proof's reserved slot is the only reason
/// it still reaches stderr.
#[cfg(all(unix, feature = "workspace-io-fault"))]
#[tokio::test]
async fn the_cleanup_proof_survives_diagnostic_pressure() {
    use std::io::{Read as _, Write as _};

    let fixture = Fixture::new("proof-pressure");
    let workspace = fixture.root.to_string_lossy().into_owned();
    let (read_end, mut write_end) = UnixStream::pair().expect("socketpair");
    write_end
        .set_nonblocking(true)
        .expect("nonblocking stderr end");
    let filler = vec![b'x'; 8192];
    loop {
        match write_end.write(&filler) {
            Ok(0) => break,
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(error) => panic!("fill stderr socket: {error}"),
        }
    }
    write_end
        .set_nonblocking(false)
        .expect("blocking stderr end");
    let mut child = Command::new(binary())
        .args([
            "tools",
            "serve",
            "--stdio",
            "--workspace",
            &workspace,
            "--server-lifetime-ms",
            "60000",
            "--process-cleanup-timeout-ms",
            "300",
        ])
        .env("RUSTSCRIPT_AGENT_TOOLS_TRACE", "1")
        .env("RUSTSCRIPT_AGENT_TEST_DIAGNOSTIC_FLOOD", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::from(OwnedFd::from(write_end)))
        .kill_on_drop(true)
        .spawn()
        .unwrap_or_else(|error| panic!("spawn {}: {error}", binary()));
    let mut stdin = child.stdin.take().expect("child stdin");
    let mut stdout = BufReader::new(child.stdout.take().expect("child stdout"));
    let mut initialize = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "proof-pressure", "version": "1"}
        }
    }))
    .expect("serialize initialize");
    initialize.push(b'\n');
    stdin
        .write_all(&initialize)
        .await
        .expect("write initialize");
    stdin.flush().await.expect("flush initialize");
    let mut response = String::new();
    tokio::time::timeout(Duration::from_secs(90), stdout.read_line(&mut response))
        .await
        .expect("tool server initialized")
        .expect("read initialize response");
    assert!(response.contains("\"result\""), "initialize={response}");

    // The stderr pipe is already full, so the writer thread is blocked and
    // the queue stays at capacity until the reader below starts.
    drop(stdin);
    let reader = tokio::task::spawn_blocking(move || {
        std::thread::sleep(Duration::from_millis(350));
        let mut bytes = Vec::new();
        let _ = (&read_end).read_to_end(&mut bytes);
        bytes
    });
    let status = tokio::time::timeout(Duration::from_secs(20), child.wait())
        .await
        .expect("diagnostic pressure must not extend the teardown bound")
        .expect("wait for tool server");
    assert!(status.success(), "status={status:?}");
    let bytes = reader.await.expect("stderr reader");
    let stderr = String::from_utf8_lossy(&bytes);
    assert!(
        stderr.contains("rustscript-agent tools serve stopped:"),
        "the cleanup proof must use its reserved slot: {stderr}"
    );
    assert!(
        stderr.contains("cleanup="),
        "the cleanup proof must carry the typed cleanup result: {stderr}"
    );
}
/// A bounded abort of a stalled initialize write (here: the server lifetime)
/// is a normal stop, not an initialization failure. The peer never sent a
/// malformed message; the server itself abandoned the blocked writer.
#[cfg(unix)]
#[tokio::test]
async fn lifetime_expiry_during_a_stalled_initialize_write_is_a_normal_stop() {
    use std::io::Write as _;

    let fixture = Fixture::new("init-stall-lifetime");
    let workspace = fixture.root.to_string_lossy().into_owned();
    let (parent_end, mut child_end) = UnixStream::pair().expect("socketpair");
    child_end
        .set_nonblocking(true)
        .expect("nonblocking stdout end");
    let filler = vec![b'x'; 8192];
    loop {
        match child_end.write(&filler) {
            Ok(0) => break,
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(error) => panic!("fill stdout socket: {error}"),
        }
    }
    child_end
        .set_nonblocking(false)
        .expect("blocking stdout end");
    let mut child = Command::new(binary())
        .args([
            "tools",
            "serve",
            "--stdio",
            "--workspace",
            &workspace,
            "--server-lifetime-ms",
            "800",
            "--process-cleanup-timeout-ms",
            "300",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::from(OwnedFd::from(child_end)))
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap_or_else(|error| panic!("spawn {}: {error}", binary()));
    let mut stdin = child.stdin.take().expect("child stdin");
    let mut initialize = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "init-lifetime-test", "version": "1"}
        }
    }))
    .expect("serialize initialize");
    initialize.push(b'\n');
    stdin
        .write_all(&initialize)
        .await
        .expect("write initialize");
    stdin.flush().await.expect("flush initialize");
    // Keep stdin and the unread stdout end open: only the lifetime bound may
    // end this handshake.
    let _stdin = stdin;
    let _parent = parent_end;

    let status = tokio::time::timeout(Duration::from_secs(90), child.wait())
        .await
        .expect("the lifetime bound must end the stalled handshake")
        .expect("wait for tool server");
    assert!(status.success(), "status={status:?}");
    let mut stderr = Vec::new();
    child
        .stderr
        .take()
        .expect("child stderr")
        .read_to_end(&mut stderr)
        .await
        .expect("drain child stderr");
    let stderr = String::from_utf8_lossy(&stderr);
    assert!(
        stderr.contains("quit=lifetime_elapsed"),
        "the abort must map to the recorded lifetime stop: {stderr}"
    );
    assert!(
        !stderr.contains("tools_initialize_failed"),
        "our own bounded abort must not be reported as a protocol rejection: {stderr}"
    );
}

/// The environment-selected readiness marker can be a FIFO with no reader.
/// Writing it must never block the serving path: the reader pump still starts,
/// an EOF still stops the server, and the process reaches its bounded exit.
#[cfg(unix)]
#[tokio::test]
async fn a_reader_less_readiness_fifo_does_not_block_the_bounded_exit() {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt as _;

    let fixture = Fixture::new("ready-fifo");
    let workspace = fixture.root.to_string_lossy().into_owned();
    let ready = fixture.parent.join("ready.fifo");
    let ready_c = CString::new(ready.as_os_str().as_bytes()).expect("fifo path");
    // SAFETY: a NUL-terminated path and a literal mode; no memory is shared.
    let created = unsafe { libc::mkfifo(ready_c.as_ptr(), 0o600) };
    assert_eq!(
        created,
        0,
        "mkfifo {}: {}",
        ready.display(),
        std::io::Error::last_os_error()
    );

    let mut child = Command::new(binary())
        .args([
            "tools",
            "serve",
            "--stdio",
            "--workspace",
            &workspace,
            "--server-lifetime-ms",
            "60000",
            "--process-cleanup-timeout-ms",
            "300",
        ])
        .env("RUSTSCRIPT_AGENT_TEST_READY_MARKER", "1")
        .env("RUSTSCRIPT_AGENT_TEST_READY_FILE", &ready)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap_or_else(|error| panic!("spawn {}: {error}", binary()));
    let stdin = child.stdin.take().expect("child stdin");
    let stderr = child.stderr.take().expect("child stderr");
    let mut lines = BufReader::new(stderr).lines();

    // Readiness is announced on stderr immediately before the FIFO write, so
    // seeing it proves the serving future reached the hook without entering
    // the protocol.
    let ready_seen = tokio::time::timeout(Duration::from_secs(90), async {
        while let Ok(Some(line)) = lines.next_line().await {
            if line.contains("serve ready") {
                return true;
            }
        }
        false
    })
    .await
    .expect("readiness diagnostic must arrive");
    assert!(ready_seen, "the server never announced readiness");

    let triggered = std::time::Instant::now();
    drop(stdin);
    let status = tokio::time::timeout(Duration::from_secs(10), child.wait())
        .await
        .expect("a reader-less readiness FIFO must not extend the bounded exit")
        .expect("wait for tool server");
    assert!(
        triggered.elapsed() <= Duration::from_secs(10),
        "bounded exit took {:?}",
        triggered.elapsed()
    );
    assert!(status.success(), "status={status:?}");
}

/// Kills a fixture process (and its process group) if a test fails before it
/// has proven the process gone.
#[cfg(all(target_os = "linux", feature = "workspace-io-fault"))]
struct ParkedChildGuard {
    pid: Option<u32>,
}

#[cfg(all(target_os = "linux", feature = "workspace-io-fault"))]
impl ParkedChildGuard {
    fn new(pid: u32) -> Self {
        Self { pid: Some(pid) }
    }

    fn disarm(&mut self) {
        self.pid = None;
    }
}

#[cfg(all(target_os = "linux", feature = "workspace-io-fault"))]
impl Drop for ParkedChildGuard {
    fn drop(&mut self) {
        if let Some(pid) = self.pid {
            let pid = pid as libc::pid_t;
            unsafe {
                let _ = libc::kill(-pid, libc::SIGKILL);
                let _ = libc::kill(pid, libc::SIGKILL);
            }
        }
    }
}

#[cfg(all(target_os = "linux", feature = "workspace-io-fault"))]
fn linux_process_state(pid: u32) -> Option<String> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // The state is the first field after the parenthesized command name.
    let close = stat.rfind(')')?;
    stat[close + 1..]
        .split_whitespace()
        .next()
        .map(str::to_string)
}

#[cfg(all(target_os = "linux", feature = "workspace-io-fault"))]
fn linux_cmdline(pid: u32) -> String {
    let raw = fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
    raw.split(|byte| *byte == 0)
        .filter(|part| !part.is_empty())
        .map(|part| String::from_utf8_lossy(part).into_owned())
        .collect::<Vec<_>>()
        .join(" ")
}

/// Waits for a file written by a spawn hook and returns the pid it names.
#[cfg(all(target_os = "linux", feature = "workspace-io-fault"))]
async fn wait_for_pid_file(
    path: &std::path::Path,
    deadline: std::time::Instant,
    what: &str,
) -> u32 {
    while !path.exists() {
        assert!(
            std::time::Instant::now() < deadline,
            "{what} never appeared"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    fs::read_to_string(path)
        .unwrap_or_else(|error| panic!("read {what}: {error}"))
        .trim()
        .parse()
        .unwrap_or_else(|error| panic!("parse {what} pid: {error}"))
}

/// Waits for a file while allowing a running worker to make progress.
#[cfg(all(target_os = "linux", feature = "workspace-io-fault"))]
async fn await_file(path: &std::path::Path, deadline: std::time::Instant, what: &str) {
    while !path.exists() {
        assert!(
            std::time::Instant::now() < deadline,
            "{what} never appeared"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Waits, bounded, for a sweep-owned fixture to become an unreaped zombie.
///
/// SIGKILL delivery is asynchronous: the park file proves the sweep reached
/// its reap attempt, not that the kernel already applied the signal. The
/// ownership requirement is unchanged - the child must still exist and be
/// unreaped when the worker resumes.
#[cfg(all(target_os = "linux", feature = "workspace-io-fault"))]
async fn await_unreaped_zombie(pid: u32, deadline: std::time::Instant, what: &str) {
    while linux_process_state(pid).as_deref() != Some("Z") {
        assert!(
            std::time::Instant::now() < deadline,
            "{what}: pid={pid} state={:?}",
            linux_process_state(pid)
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// Waits for the worker's failed-release decision marker for `pid` while
/// requiring that the sweep-owned process still exists.
///
/// The sweep is parked before its reap, so a worker that signals or reaps the
/// transferred child removes the process before the marker can appear. That is
/// the observable ownership difference; no PID reuse is required.
#[cfg(all(target_os = "linux", feature = "workspace-io-fault"))]
async fn await_swept_failure_marker(
    marker: &std::path::Path,
    pid: u32,
    deadline: std::time::Instant,
    context: &str,
) -> String {
    let prefix = format!("{pid} ");
    while std::time::Instant::now() < deadline {
        if let Ok(text) = fs::read_to_string(marker)
            && let Some(line) = text.lines().find(|line| line.starts_with(&prefix))
        {
            return line.to_string();
        }
        let state = linux_process_state(pid);
        assert!(
            state.is_some(),
            "the worker reaped a child that the exit sweep already owned: \
             pid={pid} context={context}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!(
        "the worker never recorded its failed-release decision: marker={marker:?} \
         marker_text={:?} state={:?} context={context}",
        fs::read_to_string(marker).ok(),
        linux_process_state(pid)
    );
}

/// The production hard-exit path must never leave a child that the exit sweep
/// cannot name.
///
/// The worker is parked between the successful OS spawn and the recording of
/// its pid: the sweep cannot name this child, and the CLI then exits. The
/// direct child must be a gate that has executed no tool code and that exits
/// when its parent-bound control channel reaches EOF. The command's marker
/// file must therefore never appear, and the recorded pid must disappear
/// without the test releasing the parked worker.
#[cfg(all(target_os = "linux", feature = "workspace-io-fault"))]
#[tokio::test]
async fn exit_with_an_unrecorded_spawn_runs_no_tool_code_and_leaves_no_child() {
    let fixture = Fixture::new("exit-unrecorded-spawn");
    let workspace = fixture.root.to_string_lossy().into_owned();
    let park = fixture.parent.join("before-record.pid");
    let release = fixture.parent.join("never-release.park");
    let marker = fixture.parent.join("tool-ran.marker");
    let sweep = fixture.parent.join("sweep.started");
    let park_env = park.to_string_lossy().into_owned();
    let release_env = release.to_string_lossy().into_owned();
    let marker_env = marker.to_string_lossy().into_owned();
    let sweep_env = sweep.to_string_lossy().into_owned();
    let command = format!("printf ran > '{marker_env}'; exec sleep 300");

    let mut child = ChildServer::spawn_with_env(
        &[
            "tools",
            "serve",
            "--stdio",
            "--workspace",
            &workspace,
            "--server-lifetime-ms",
            "60000",
            "--process-cleanup-timeout-ms",
            "300",
        ],
        &[
            (
                "RUSTSCRIPT_AGENT_TEST_SPAWN_BEFORE_RECORD_PARK_FILE",
                &park_env,
            ),
            (
                "RUSTSCRIPT_AGENT_TEST_SPAWN_BEFORE_RECORD_RELEASE_FILE",
                &release_env,
            ),
            ("RUSTSCRIPT_AGENT_TEST_SWEEP_MARKER", &sweep_env),
        ],
    )
    .await;

    // Startup readiness has its own budget: construction compiles the bundled
    // dispatch program in a debug build.
    let ready = tokio::time::timeout(Duration::from_secs(90), child.initialize()).await;
    assert!(ready.is_ok(), "the tool server never became ready");

    let id = child.next_id;
    child
        .send(json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": {
                "name": "terminal",
                "arguments": {"argv": ["/bin/sh", "-c", command]}
            }
        }))
        .await;

    let park_deadline = std::time::Instant::now() + Duration::from_secs(30);
    while !park.exists() {
        assert!(
            std::time::Instant::now() < park_deadline,
            "the worker never reached the spawn-before-record window"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let pid: u32 = fs::read_to_string(&park)
        .expect("parked pid file")
        .trim()
        .parse()
        .expect("parked pid");
    let mut guard = ParkedChildGuard::new(pid);
    // Exact child identity and liveness: the parked pid must be a live process
    // whose command line is readable before EOF. The production invariant
    // needs the direct child to be the pre-exec gate here, not the tool and
    // not a process that is already racing to exit.
    let identity_deadline = std::time::Instant::now() + Duration::from_secs(10);
    let mut parked_cmdline = String::new();
    let mut parked_state = None;
    while std::time::Instant::now() < identity_deadline {
        parked_cmdline = linux_cmdline(pid);
        parked_state = linux_process_state(pid);
        if !parked_cmdline.is_empty() && parked_state.as_deref() != Some("Z") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(
        !parked_cmdline.is_empty() && parked_state.as_deref() != Some("Z"),
        "the parked pid {pid} must name a live direct child: state={parked_state:?} \
         cmdline={parked_cmdline:?}"
    );
    assert!(
        parked_cmdline.contains("--rustscript-agent-exec-gate-v1"),
        "the direct child at the pre-record boundary must be the pre-exec gate, \
         not the tool: pid={pid} cmdline={parked_cmdline:?}"
    );
    // A gate that exits immediately would also make the later disappearance
    // assertions pass, so prove it is parked rather than racing out.
    tokio::time::sleep(Duration::from_millis(200)).await;
    let still_parked = linux_process_state(pid);
    assert!(
        still_parked.as_deref() != Some("Z") && still_parked.is_some(),
        "the pre-exec gate must stay parked until the worker records its pid: \
         pid={pid} state={still_parked:?}"
    );

    // Post-EOF teardown has its own budget, separate from startup.
    let eof = std::time::Instant::now();
    child.close_stdin();
    let finished = child.finish(Duration::from_secs(30)).await;
    let after_eof = eof.elapsed();
    assert!(
        after_eof <= Duration::from_secs(20),
        "the CLI exit must stay inside the bounded teardown: {after_eof:?}"
    );

    // The tool must not have executed before the gate was released, and no
    // owned process may survive the CLI exit.
    let gone_deadline = std::time::Instant::now() + Duration::from_secs(5);
    let mut last_state = linux_process_state(pid);
    while last_state.is_some() {
        assert!(
            std::time::Instant::now() < gone_deadline,
            "an unregistered direct child must not survive the CLI exit: \
             pid={pid} state={last_state:?} cmdline={parked_cmdline:?} \
             marker={} sweep={} status={:?} stderr={}",
            marker.exists(),
            sweep.exists(),
            finished.status,
            finished.stderr
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
        last_state = linux_process_state(pid);
    }
    guard.disarm();
    assert!(
        !marker.exists(),
        "the tool must not run before its pid ownership is enrolled: pid={pid} \
         cmdline={parked_cmdline:?}"
    );
    // The production sweep is still part of this run's proof.
    assert!(
        sweep.exists() || finished.stderr.contains("cleanup="),
        "the packaged exit path must still produce its teardown proof: \
         status={:?} stderr={}",
        finished.status,
        finished.stderr
    );
}

/// A confirmed exec errno stays a typed spawn failure with no tool effect even
/// after the exit sweep owns the exact reservation.
///
/// The worker is parked after the release byte was written, so the sweep can
/// drain and signal the gate before the worker reads the errno. The sweep is
/// parked before its own reap: the worker must not reap the transferred child.
#[cfg(all(target_os = "linux", feature = "workspace-io-fault"))]
#[tokio::test]
async fn confirmed_exec_failure_stays_typed_when_the_sweep_owns_the_reservation() {
    let fixture = Fixture::new("swept-exec-error");
    let workspace = fixture.root.to_string_lossy().into_owned();
    let after_release = fixture.parent.join("after-release.pid");
    let worker_release = fixture.parent.join("after-release.release");
    let sweep_park = fixture.parent.join("sweep-reap.park");
    let sweep_release = fixture.parent.join("sweep-reap.release");
    let sweep_marker = fixture.parent.join("sweep.started");
    let failure_marker = fixture.parent.join("failure.marker");
    let missing = fixture.parent.join("missing-tool");
    let missing = missing.to_string_lossy().into_owned();

    let mut child = ChildServer::spawn_with_env(
        &[
            "tools",
            "serve",
            "--stdio",
            "--workspace",
            &workspace,
            "--server-lifetime-ms",
            "60000",
            "--process-cleanup-timeout-ms",
            "300",
        ],
        &[
            (
                "RUSTSCRIPT_AGENT_TEST_GATE_AFTER_RELEASE_PARK_FILE",
                after_release.to_str().expect("utf-8 path"),
            ),
            (
                "RUSTSCRIPT_AGENT_TEST_GATE_AFTER_RELEASE_RELEASE_FILE",
                worker_release.to_str().expect("utf-8 path"),
            ),
            (
                "RUSTSCRIPT_AGENT_TEST_SWEEP_REAP_PARK_FILE",
                sweep_park.to_str().expect("utf-8 path"),
            ),
            (
                "RUSTSCRIPT_AGENT_TEST_SWEEP_REAP_RELEASE_FILE",
                sweep_release.to_str().expect("utf-8 path"),
            ),
            (
                "RUSTSCRIPT_AGENT_TEST_GATE_RELEASE_FAILURE_MARKER",
                failure_marker.to_str().expect("utf-8 path"),
            ),
            (
                "RUSTSCRIPT_AGENT_TEST_SWEEP_MARKER",
                sweep_marker.to_str().expect("utf-8 path"),
            ),
        ],
    )
    .await;

    let ready = tokio::time::timeout(Duration::from_secs(90), child.initialize()).await;
    assert!(ready.is_ok(), "the tool server never became ready");

    let id = child.next_id;
    child
        .send(json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": {
                "name": "terminal",
                "arguments": {"argv": [missing]}
            }
        }))
        .await;

    let pid = wait_for_pid_file(
        &after_release,
        std::time::Instant::now() + Duration::from_secs(30),
        "post-release park",
    )
    .await;

    // Post-EOF teardown has its own budget, separate from startup.
    let eof = std::time::Instant::now();
    child.close_stdin();
    await_file(
        &sweep_park,
        std::time::Instant::now() + Duration::from_secs(10),
        "sweep reap park",
    )
    .await;
    assert_eq!(
        linux_process_state(pid).as_deref(),
        Some("Z"),
        "the sweep must own an unreaped gate before the worker resumes: pid={pid}"
    );

    fs::write(&worker_release, b"release").expect("release the parked gate worker");
    let line = await_swept_failure_marker(
        &failure_marker,
        pid,
        std::time::Instant::now() + Duration::from_secs(10),
        "confirmed exec errno",
    )
    .await;
    assert_eq!(
        line,
        format!("{pid} exec_failed swept effect=0"),
        "a confirmed exec errno must keep the typed spawn failure and no tool effect"
    );
    assert_eq!(
        linux_process_state(pid).as_deref(),
        Some("Z"),
        "the worker must not reap a child the sweep already owns: pid={pid}"
    );

    fs::write(&sweep_release, b"release").expect("release the parked sweep");
    let finished = child.finish(Duration::from_secs(30)).await;
    assert!(
        eof.elapsed() <= Duration::from_secs(25),
        "the CLI exit must stay inside the bounded teardown: {:?}",
        eof.elapsed()
    );
    assert!(
        sweep_marker.exists() || finished.stderr.contains("cleanup="),
        "the packaged exit path must still produce its teardown proof: \
         status={:?} stderr={}",
        finished.status,
        finished.stderr
    );
}

/// An ambiguous post-release confirmation keeps the tool effect after the exit
/// sweep owns the exact reservation, and the worker must not reap the swept
/// child.
#[cfg(all(target_os = "linux", feature = "workspace-io-fault"))]
#[tokio::test]
async fn ambiguous_release_keeps_the_effect_when_the_sweep_owns_the_reservation() {
    let fixture = Fixture::new("swept-ambiguous");
    let workspace = fixture.root.to_string_lossy().into_owned();
    let after_release = fixture.parent.join("after-release.pid");
    let worker_release = fixture.parent.join("after-release.release");
    let sweep_park = fixture.parent.join("sweep-reap.park");
    let sweep_release = fixture.parent.join("sweep-reap.release");
    let sweep_marker = fixture.parent.join("sweep.started");
    let failure_marker = fixture.parent.join("failure.marker");
    let tool_marker = fixture.parent.join("tool-ran.marker");
    let command = format!(
        "printf ran > '{}'; exec sleep 300",
        tool_marker.to_string_lossy()
    );

    let mut child = ChildServer::spawn_with_env(
        &[
            "tools",
            "serve",
            "--stdio",
            "--workspace",
            &workspace,
            "--server-lifetime-ms",
            "60000",
            "--process-cleanup-timeout-ms",
            "300",
        ],
        &[
            (
                "RUSTSCRIPT_AGENT_TEST_GATE_AFTER_RELEASE_PARK_FILE",
                after_release.to_str().expect("utf-8 path"),
            ),
            (
                "RUSTSCRIPT_AGENT_TEST_GATE_AFTER_RELEASE_RELEASE_FILE",
                worker_release.to_str().expect("utf-8 path"),
            ),
            ("RUSTSCRIPT_AGENT_TEST_GATE_FORCE_AMBIGUOUS", "1"),
            (
                "RUSTSCRIPT_AGENT_TEST_SWEEP_REAP_PARK_FILE",
                sweep_park.to_str().expect("utf-8 path"),
            ),
            (
                "RUSTSCRIPT_AGENT_TEST_SWEEP_REAP_RELEASE_FILE",
                sweep_release.to_str().expect("utf-8 path"),
            ),
            (
                "RUSTSCRIPT_AGENT_TEST_GATE_RELEASE_FAILURE_MARKER",
                failure_marker.to_str().expect("utf-8 path"),
            ),
            (
                "RUSTSCRIPT_AGENT_TEST_SWEEP_MARKER",
                sweep_marker.to_str().expect("utf-8 path"),
            ),
        ],
    )
    .await;

    let ready = tokio::time::timeout(Duration::from_secs(90), child.initialize()).await;
    assert!(ready.is_ok(), "the tool server never became ready");

    let id = child.next_id;
    child
        .send(json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": {
                "name": "terminal",
                "arguments": {"argv": ["/bin/sh", "-c", command]}
            }
        }))
        .await;

    let pid = wait_for_pid_file(
        &after_release,
        std::time::Instant::now() + Duration::from_secs(30),
        "post-release park",
    )
    .await;
    await_file(
        &tool_marker,
        std::time::Instant::now() + Duration::from_secs(10),
        "released tool marker",
    )
    .await;

    child.close_stdin();
    await_file(
        &sweep_park,
        std::time::Instant::now() + Duration::from_secs(10),
        "sweep reap park",
    )
    .await;
    await_unreaped_zombie(
        pid,
        std::time::Instant::now() + Duration::from_secs(5),
        "the sweep must own an unreaped tool process before the worker resumes",
    )
    .await;

    fs::write(&worker_release, b"release").expect("release the parked gate worker");
    let line = await_swept_failure_marker(
        &failure_marker,
        pid,
        std::time::Instant::now() + Duration::from_secs(10),
        "ambiguous release",
    )
    .await;
    assert_eq!(
        line,
        format!("{pid} ambiguous swept effect=1"),
        "a release that may have reached the tool must keep its ledger effect"
    );
    assert!(
        tool_marker.exists(),
        "the released tool must have executed before the sweep killed it"
    );

    fs::write(&sweep_release, b"release").expect("release the parked sweep");
    let finished = child.finish(Duration::from_secs(30)).await;
    assert!(
        sweep_marker.exists() || finished.stderr.contains("cleanup="),
        "the packaged exit path must still produce its teardown proof: \
         status={:?} stderr={}",
        finished.status,
        finished.stderr
    );
}

/// A release that is known never to have been delivered records no tool effect
/// even after the sweep owns the exact reservation.
///
/// The gate is still parked before release when EOF lands, so the sweep kills
/// it. The worker's later write fails; the sweep is parked before its reap, so
/// a worker that reaps the transferred child removes the process observably.
#[cfg(all(target_os = "linux", feature = "workspace-io-fault"))]
#[tokio::test]
async fn undelivered_release_records_no_effect_and_does_not_reap_the_swept_child() {
    let fixture = Fixture::new("swept-undelivered");
    let workspace = fixture.root.to_string_lossy().into_owned();
    let before_release = fixture.parent.join("before-release.pid");
    let worker_release = fixture.parent.join("before-release.release");
    let sweep_park = fixture.parent.join("sweep-reap.park");
    let sweep_release = fixture.parent.join("sweep-reap.release");
    let sweep_marker = fixture.parent.join("sweep.started");
    let failure_marker = fixture.parent.join("failure.marker");
    let tool_marker = fixture.parent.join("tool-ran.marker");
    let command = format!(
        "printf ran > '{}'; exec sleep 300",
        tool_marker.to_string_lossy()
    );

    let mut child = ChildServer::spawn_with_env(
        &[
            "tools",
            "serve",
            "--stdio",
            "--workspace",
            &workspace,
            "--server-lifetime-ms",
            "60000",
            "--process-cleanup-timeout-ms",
            "300",
        ],
        &[
            (
                "RUSTSCRIPT_AGENT_TEST_SPAWN_BEFORE_RELEASE_PARK_FILE",
                before_release.to_str().expect("utf-8 path"),
            ),
            (
                "RUSTSCRIPT_AGENT_TEST_SPAWN_BEFORE_RELEASE_RELEASE_FILE",
                worker_release.to_str().expect("utf-8 path"),
            ),
            (
                "RUSTSCRIPT_AGENT_TEST_SWEEP_REAP_PARK_FILE",
                sweep_park.to_str().expect("utf-8 path"),
            ),
            (
                "RUSTSCRIPT_AGENT_TEST_SWEEP_REAP_RELEASE_FILE",
                sweep_release.to_str().expect("utf-8 path"),
            ),
            (
                "RUSTSCRIPT_AGENT_TEST_GATE_RELEASE_FAILURE_MARKER",
                failure_marker.to_str().expect("utf-8 path"),
            ),
            (
                "RUSTSCRIPT_AGENT_TEST_SWEEP_MARKER",
                sweep_marker.to_str().expect("utf-8 path"),
            ),
        ],
    )
    .await;

    let ready = tokio::time::timeout(Duration::from_secs(90), child.initialize()).await;
    assert!(ready.is_ok(), "the tool server never became ready");

    let id = child.next_id;
    child
        .send(json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": {
                "name": "terminal",
                "arguments": {"argv": ["/bin/sh", "-c", command]}
            }
        }))
        .await;

    let pid = wait_for_pid_file(
        &before_release,
        std::time::Instant::now() + Duration::from_secs(30),
        "pre-release park",
    )
    .await;
    let cmdline = linux_cmdline(pid);
    assert!(
        cmdline.contains("--rustscript-agent-exec-gate-v1"),
        "the parked direct child must still be the pre-exec gate: pid={pid} cmdline={cmdline:?}"
    );

    child.close_stdin();
    await_file(
        &sweep_park,
        std::time::Instant::now() + Duration::from_secs(10),
        "sweep reap park",
    )
    .await;
    await_unreaped_zombie(
        pid,
        std::time::Instant::now() + Duration::from_secs(5),
        "the sweep must own an unreaped gate before the worker resumes",
    )
    .await;
    assert!(
        !tool_marker.exists(),
        "the undelivered release must never run tool code"
    );

    fs::write(&worker_release, b"release").expect("release the parked gate worker");
    let line = await_swept_failure_marker(
        &failure_marker,
        pid,
        std::time::Instant::now() + Duration::from_secs(10),
        "undelivered release",
    )
    .await;
    assert_eq!(
        line,
        format!("{pid} not_released swept effect=0"),
        "a release that was never delivered must record no tool effect"
    );
    assert!(
        !tool_marker.exists(),
        "the undelivered release must still never run tool code"
    );
    assert_eq!(
        linux_process_state(pid).as_deref(),
        Some("Z"),
        "the worker must not reap a child the sweep already owns: pid={pid}"
    );

    fs::write(&sweep_release, b"release").expect("release the parked sweep");
    let finished = child.finish(Duration::from_secs(30)).await;
    assert!(
        sweep_marker.exists() || finished.stderr.contains("cleanup="),
        "the packaged exit path must still produce its teardown proof: \
         status={:?} stderr={}",
        finished.status,
        finished.stderr
    );
}

/// The inverse ownership ordering for the gate-failure worker.
///
/// The worker first observes that it still owns the recorded reservation, then
/// parks before the atomic decision. The packaged EOF sweep claims the exact
/// record and parks before its own reap, so the child is an unreaped zombie
/// owned by the sweep. When the worker resumes it must revalidate the
/// tombstone and perform no numeric group signal and no reap; the sweep alone
/// owns the still-unreaped child and its disappearance.
#[cfg(all(target_os = "linux", feature = "workspace-io-fault"))]
#[tokio::test]
async fn worker_that_observed_eligibility_does_not_touch_a_swept_child() {
    let fixture = Fixture::new("worker-inverse");
    let workspace = fixture.root.to_string_lossy().into_owned();
    let eligibility_park = fixture.parent.join("eligibility.pid");
    let eligibility_release = fixture.parent.join("eligibility.release");
    let sweep_park = fixture.parent.join("sweep-reap.park");
    let sweep_release = fixture.parent.join("sweep-reap.release");
    let sweep_marker = fixture.parent.join("sweep.started");
    let failure_marker = fixture.parent.join("failure.marker");
    let missing = fixture.parent.join("missing-tool");
    let missing = missing.to_string_lossy().into_owned();

    let mut child = ChildServer::spawn_with_env(
        &[
            "tools",
            "serve",
            "--stdio",
            "--workspace",
            &workspace,
            "--server-lifetime-ms",
            "60000",
            "--process-cleanup-timeout-ms",
            "300",
        ],
        &[
            (
                "RUSTSCRIPT_AGENT_TEST_OWNED_CLEANUP_PARK_FILE",
                eligibility_park.to_str().expect("utf-8 path"),
            ),
            (
                "RUSTSCRIPT_AGENT_TEST_OWNED_CLEANUP_RELEASE_FILE",
                eligibility_release.to_str().expect("utf-8 path"),
            ),
            (
                "RUSTSCRIPT_AGENT_TEST_SWEEP_REAP_PARK_FILE",
                sweep_park.to_str().expect("utf-8 path"),
            ),
            (
                "RUSTSCRIPT_AGENT_TEST_SWEEP_REAP_RELEASE_FILE",
                sweep_release.to_str().expect("utf-8 path"),
            ),
            (
                "RUSTSCRIPT_AGENT_TEST_GATE_RELEASE_FAILURE_MARKER",
                failure_marker.to_str().expect("utf-8 path"),
            ),
            (
                "RUSTSCRIPT_AGENT_TEST_SWEEP_MARKER",
                sweep_marker.to_str().expect("utf-8 path"),
            ),
        ],
    )
    .await;

    let ready = tokio::time::timeout(Duration::from_secs(90), child.initialize()).await;
    assert!(ready.is_ok(), "the tool server never became ready");

    let id = child.next_id;
    child
        .send(json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": {
                "name": "terminal",
                "arguments": {"argv": [missing]}
            }
        }))
        .await;

    let pid = wait_for_pid_file(
        &eligibility_park,
        std::time::Instant::now() + Duration::from_secs(30),
        "worker eligibility park",
    )
    .await;
    let mut guard = ParkedChildGuard::new(pid);
    // The confirmed exec errno already exited the gate; the worker is parked
    // after eligibility, so the child is an unreaped zombie.
    let zombie_deadline = std::time::Instant::now() + Duration::from_secs(10);
    while linux_process_state(pid).as_deref() != Some("Z") {
        assert!(
            std::time::Instant::now() < zombie_deadline,
            "the failed exec gate must exit while the worker is parked: \
             pid={pid} state={:?}",
            linux_process_state(pid)
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Post-EOF teardown has its own budget, separate from startup.
    let eof = std::time::Instant::now();
    child.close_stdin();
    await_file(
        &sweep_park,
        std::time::Instant::now() + Duration::from_secs(10),
        "sweep reap park",
    )
    .await;
    assert_eq!(
        linux_process_state(pid).as_deref(),
        Some("Z"),
        "the sweep must own an unreaped child before the worker resumes: pid={pid}"
    );

    fs::write(&eligibility_release, b"release").expect("release the parked worker");
    let line = await_swept_failure_marker(
        &failure_marker,
        pid,
        std::time::Instant::now() + Duration::from_secs(10),
        "worker eligibility-before-claim",
    )
    .await;
    assert_eq!(
        line,
        format!("{pid} exec_failed swept effect=0"),
        "a worker that lost the record before its atomic attempt must transfer it, not reap it"
    );
    assert_eq!(
        linux_process_state(pid).as_deref(),
        Some("Z"),
        "the worker must not signal or reap a child the sweep already owns: pid={pid}"
    );

    fs::write(&sweep_release, b"release").expect("release the parked sweep");
    let finished = child.finish(Duration::from_secs(30)).await;
    assert!(
        eof.elapsed() <= Duration::from_secs(25),
        "the CLI exit must stay inside the bounded teardown: {:?}",
        eof.elapsed()
    );
    let gone_deadline = std::time::Instant::now() + Duration::from_secs(5);
    while linux_process_state(pid).is_some() {
        assert!(
            std::time::Instant::now() < gone_deadline,
            "the sweep alone must reap the exact child it owned: pid={pid}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    guard.disarm();
    assert!(
        sweep_marker.exists() || finished.stderr.contains("cleanup="),
        "the packaged exit path must still produce its teardown proof: \
         status={:?} stderr={}",
        finished.status,
        finished.stderr
    );
}

/// A live gate failure is reaped by its own worker before the answer.
///
/// The worker reaches eligibility and wins the atomic attempt while the record
/// is still `Recorded`. It must signal and reap the exact gate, retire the
/// record in the same critical section, and return the typed spawn failure
/// without any exit sweep. The workspace is still serving (stdin is open), so
/// the child cannot disappear through the packaged teardown path.
#[cfg(all(target_os = "linux", feature = "workspace-io-fault"))]
#[tokio::test]
async fn confirmed_exec_failure_reaps_its_own_gate_without_a_sweep() {
    let fixture = Fixture::new("own-gate");
    let workspace = fixture.root.to_string_lossy().into_owned();
    let eligibility_park = fixture.parent.join("eligibility.pid");
    let eligibility_release = fixture.parent.join("eligibility.release");
    let failure_marker = fixture.parent.join("failure.marker");
    let missing = fixture.parent.join("missing-tool");
    let missing = missing.to_string_lossy().into_owned();

    let mut child = ChildServer::spawn_with_env(
        &[
            "tools",
            "serve",
            "--stdio",
            "--workspace",
            &workspace,
            "--server-lifetime-ms",
            "60000",
            "--process-cleanup-timeout-ms",
            "300",
        ],
        &[
            (
                "RUSTSCRIPT_AGENT_TEST_OWNED_CLEANUP_PARK_FILE",
                eligibility_park.to_str().expect("utf-8 path"),
            ),
            (
                "RUSTSCRIPT_AGENT_TEST_OWNED_CLEANUP_RELEASE_FILE",
                eligibility_release.to_str().expect("utf-8 path"),
            ),
            (
                "RUSTSCRIPT_AGENT_TEST_GATE_RELEASE_FAILURE_MARKER",
                failure_marker.to_str().expect("utf-8 path"),
            ),
        ],
    )
    .await;

    let ready = tokio::time::timeout(Duration::from_secs(90), child.initialize()).await;
    assert!(ready.is_ok(), "the tool server never became ready");

    let id = child.next_id;
    child
        .send(json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": {
                "name": "terminal",
                "arguments": {"argv": [missing]}
            }
        }))
        .await;

    let pid = wait_for_pid_file(
        &eligibility_park,
        std::time::Instant::now() + Duration::from_secs(30),
        "worker eligibility park",
    )
    .await;
    let mut guard = ParkedChildGuard::new(pid);
    let zombie_deadline = std::time::Instant::now() + Duration::from_secs(10);
    while linux_process_state(pid).as_deref() != Some("Z") {
        assert!(
            std::time::Instant::now() < zombie_deadline,
            "the failed exec gate must exit while the worker is parked: \
             pid={pid} state={:?}",
            linux_process_state(pid)
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    fs::write(&eligibility_release, b"release").expect("release the parked worker");
    let prefix = format!("{pid} ");
    let marker_deadline = std::time::Instant::now() + Duration::from_secs(10);
    let line = loop {
        if let Ok(text) = fs::read_to_string(&failure_marker)
            && let Some(line) = text.lines().find(|line| line.starts_with(&prefix))
        {
            break line.to_string();
        }
        assert!(
            std::time::Instant::now() < marker_deadline,
            "the worker never recorded its own cleanup decision: marker={:?}",
            fs::read_to_string(&failure_marker).ok()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    assert_eq!(
        line,
        format!("{pid} exec_failed reaped effect=0"),
        "the owning worker must reap its own gate and keep the typed failure"
    );
    let gone_deadline = std::time::Instant::now() + Duration::from_secs(5);
    while linux_process_state(pid).is_some() {
        assert!(
            std::time::Instant::now() < gone_deadline,
            "the owning worker must reap the exact gate it proved gone: pid={pid}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    guard.disarm();

    // The server is still serving; stdin was never closed for this call.
    child.close_stdin();
    let _finished = child.finish(Duration::from_secs(30)).await;
}
