//! Packaged `rustscript-agent acp proxy` transport contract.
//!
//! Every test drives the real binary over its real standard streams against a
//! deterministic local fake ACP v1 harness. No model, provider, credential, or
//! network path is exercised: the fake harness answers with fixed replies.
//!
//! The fixture source lives in `tests/fixtures/acp/fake_agent.rs` and is
//! compiled once by this test binary with `rustc`, using the `serde_json`
//! rlib cargo already built for this test profile. That keeps the test at the
//! packaged process boundary without adding a second shipped binary target.

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{ExitStatus, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::task::JoinHandle;

#[path = "fixtures/acp/build.rs"]
mod fixture_build;

const READY_BOUND: Duration = Duration::from_secs(30);
/// Independent outer watchdog for every test that waits for the proxy process.
/// This is not the proxy's shutdown budget: assertions below use the shorter,
/// explicit shutdown bound instead.
const EXIT_WATCHDOG: Duration = Duration::from_secs(20);
/// The proxy's absolute shutdown budget (`SHUTDOWN_BUDGET` in the proxy).
const SHUTDOWN_HARD_BOUND: Duration = Duration::from_secs(5);
/// Measured allowance for process exit and scheduler wakeup after the proxy
/// drops its drivers at the hard bound. It is not a second grace window.
const SHUTDOWN_SCHEDULING_ALLOWANCE: Duration = Duration::from_millis(500);
const CLEANUP_BOUND: Duration = Duration::from_secs(5);
static NEXT_TEST: AtomicU64 = AtomicU64::new(0);

fn binary() -> &'static str {
    env!("CARGO_BIN_EXE_rustscript-agent")
}

fn assigned_tmp_root() -> PathBuf {
    std::env::var_os("RUSTSCRIPT_AGENT_TEST_TMP")
        .or_else(|| std::env::var_os("RUSTSCRIPT_AGENT_TEST_TMPDIR"))
        .or_else(|| std::env::var_os("TMPDIR"))
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
}

struct TestRoot {
    path: PathBuf,
}

impl TestRoot {
    fn new(label: &str) -> Self {
        let sequence = NEXT_TEST.fetch_add(1, Ordering::Relaxed);
        let path = assigned_tmp_root().join(format!(
            "acp-proxy-{label}-{}-{sequence}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("create isolated ACP proxy test root");
        Self { path }
    }

    fn record_path(&self) -> PathBuf {
        self.path.join("events.jsonl")
    }
}

impl Drop for TestRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Compile the fake ACP harness once for this test binary.
fn fixture_binary() -> &'static Path {
    static FIXTURE: OnceLock<PathBuf> = OnceLock::new();
    FIXTURE
        .get_or_init(|| {
            let output_root = assigned_tmp_root().join(format!(
                "acp-fake-harness-{}-{}",
                std::process::id(),
                NEXT_TEST.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(&output_root).expect("create fixture build directory");
            let binary = output_root.join("fake_agent");

            fixture_build::compile_fake_agent(&binary);
            binary
        })
        .as_path()
}

fn initialize_params() -> Value {
    json!({
        "protocolVersion": 1,
        "clientInfo": {
            "name": "fixture-client",
            "title": "Fixture Client",
            "version": "9.9.9"
        },
        "clientCapabilities": {
            "fs": { "readTextFile": true, "writeTextFile": false },
            "terminal": true
        },
        "_meta": { "fixture": "client-meta", "hop": 7 }
    })
}

fn user_mcp_servers() -> Value {
    json!([
        {
            "name": "user-fixture-server",
            "command": "/bin/true",
            "args": ["--fixture-flag", "hello world"],
            "env": [{ "name": "FIXTURE_ENV", "value": "fixture-value" }]
        }
    ])
}

struct Proxy {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: Option<BufReader<ChildStdout>>,
    stderr: Arc<Mutex<Vec<u8>>>,
    stderr_task: Option<JoinHandle<()>>,
    next_id: i64,
}

impl Proxy {
    fn spawn(root: &TestRoot, mode: &str, extra_env: &[(&str, &str)]) -> Self {
        Self::spawn_with_profile(root, mode, extra_env, false)
    }

    fn spawn_with_profile(
        root: &TestRoot,
        mode: &str,
        extra_env: &[(&str, &str)],
        read_only: bool,
    ) -> Self {
        let mut command = Command::new(binary());
        command.args(["acp", "proxy"]);
        if read_only {
            command.arg("--read-only");
        }
        command
            .arg("--")
            .arg(fixture_binary())
            .args(["--fixture-label", "hello world", "--acp"])
            .env("FAKE_ACP_MODE", mode)
            .env("FAKE_ACP_RECORD", root.record_path())
            .env(
                "FAKE_ACP_STDERR_MARKER",
                format!("fixture-benign-marker-{}", std::process::id()),
            );
        for (key, value) in extra_env {
            command.env(key, value);
        }
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap_or_else(|error| panic!("spawn {} acp proxy: {error}", binary()));
        let stdin = child.stdin.take().expect("proxy stdin");
        let stdout = Some(BufReader::new(child.stdout.take().expect("proxy stdout")));
        let mut stderr_pipe = child.stderr.take().expect("proxy stderr");
        let stderr = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&stderr);
        let stderr_task = tokio::spawn(async move {
            let mut buffer = Vec::new();
            let _ = stderr_pipe.read_to_end(&mut buffer).await;
            *sink.lock().expect("stderr sink") = buffer;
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

    fn pid(&self) -> u32 {
        self.child.id().expect("proxy still running")
    }

    async fn send(&mut self, message: Value) {
        let mut line = serde_json::to_vec(&message).expect("serialize client message");
        line.push(b'\n');
        let stdin = self.stdin.as_mut().expect("proxy stdin still open");
        stdin.write_all(&line).await.expect("write proxy stdin");
        stdin.flush().await.expect("flush proxy stdin");
    }

    /// Write several protocol messages in one system write.
    async fn send_batch(&mut self, messages: &[Value]) {
        let mut batch = Vec::new();
        for message in messages {
            let line = serde_json::to_vec(message).expect("serialize client message");
            batch.extend_from_slice(&line);
            batch.push(b'\n');
        }
        let stdin = self.stdin.as_mut().expect("proxy stdin still open");
        stdin.write_all(&batch).await.expect("write proxy stdin");
        stdin.flush().await.expect("flush proxy stdin");
    }

    async fn send_request(&mut self, method: &str, params: Value) -> i64 {
        let id = self.next_id;
        self.next_id += 1;
        self.send(json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params
        }))
        .await;
        id
    }

    async fn send_notification(&mut self, method: &str, params: Value) {
        self.send(json!({
            "jsonrpc": "2.0",
            "method": method,
            "params": params
        }))
        .await;
    }

    async fn respond(&mut self, id: &Value, result: Value) {
        self.send(json!({ "jsonrpc": "2.0", "id": id, "result": result }))
            .await;
    }

    /// Read one protocol line, rejecting any non-ACP bytes on stdout.
    async fn read(&mut self) -> Value {
        let mut line = String::new();
        let stdout = self.stdout.as_mut().expect("proxy stdout is still open");
        let read = tokio::time::timeout(READY_BOUND, stdout.read_line(&mut line))
            .await
            .expect("timed out waiting for ACP proxy output")
            .expect("read proxy stdout");
        assert!(read != 0, "ACP proxy stdout closed unexpectedly");
        let trimmed = line.trim_end();
        let message: Value = serde_json::from_str(trimmed)
            .unwrap_or_else(|error| panic!("non-ACP bytes on proxy stdout ({error}): {line:?}"));
        assert_eq!(
            message["jsonrpc"],
            json!("2.0"),
            "stdout line was not JSON-RPC: {line:?}"
        );
        message
    }

    async fn read_response(&mut self, id: i64) -> (Value, Vec<Value>) {
        let mut seen = Vec::new();
        loop {
            let message = self.read().await;
            if message.get("id") == Some(&json!(id))
                && (message.get("result").is_some() || message.get("error").is_some())
            {
                return (message, seen);
            }
            assert!(
                message.get("id").is_none() || message.get("method").is_some(),
                "unexpected response while waiting for id {id}: {message}"
            );
            seen.push(message);
        }
    }

    async fn initialize(&mut self) -> (Value, Vec<Value>) {
        let id = self.send_request("initialize", initialize_params()).await;
        let (response, seen) = self.read_response(id).await;
        self.send_notification("notifications/initialized", json!({}))
            .await;
        (response, seen)
    }

    async fn new_session(&mut self, cwd: &Path) -> (String, Vec<Value>) {
        let id = self
            .send_request(
                "session/new",
                json!({ "cwd": cwd, "mcpServers": user_mcp_servers() }),
            )
            .await;
        let (response, seen) = self.read_response(id).await;
        let session_id = response["result"]["sessionId"]
            .as_str()
            .unwrap_or_else(|| panic!("session/new response without sessionId: {response}"))
            .to_owned();
        (session_id, seen)
    }

    fn close_stdin(&mut self) {
        self.stdin.take();
    }

    /// Close this test's read end of the proxy stdout pipe, so the next proxy
    /// write fails with EPIPE. The proxy must then fail bounded instead of
    /// leaving its harness connection parked.
    fn close_stdout_reader(&mut self) {
        self.stdout.take();
    }

    async fn wait_exit(&mut self, bound: Duration) -> ExitStatus {
        tokio::time::timeout(bound, self.child.wait())
            .await
            .expect("ACP proxy did not exit within its bound")
            .expect("wait for ACP proxy")
    }

    async fn finish(mut self, bound: Duration) -> (ExitStatus, Vec<Value>, Vec<u8>) {
        let status = self.wait_exit(bound).await;
        let mut trailing = Vec::new();
        if let Some(stdout) = self.stdout.as_mut() {
            let mut line = String::new();
            loop {
                line.clear();
                let read =
                    tokio::time::timeout(Duration::from_secs(5), stdout.read_line(&mut line))
                        .await
                        .expect("timed out draining proxy stdout")
                        .expect("drain proxy stdout");
                if read == 0 {
                    break;
                }
                let trimmed = line.trim_end();
                if trimmed.is_empty() {
                    continue;
                }
                let message: Value = serde_json::from_str(trimmed).unwrap_or_else(|error| {
                    panic!("non-ACP bytes after proxy exit ({error}): {line:?}")
                });
                assert_eq!(message["jsonrpc"], json!("2.0"), "{message}");
                trailing.push(message);
            }
        }
        if let Some(task) = self.stderr_task.take() {
            let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
        }
        let stderr = self.stderr.lock().expect("stderr sink").clone();
        (status, trailing, stderr)
    }

    /// Finish when the stdout read end was already closed by the test.
    async fn finish_without_stdout(mut self, bound: Duration) -> (ExitStatus, Vec<u8>) {
        let status = self.wait_exit(bound).await;
        if let Some(task) = self.stderr_task.take() {
            let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
        }
        let stderr = self.stderr.lock().expect("stderr sink").clone();
        (status, stderr)
    }
}

/// Require exactly one terminal response for `id` among `messages`, and no
/// second response carrying the same id.
fn single_response(messages: &[Value], id: i64) -> &Value {
    let matching: Vec<&Value> = messages
        .iter()
        .filter(|message| {
            message.get("id") == Some(&json!(id))
                && (message.get("result").is_some() || message.get("error").is_some())
        })
        .collect();
    assert_eq!(
        matching.len(),
        1,
        "expected exactly one terminal response for id {id}, got {matching:?} in {messages:?}"
    );
    matching[0]
}

fn read_events(path: &Path) -> Vec<Value> {
    let text = fs::read_to_string(path)
        .unwrap_or_else(|error| panic!("read fixture event log {}: {error}", path.display()));
    text.lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).expect("fixture event line is JSON"))
        .collect()
}

fn events_named<'a>(events: &'a [Value], name: &str) -> Vec<&'a Value> {
    events
        .iter()
        .filter(|event| event.get("event").and_then(Value::as_str) == Some(name))
        .collect()
}

fn assert_stderr_is_fixed_codes(stderr: &[u8], marker: &str) {
    let text = String::from_utf8_lossy(stderr);
    assert!(
        !text.contains(marker),
        "proxy surfaced the peer stderr marker: {text:?}"
    );
    for line in text.lines() {
        assert!(!line.is_empty());
        assert!(
            line.chars().all(|character| character.is_ascii_lowercase()
                || character.is_ascii_digit()
                || character == '_'),
            "proxy stderr was not a fixed code: {line:?}"
        );
    }
}

fn process_is_live(pid: u32) -> bool {
    let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat")) else {
        return false;
    };
    let Some(close) = stat.rfind(')') else {
        return false;
    };
    let state = stat[close + 1..].split_whitespace().next();
    !matches!(state, Some("Z") | Some("X") | None)
}

fn wait_process_gone(pid: u32) {
    let deadline = Instant::now() + CLEANUP_BOUND;
    while Instant::now() < deadline {
        if !process_is_live(pid) {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("owned process {pid} was still live after the proxy exited");
}

struct PidGuard(Vec<u32>);

impl Drop for PidGuard {
    fn drop(&mut self) {
        for pid in &self.0 {
            if process_is_live(*pid) {
                // SAFETY: best-effort cleanup of a test fixture process group
                // member; the pid came from the fixture's own event log.
                unsafe {
                    libc::kill(*pid as i32, libc::SIGKILL);
                }
            }
        }
    }
}

fn recorded_pids(events: &[Value]) -> PidGuard {
    let mut pids = Vec::new();
    for event in events {
        match event.get("event").and_then(Value::as_str) {
            Some("start") => {
                if let Some(pid) = event["data"]["pid"].as_u64() {
                    pids.push(pid as u32);
                }
            }
            Some("descendant") => {
                if let Some(pid) = event["data"]["pid"].as_u64() {
                    pids.push(pid as u32);
                }
            }
            _ => {}
        }
    }
    assert!(!pids.is_empty(), "fixture did not record its process ids");
    PidGuard(pids)
}

async fn exchange(proxy: &mut Proxy, id: Value, method: &str, params: &Value) -> Value {
    proxy
        .send(json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params }))
        .await;
    let reply = proxy.read().await;
    assert_eq!(reply["id"], id, "correlation for {method}: {reply}");
    assert!(reply.get("method").is_none(), "unexpected replay: {reply}");
    reply
}

async fn finish_session_mcp(mut proxy: Proxy, root: &TestRoot) -> Vec<Value> {
    proxy.close_stdin();
    let (status, trailing, stderr) = proxy.finish(EXIT_WATCHDOG).await;
    assert!(status.success(), "{status:?}, stderr={stderr:?}");
    assert!(trailing.is_empty(), "unexpected messages: {trailing:?}");
    read_events(&root.record_path())
}

fn expected_mcp(canonical: &Path, read_only: bool) -> Value {
    let mut args = vec![
        "tools",
        "serve",
        "--stdio",
        "--workspace",
        canonical.to_str().unwrap(),
    ];
    if read_only {
        args.push("--read-only");
    }
    json!({
        "name": "rustscript-tools",
        "command": fs::canonicalize(binary()).unwrap(),
        "args": args,
        "env": []
    })
}

fn assert_setup_wire(frame: &Value, method: &str, params: &Value) {
    assert!(
        frame["id"].is_number() || frame["id"].is_string(),
        "{frame}"
    );
    assert_eq!(
        frame,
        &json!({ "jsonrpc": "2.0", "method": method, "id": frame["id"], "params": params }),
        "downstream wire for {method}"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn session_mcp_new_appends_only_the_declaration_for_each_profile() {
    let root = TestRoot::new("session-mcp-profiles");
    let workspace = root.path.join("real workspace");
    fs::create_dir(&workspace).unwrap();
    let alias = root.path.join("workspace alias");
    std::os::unix::fs::symlink(&workspace, &alias).unwrap();
    let canonical = workspace.canonicalize().unwrap();
    let callers = json!([
        { "name": "first", "command": "/bin/true", "args": ["hello world"],
          "env": [{ "name": "FIXTURE", "value": "sample" }], "x-declaration": [1, 2] },
        { "type": "http", "name": "second", "url": "https://example.invalid/mcp",
          "headers": [], "x-declaration": { "order": 2 } }
    ]);
    for read_only in [false, true] {
        let peer = TestRoot::new(if read_only { "readonly" } else { "coding" });
        let mut proxy = Proxy::spawn_with_profile(&peer, "normal", &[], read_only);
        let _ = proxy.initialize().await;
        let params = json!({ "cwd": alias, "mcpServers": callers, "_meta": { "tag": 7 },
            "x-caller": { "arbitrary": [null, false] } });
        let reply = exchange(&mut proxy, json!("new/string-id"), "session/new", &params).await;
        assert_eq!(reply["result"]["sessionId"], json!("fixture-session-1"));
        let unrelated = json!({ "cwd": "relative", "mcpServers": "untouched", "x-caller": [4] });
        let reply = exchange(&mut proxy, json!(94), "session/newer", &unrelated).await;
        assert_eq!(reply["error"]["code"], json!(-32601));
        let events = finish_session_mcp(proxy, &peer).await;
        let wire = events_named(&events, "setup_wire");
        assert_eq!(wire.len(), 1);

        let mut expected = params;
        expected["mcpServers"]
            .as_array_mut()
            .unwrap()
            .push(expected_mcp(&canonical, read_only));
        assert_setup_wire(&wire[0]["data"], "session/new", &expected);
        assert_eq!(
            events_named(&events, "start")[0]["data"]["args"],
            json!(["--fixture-label", "hello world", "--acp"])
        );
        let other = events_named(&events, "unsupported_request");
        assert_eq!(other.len(), 1);
        assert_eq!(other[0]["data"]["method"], json!("session/newer"));
        assert_eq!(other[0]["data"]["params"], unrelated);
    }
}

#[tokio::test]
async fn session_mcp_load_and_resume_follow_independent_capabilities() {
    for (mode, supported, unsupported, capabilities) in [
        (
            "load_only",
            "session/load",
            "session/resume",
            json!({ "loadSession": true,
            "sessionCapabilities": { "_meta": { "fixture": "no-resume" } } }),
        ),
        (
            "resume_only",
            "session/resume",
            "session/load",
            json!({ "loadSession": false,
            "sessionCapabilities": { "resume": {}, "_meta": { "fixture": "resume" } } }),
        ),
    ] {
        let root = TestRoot::new(mode);
        let mut proxy = Proxy::spawn(&root, mode, &[]);
        let (reply, seen) = proxy.initialize().await;
        assert!(seen.is_empty());
        let mut expected_caps = capabilities;
        expected_caps["promptCapabilities"] =
            json!({ "image": false, "audio": false, "embeddedContext": false });
        assert_eq!(reply["result"]["agentCapabilities"], expected_caps);
        let params = json!({ "cwd": root.path, "sessionId": "existing", "mcpServers": user_mcp_servers(),
            "_meta": { "fixture": true }, "x-caller": "retain" });
        let reply = exchange(&mut proxy, json!("setup/supported"), supported, &params).await;
        assert_eq!(reply["result"], json!({}));
        let bypass = json!({ "cwd": "relative", "sessionId": "other", "mcpServers": "as sent" });
        let reply = exchange(&mut proxy, json!("setup/unsupported"), unsupported, &bypass).await;
        assert_eq!(reply["error"]["code"], json!(-32601));
        let events = finish_session_mcp(proxy, &root).await;
        let wire = events_named(&events, "setup_wire");
        assert_eq!(wire.len(), 2);

        assert_setup_wire(&wire[1]["data"], unsupported, &bypass);
        let mut expected = params;
        expected["mcpServers"]
            .as_array_mut()
            .unwrap()
            .push(expected_mcp(&root.path.canonicalize().unwrap(), false));
        assert_setup_wire(&wire[0]["data"], supported, &expected);
    }
}

#[tokio::test]
async fn session_mcp_empty_array_null_and_omitted_resume() {
    let root = TestRoot::new("session-mcp-empty");
    let mut proxy = Proxy::spawn(&root, "normal", &[]);
    let _ = proxy.initialize().await;
    let mut cases = Vec::new();
    for method in ["session/new", "session/load", "session/resume"] {
        for list in [Some(json!([])), Some(Value::Null), None] {
            if list.is_none() && method != "session/resume" {
                continue;
            }
            let mut params = json!({ "cwd": root.path });
            if method != "session/new" {
                params["sessionId"] = json!("known-session");
            }
            if let Some(list) = list {
                params["mcpServers"] = list;
            }
            let reply = exchange(&mut proxy, json!(cases.len()), method, &params).await;
            assert!(reply.get("result").is_some(), "{reply}");
            cases.push((method, params));
        }
    }
    let events = finish_session_mcp(proxy, &root).await;
    let wire = events_named(&events, "setup_wire");
    assert_eq!(wire.len(), cases.len());
    let injected = expected_mcp(&root.path.canonicalize().unwrap(), false);
    for (event, (method, mut params)) in wire.into_iter().zip(cases) {
        params["mcpServers"] = json!([injected]);
        assert_setup_wire(&event["data"], method, &params);
    }
}

#[tokio::test]
async fn session_mcp_invalid_list_conflict_and_workspace_are_refused_locally() {
    let root = TestRoot::new("session-mcp-refusals");
    let file = root.path.join("regular file");
    fs::write(&file, "fixture").unwrap();
    let missing = root.path.join("no such path");
    let mut proxy = Proxy::spawn(&root, "normal", &[]);
    let _ = proxy.initialize().await;
    let mut checks = Vec::new();
    for method in ["session/new", "session/load", "session/resume"] {
        let mut base = json!({ "cwd": root.path });
        if method != "session/new" {
            base["sessionId"] = json!("existing");
        }
        if method != "session/resume" {
            checks.push((method, base.clone(), "invalid_mcp_servers"));
        }
        for invalid in [json!({}), json!("invalid"), json!(42), json!(false)] {
            let mut params = base.clone();
            params["mcpServers"] = invalid;
            checks.push((method, params, "invalid_mcp_servers"));
        }
        let mut params = base;
        params["mcpServers"] = json!([{ "name": "rustscript-tools", "command": "/bin/true",
            "args": [], "env": [] }]);
        checks.push((method, params, "mcp_server_name_conflict"));
    }
    for cwd in [json!("relative"), json!(missing), json!(file), json!(null)] {
        checks.push((
            "session/new",
            json!({ "cwd": cwd, "mcpServers": [] }),
            "invalid_workspace",
        ));
    }
    checks.push((
        "session/new",
        json!({ "mcpServers": [] }),
        "invalid_workspace",
    ));
    #[cfg(unix)]
    {
        let loop_link = root.path.join("loop");
        std::os::unix::fs::symlink("loop", &loop_link).unwrap();
        checks.push((
            "session/new",
            json!({ "cwd": loop_link, "mcpServers": [] }),
            "invalid_workspace",
        ));
    }

    let mut replies = Vec::new();
    for (index, (method, params, _)) in checks.iter().enumerate() {
        let reply = exchange(
            &mut proxy,
            json!(format!("refusal/{index}")),
            method,
            params,
        )
        .await;

        replies.push(reply);
    }
    let events = finish_session_mcp(proxy, &root).await;
    assert_eq!(
        events_named(&events, "setup_wire"),
        Vec::<&Value>::new(),
        "validation must refuse before forwarding"
    );
    for (reply, (method, _, reason)) in replies.iter().zip(checks) {
        assert!(reply.get("result").is_none(), "{reply}");
        assert_eq!(reply["error"]["code"], json!(-32602), "{reply}");
        assert_eq!(
            reply["error"]["data"],
            json!({ "method": method, "reason": reason })
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn initialize_preserves_v1_client_metadata_and_returns_agent_metadata() {
    let root = TestRoot::new("initialize");
    let marker = format!("fixture-benign-marker-{}", std::process::id());
    let mut proxy = Proxy::spawn(&root, "normal", &[]);

    let (response, seen) = proxy.initialize().await;
    assert!(
        seen.is_empty(),
        "initialize produced extra messages: {seen:?}"
    );
    assert_eq!(response["result"]["protocolVersion"], json!(1));
    assert_eq!(
        response["result"]["agentInfo"],
        json!({
            "name": "fake-acp-harness",
            "title": "Fake ACP Harness",
            "version": "0.1.0"
        })
    );
    assert_eq!(
        response["result"]["_meta"],
        json!({ "fixture": "agent-meta" })
    );
    assert_eq!(
        response["result"]["agentCapabilities"]["loadSession"],
        json!(true)
    );

    proxy.close_stdin();
    let (status, trailing, stderr) = proxy.finish(EXIT_WATCHDOG).await;
    assert!(
        status.success(),
        "clean client EOF should exit successfully: {status:?}, stderr={stderr:?}"
    );
    assert!(
        trailing.is_empty(),
        "unexpected output after EOF: {trailing:?}"
    );
    assert_stderr_is_fixed_codes(&stderr, &marker);

    let events = read_events(&root.record_path());
    let initialize = events_named(&events, "initialize");
    assert_eq!(
        initialize.len(),
        1,
        "initialize must reach the harness once"
    );
    assert_eq!(initialize[0]["data"], initialize_params());
    assert_eq!(events_named(&events, "notifications/initialized").len(), 1);
    assert!(
        events_named(&events, "unsupported_request").is_empty(),
        "the public proxy must never require the private proxy/initialize method"
    );
    let start = events_named(&events, "start");
    assert_eq!(
        start[0]["data"]["args"],
        json!(["--fixture-label", "hello world", "--acp"]),
        "the harness must receive the exact argv without shell splitting"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn prompt_updates_and_permission_pass_through_in_order() {
    let root = TestRoot::new("prompt");
    let marker = format!("fixture-benign-marker-{}", std::process::id());
    let mut proxy = Proxy::spawn(&root, "normal", &[]);
    let _ = proxy.initialize().await;
    let (session_id, seen) = proxy.new_session(&root.path).await;
    assert!(seen.is_empty(), "{seen:?}");

    let prompt_id = proxy
        .send_request(
            "session/prompt",
            json!({
                "sessionId": session_id,
                "prompt": [{ "type": "text", "text": "run the fixture" }]
            }),
        )
        .await;

    let mut labels = Vec::new();
    let mut texts = Vec::new();
    let mut permission_id = None;
    let mut permission_params = None;
    let mut prompt_response = None;
    while prompt_response.is_none() {
        let message = proxy.read().await;
        if message.get("id") == Some(&json!(prompt_id)) {
            prompt_response = Some(message);
            break;
        }
        if message.get("method") == Some(&json!("session/request_permission")) {
            assert_eq!(message["params"]["sessionId"], json!(session_id));
            permission_id = message["id"].clone().into();
            permission_params = Some(message["params"].clone());
            labels.push("permission".to_owned());
            let id = message["id"].clone();
            proxy
                .respond(
                    &id,
                    json!({ "outcome": { "outcome": "selected", "optionId": "allow" } }),
                )
                .await;
            continue;
        }
        if message.get("method") == Some(&json!("session/update")) {
            assert_eq!(message["params"]["sessionId"], json!(session_id));
            let update = &message["params"]["update"];
            let kind = update["sessionUpdate"]
                .as_str()
                .unwrap_or_default()
                .to_owned();
            if let Some(text) = update["content"]["text"].as_str() {
                texts.push(text.to_owned());
            }
            labels.push(kind);
            continue;
        }
        panic!("unexpected message while prompting: {message}");
    }

    let response = prompt_response.expect("prompt response");
    assert_eq!(response["result"]["stopReason"], json!("end_turn"));
    assert_eq!(
        labels,
        vec![
            "agent_message_chunk",
            "tool_call",
            "tool_call_update",
            "permission",
            "tool_call_update",
            "agent_message_chunk",
        ],
        "streamed updates and the permission request must keep their order"
    );
    assert_eq!(texts, vec!["working", "done"]);
    let permission_params = permission_params.expect("permission request observed");
    assert_eq!(
        permission_params["toolCall"]["toolCallId"],
        json!("fixture-call-1")
    );
    assert_eq!(permission_params["options"][0]["optionId"], json!("allow"));
    assert!(permission_id.is_some());

    proxy.close_stdin();
    let (status, trailing, stderr) = proxy.finish(EXIT_WATCHDOG).await;
    assert!(status.success(), "{status:?}");
    assert!(trailing.is_empty(), "{trailing:?}");
    assert_stderr_is_fixed_codes(&stderr, &marker);

    let events = read_events(&root.record_path());
    let new_sessions = events_named(&events, "session/new");
    assert_eq!(new_sessions.len(), 1);
    assert_eq!(
        new_sessions[0]["data"]["params"]["mcpServers"][0],
        user_mcp_servers()[0],
        "the caller declaration must remain first and intact"
    );
    assert_eq!(new_sessions[0]["data"]["params"]["cwd"], json!(root.path));
    let responses = events_named(&events, "permission_response");
    assert_eq!(responses.len(), 1);
    assert_eq!(
        responses[0]["data"]["result"],
        json!({ "outcome": { "outcome": "selected", "optionId": "allow" } })
    );
    assert!(responses[0]["data"]["error"].is_null());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn session_cancel_reaches_only_the_named_downstream_session() {
    let root = TestRoot::new("cancel");
    let marker = format!("fixture-benign-marker-{}", std::process::id());
    let mut proxy = Proxy::spawn(&root, "cancel", &[]);
    let _ = proxy.initialize().await;
    let (session_a, _) = proxy.new_session(&root.path).await;
    let (session_b, _) = proxy.new_session(&root.path).await;

    let prompt_a = proxy
        .send_request(
            "session/prompt",
            json!({
                "sessionId": session_a,
                "prompt": [{ "type": "text", "text": "session a" }]
            }),
        )
        .await;
    let first_update = proxy.read().await;
    assert_eq!(first_update["method"], json!("session/update"));
    assert_eq!(first_update["params"]["sessionId"], json!(session_a));

    let prompt_b = proxy
        .send_request(
            "session/prompt",
            json!({
                "sessionId": session_b,
                "prompt": [{ "type": "text", "text": "session b" }]
            }),
        )
        .await;
    let second_update = proxy.read().await;
    assert_eq!(second_update["method"], json!("session/update"));
    assert_eq!(second_update["params"]["sessionId"], json!(session_b));

    proxy
        .send_notification("session/cancel", json!({ "sessionId": session_a }))
        .await;

    let (cancelled_a, seen) = proxy.read_response(prompt_a).await;
    assert_eq!(cancelled_a["result"]["stopReason"], json!("cancelled"));
    for message in &seen {
        assert_ne!(
            message.get("id"),
            Some(&json!(prompt_b)),
            "session B prompt must not terminate when session A is cancelled"
        );
    }

    proxy
        .send_notification("session/cancel", json!({ "sessionId": session_b }))
        .await;
    let (cancelled_b, _) = proxy.read_response(prompt_b).await;
    assert_eq!(cancelled_b["result"]["stopReason"], json!("cancelled"));

    proxy.close_stdin();
    let (status, _trailing, stderr) = proxy.finish(EXIT_WATCHDOG).await;
    assert!(status.success(), "{status:?}");
    assert_stderr_is_fixed_codes(&stderr, &marker);

    let events = read_events(&root.record_path());
    let cancels = events_named(&events, "session/cancel");
    assert!(
        cancels.len() >= 2,
        "expected the two explicit session cancellations: {cancels:?}"
    );
    assert_eq!(cancels[0]["data"]["sessionId"], json!(session_a));
    assert_eq!(cancels[1]["data"]["sessionId"], json!(session_b));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn downstream_exit_fails_the_pending_prompt_before_the_proxy_exits() {
    let root = TestRoot::new("downstream-exit");
    let marker = format!("fixture-benign-marker-{}", std::process::id());
    let mut proxy = Proxy::spawn(&root, "exit_on_prompt", &[]);
    let _ = proxy.initialize().await;
    let (session_id, _) = proxy.new_session(&root.path).await;

    let prompt_id = proxy
        .send_request(
            "session/prompt",
            json!({
                "sessionId": session_id,
                "prompt": [{ "type": "text", "text": "exit now" }]
            }),
        )
        .await;

    let (response, _seen) = proxy.read_response(prompt_id).await;
    let error = response
        .get("error")
        .unwrap_or_else(|| panic!("pending prompt must fail with a JSON-RPC error: {response}"));
    assert_eq!(error["code"], json!(-32603));
    assert_eq!(error["data"]["method"], json!("session/prompt"));
    let reason = error["data"]["reason"].as_str().unwrap_or_default();
    assert!(
        matches!(
            reason,
            "connection_terminated" | "incoming_transport_closed"
        ),
        "child failure must use a fixed SDK termination discriminator: {error}"
    );
    assert!(
        !error["message"]
            .as_str()
            .unwrap_or_default()
            .contains(&marker),
        "peer stderr leaked into the protocol error"
    );

    let (status, trailing, stderr) = proxy.finish(EXIT_WATCHDOG).await;
    assert!(
        !status.success(),
        "an unexpectedly exiting harness must make the proxy exit nonzero"
    );
    assert!(
        trailing.is_empty(),
        "the prompt must receive exactly one terminal outcome: {trailing:?}"
    );
    assert_stderr_is_fixed_codes(&stderr, &marker);
    assert_eq!(
        String::from_utf8_lossy(&stderr).trim(),
        "acp_harness_exited",
        "the proxy must emit one fixed diagnostic, not the peer stderr tail"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_eof_terminates_the_owned_harness_process_group() {
    let root = TestRoot::new("eof");
    let marker = format!("fixture-benign-marker-{}", std::process::id());
    let mut proxy = Proxy::spawn(&root, "normal", &[("FAKE_ACP_SPAWN_DESCENDANT", "1")]);
    let _ = proxy.initialize().await;
    let (session_id, _) = proxy.new_session(&root.path).await;
    let prompt_id = proxy
        .send_request(
            "session/prompt",
            json!({
                "sessionId": session_id,
                "prompt": [{ "type": "text", "text": "hold" }]
            }),
        )
        .await;
    let update = proxy.read().await;
    assert_eq!(update["method"], json!("session/update"));

    let events = read_events(&root.record_path());
    let pids = recorded_pids(&events);
    assert!(pids.0.len() >= 2, "expected harness and descendant pids");

    let started = Instant::now();
    proxy.close_stdin();
    let (status, trailing, stderr) = proxy.finish(EXIT_WATCHDOG).await;
    let elapsed = started.elapsed();
    assert!(
        elapsed < EXIT_WATCHDOG,
        "EOF shutdown exceeded its bound: {elapsed:?}"
    );
    assert!(
        status.success(),
        "client EOF should be a clean proxy exit: {status:?}, stderr={stderr:?}"
    );
    let response = single_response(&trailing, prompt_id);
    let cancelled = response["result"]["stopReason"] == json!("cancelled");
    assert!(
        cancelled || response.get("error").is_some(),
        "an EOF outcome must be cancellation or a typed error: {response}; stderr={}",
        String::from_utf8_lossy(&stderr)
    );
    assert_ne!(response["result"]["stopReason"], json!("end_turn"));
    assert_stderr_is_fixed_codes(&stderr, &marker);
    for pid in &pids.0 {
        wait_process_gone(*pid);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn termination_signal_terminates_the_owned_harness_process_group() {
    let root = TestRoot::new("signal");
    let marker = format!("fixture-benign-marker-{}", std::process::id());
    let mut proxy = Proxy::spawn(&root, "normal", &[("FAKE_ACP_SPAWN_DESCENDANT", "1")]);
    let _ = proxy.initialize().await;
    let (session_id, _) = proxy.new_session(&root.path).await;

    let prompt_id = proxy
        .send_request(
            "session/prompt",
            json!({
                "sessionId": session_id,
                "prompt": [{ "type": "text", "text": "hold" }]
            }),
        )
        .await;
    let update = proxy.read().await;
    assert_eq!(update["method"], json!("session/update"));

    let events = read_events(&root.record_path());
    let pids = recorded_pids(&events);

    // SAFETY: the pid is the live proxy child owned by this test.
    let sent = unsafe { libc::kill(proxy.pid() as i32, libc::SIGTERM) };
    assert_eq!(sent, 0, "send SIGTERM to the proxy");

    let started = Instant::now();
    let (status, trailing, stderr) = proxy.finish(EXIT_WATCHDOG).await;
    let elapsed = started.elapsed();
    assert!(
        elapsed < EXIT_WATCHDOG,
        "signal shutdown exceeded its bound: {elapsed:?}"
    );
    assert_eq!(
        status.code(),
        Some(130),
        "SIGTERM should map to the fixed cancellation exit code, stderr={stderr:?}"
    );
    let response = single_response(&trailing, prompt_id);
    let cancelled = response["result"]["stopReason"] == json!("cancelled");
    assert!(
        cancelled || response.get("error").is_some(),
        "a signal outcome must be cancellation or a typed error: {response}"
    );
    assert_ne!(response["result"]["stopReason"], json!("end_turn"));
    assert_stderr_is_fixed_codes(&stderr, &marker);
    for pid in &pids.0 {
        wait_process_gone(*pid);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn harness_that_ignores_eof_is_bounded_by_owned_termination() {
    let root = TestRoot::new("stubborn");
    let marker = format!("fixture-benign-marker-{}", std::process::id());
    let mut proxy = Proxy::spawn(&root, "stubborn", &[("FAKE_ACP_SPAWN_DESCENDANT", "1")]);
    let _ = proxy.initialize().await;
    let (session_id, _) = proxy.new_session(&root.path).await;
    let prompt_id = proxy
        .send_request(
            "session/prompt",
            json!({
                "sessionId": session_id,
                "prompt": [{ "type": "text", "text": "never finishes" }]
            }),
        )
        .await;
    let update = proxy.read().await;
    assert_eq!(update["method"], json!("session/update"));

    let events = read_events(&root.record_path());
    let pids = recorded_pids(&events);

    let started = Instant::now();
    proxy.close_stdin();
    let (status, trailing, stderr) = proxy.finish(EXIT_WATCHDOG).await;
    let elapsed = started.elapsed();
    assert!(
        elapsed < EXIT_WATCHDOG,
        "non-cooperative harness shutdown exceeded its bound: {elapsed:?}"
    );
    assert!(
        status.success(),
        "client EOF remains a clean proxy exit even when the harness is stubborn: {status:?}"
    );
    let response = single_response(&trailing, prompt_id);
    assert!(
        response.get("error").is_some() || response["result"]["stopReason"] == json!("cancelled"),
        "the pending prompt must receive exactly one terminal outcome: {response}"
    );
    assert_stderr_is_fixed_codes(&stderr, &marker);
    for pid in &pids.0 {
        wait_process_gone(*pid);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn prompt_response_ahead_of_a_coalesced_update_stays_ordered() {
    let root = TestRoot::new("coalesced");
    let marker = format!("fixture-benign-marker-{}", std::process::id());
    let mut proxy = Proxy::spawn(&root, "coalesced", &[]);
    let _ = proxy.initialize().await;
    let (session_id, _) = proxy.new_session(&root.path).await;

    let prompt_id = proxy
        .send_request(
            "session/prompt",
            json!({
                "sessionId": session_id,
                "prompt": [{ "type": "text", "text": "answer then notify" }]
            }),
        )
        .await;

    let first = proxy.read().await;
    assert_eq!(
        first.get("id"),
        Some(&json!(prompt_id)),
        "the prompt response must precede the update the harness wrote after it: {first}"
    );
    assert_eq!(first["result"]["stopReason"], json!("end_turn"));

    let second = proxy.read().await;
    assert_eq!(second["method"], json!("session/update"));
    assert_eq!(second["params"]["sessionId"], json!(session_id));
    assert_eq!(
        second["params"]["update"]["content"]["text"],
        json!("after-response")
    );

    proxy.close_stdin();
    let (status, trailing, stderr) = proxy.finish(EXIT_WATCHDOG).await;
    assert!(status.success(), "{status:?}");
    assert!(
        trailing.is_empty(),
        "the prompt must receive exactly one terminal outcome: {trailing:?}"
    );
    assert_stderr_is_fixed_codes(&stderr, &marker);
    let events = read_events(&root.record_path());
    assert_eq!(events_named(&events, "session/prompt").len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn permission_response_ahead_of_a_coalesced_cancel_stays_ordered() {
    let root = TestRoot::new("reply-cancel");
    let marker = format!("fixture-benign-marker-{}", std::process::id());
    let mut proxy = Proxy::spawn(&root, "normal", &[]);
    let _ = proxy.initialize().await;
    let (session_id, _) = proxy.new_session(&root.path).await;

    let prompt_id = proxy
        .send_request(
            "session/prompt",
            json!({
                "sessionId": session_id,
                "prompt": [{ "type": "text", "text": "reply then cancel" }]
            }),
        )
        .await;

    let permission_id = loop {
        let message = proxy.read().await;
        if message.get("method") == Some(&json!("session/request_permission")) {
            break message["id"].clone();
        }
    };

    proxy
        .send_batch(&[
            json!({
                "jsonrpc": "2.0",
                "id": permission_id,
                "result": {
                    "outcome": { "outcome": "selected", "optionId": "allow" }
                }
            }),
            json!({
                "jsonrpc": "2.0",
                "method": "session/cancel",
                "params": { "sessionId": session_id }
            }),
        ])
        .await;

    let (response, _seen) = proxy.read_response(prompt_id).await;
    assert_eq!(
        response["result"]["stopReason"],
        json!("end_turn"),
        "the permission response must reach the harness before the coalesced cancel: {response}"
    );

    proxy.close_stdin();
    let (status, trailing, stderr) = proxy.finish(EXIT_WATCHDOG).await;
    assert!(status.success(), "{status:?}");
    assert!(
        trailing.is_empty(),
        "the prompt must receive exactly one terminal outcome: {trailing:?}"
    );
    assert_stderr_is_fixed_codes(&stderr, &marker);

    let events = read_events(&root.record_path());
    assert!(
        events_named(&events, "unmatched_response").is_empty(),
        "the harness received the coalesced pair out of order: {events:?}"
    );
    let permission = events
        .iter()
        .position(|event| event["event"] == json!("permission_response"))
        .expect("harness recorded the permission response");
    let cancel = events
        .iter()
        .position(|event| event["event"] == json!("session/cancel"))
        .expect("harness recorded the cancel notification");
    assert!(
        permission < cancel,
        "the permission response must be forwarded before the later cancel: {events:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upstream_output_failure_terminates_the_owned_harness() {
    let root = TestRoot::new("upstream-output");
    let marker = format!("fixture-benign-marker-{}", std::process::id());
    let mut proxy = Proxy::spawn(&root, "hold", &[("FAKE_ACP_SPAWN_DESCENDANT", "1")]);
    let _ = proxy.initialize().await;
    let (session_id, _) = proxy.new_session(&root.path).await;
    let _ = proxy
        .send_request(
            "session/prompt",
            json!({
                "sessionId": session_id,
                "prompt": [{ "type": "text", "text": "hold while the client leaves" }]
            }),
        )
        .await;
    let update = proxy.read().await;
    assert_eq!(update["method"], json!("session/update"));

    let events = read_events(&root.record_path());
    let pids = recorded_pids(&events);

    // Break the client-facing output, then force one proxy write into it. The
    // upstream connection can finish before its foreground publishes, so the
    // owned harness driver must still be bounded and killed.
    proxy.close_stdout_reader();
    let _ = proxy
        .send_request("session/new", json!({ "cwd": root.path, "mcpServers": [] }))
        .await;

    let started = Instant::now();
    let (status, stderr) = proxy.finish_without_stdout(EXIT_WATCHDOG).await;
    assert!(
        started.elapsed() < EXIT_WATCHDOG,
        "a broken client transport must not park the owned harness driver"
    );
    assert_eq!(
        status.code(),
        Some(1),
        "a broken client transport is a fixed proxy failure: {status:?}, stderr={stderr:?}"
    );
    assert_eq!(
        String::from_utf8_lossy(&stderr).trim(),
        "acp_proxy_failed",
        "the proxy must emit one fixed code"
    );
    assert_stderr_is_fixed_codes(&stderr, &marker);
    for pid in &pids.0 {
        wait_process_gone(*pid);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_with_a_harness_that_stops_reading_is_bounded() {
    let root = TestRoot::new("blocked");
    let marker = format!("fixture-benign-marker-{}", std::process::id());
    let mut proxy = Proxy::spawn(&root, "blocked", &[("FAKE_ACP_SPAWN_DESCENDANT", "1")]);
    let _ = proxy.initialize().await;
    let (session_id, _) = proxy.new_session(&root.path).await;

    proxy
        .send_notification("fixture/block", json!({ "reason": "test" }))
        .await;
    wait_for_event(&root.record_path(), "stdin_blocked");

    // Fixture-only traffic: enough bytes to fill the harness stdin pipe while
    // the harness keeps stdout open and never reads again.
    let payload = "x".repeat(8 * 1024);
    for _ in 0..48 {
        proxy
            .send_notification("fixture/bulk", json!({ "payload": payload }))
            .await;
    }
    let events = read_events(&root.record_path());
    let pids = recorded_pids(&events);

    let started = Instant::now();
    proxy.close_stdin();
    let (status, _trailing, stderr) = proxy.finish(EXIT_WATCHDOG).await;
    let elapsed = started.elapsed();
    assert!(
        elapsed < SHUTDOWN_HARD_BOUND + SHUTDOWN_SCHEDULING_ALLOWANCE,
        "a drain blocked on harness stdin backpressure must be bounded by the \
         absolute shutdown deadline: {elapsed:?}"
    );
    assert!(
        status.success(),
        "client EOF remains a clean proxy exit even when the drain is blocked: {status:?}"
    );
    assert_stderr_is_fixed_codes(&stderr, &marker);
    for pid in &pids.0 {
        wait_process_gone(*pid);
    }
    let events = read_events(&root.record_path());
    assert!(
        events_named(&events, "stdin_eof").is_empty(),
        "the fixture acknowledged an EOF it never read: {events:?}"
    );
    assert_eq!(events_named(&events, "stdin_blocked").len(), 1);
    let _ = session_id;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_eof_with_a_nonwritable_output_is_still_bounded() {
    let root = TestRoot::new("eof-dead-output");
    let marker = format!("fixture-benign-marker-{}", std::process::id());
    let mut proxy = Proxy::spawn(&root, "hold", &[("FAKE_ACP_SPAWN_DESCENDANT", "1")]);
    let _ = proxy.initialize().await;
    let (session_id, _) = proxy.new_session(&root.path).await;
    let _ = proxy
        .send_request(
            "session/prompt",
            json!({
                "sessionId": session_id,
                "prompt": [{ "type": "text", "text": "pending at EOF" }]
            }),
        )
        .await;
    let update = proxy.read().await;
    assert_eq!(update["method"], json!("session/update"));
    let events = read_events(&root.record_path());
    let pids = recorded_pids(&events);

    // The trigger starts the one absolute shutdown budget.
    let started = Instant::now();
    proxy.close_stdin();
    // The fixture acknowledges the proxy's shutdown cancellation; only then is
    // the EOF cause established before the output pipe disappears. The held
    // prompt is still pending, so its fixed fallback must physically write
    // after the reader is gone: that write failure is guaranteed, not timed.
    wait_for_event(&root.record_path(), "session/cancel");
    proxy.close_stdout_reader();

    let (status, stderr) = proxy.finish_without_stdout(EXIT_WATCHDOG).await;
    let elapsed = started.elapsed();
    assert!(
        elapsed < SHUTDOWN_HARD_BOUND + SHUTDOWN_SCHEDULING_ALLOWANCE,
        "EOF shutdown with a non-writable output exceeded its bound: {elapsed:?}"
    );
    assert_eq!(
        status.code(),
        Some(1),
        "a physical output failure must not be reported as a clean EOF: \
         {status:?}, stderr={stderr:?}"
    );
    assert_eq!(
        String::from_utf8_lossy(&stderr).trim(),
        "acp_proxy_failed",
        "the upstream driver failure shares the one fixed transport code"
    );
    assert_stderr_is_fixed_codes(&stderr, &marker);
    for pid in &pids.0 {
        wait_process_gone(*pid);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn session_load_with_an_empty_v1_response_tracks_the_requested_session() {
    let root = TestRoot::new("load");
    let marker = format!("fixture-benign-marker-{}", std::process::id());
    let mut proxy = Proxy::spawn(&root, "cancel", &[]);
    let _ = proxy.initialize().await;

    let load_id = proxy
        .send_request(
            "session/load",
            json!({
                "sessionId": "fixture-resume-42",
                "cwd": root.path,
                "mcpServers": []
            }),
        )
        .await;
    let (load_response, seen) = proxy.read_response(load_id).await;
    assert!(seen.is_empty(), "{seen:?}");
    assert_eq!(
        load_response["result"],
        json!({}),
        "ACP v1 session/load succeeds without a response session id"
    );

    let (created_session, _) = proxy.new_session(&root.path).await;
    assert_ne!(created_session, "fixture-resume-42");

    let resume_id = proxy
        .send_request(
            "session/resume",
            json!({
                "sessionId": "fixture-resume-7",
                "cwd": root.path,
                "mcpServers": []
            }),
        )
        .await;
    let (resume_response, seen) = proxy.read_response(resume_id).await;
    assert!(seen.is_empty(), "{seen:?}");
    assert_eq!(
        resume_response["result"],
        json!({}),
        "ACP v1 session/resume succeeds without a response session id"
    );

    let loaded_prompt = proxy
        .send_request(
            "session/prompt",
            json!({
                "sessionId": "fixture-resume-42",
                "prompt": [{ "type": "text", "text": "loaded session" }]
            }),
        )
        .await;
    let loaded_update = proxy.read().await;
    assert_eq!(loaded_update["method"], json!("session/update"));
    assert_eq!(
        loaded_update["params"]["sessionId"],
        json!("fixture-resume-42")
    );

    let created_prompt = proxy
        .send_request(
            "session/prompt",
            json!({
                "sessionId": created_session,
                "prompt": [{ "type": "text", "text": "created session" }]
            }),
        )
        .await;
    let created_update = proxy.read().await;
    assert_eq!(created_update["method"], json!("session/update"));
    assert_eq!(
        created_update["params"]["sessionId"],
        json!(created_session)
    );

    proxy.close_stdin();
    let (status, trailing, stderr) = proxy.finish(EXIT_WATCHDOG).await;
    assert!(status.success(), "{status:?}");
    single_response(&trailing, loaded_prompt);
    single_response(&trailing, created_prompt);
    assert_stderr_is_fixed_codes(&stderr, &marker);

    let events = read_events(&root.record_path());
    let loads = events_named(&events, "session/load");
    assert_eq!(loads.len(), 1);
    assert_eq!(loads[0]["data"]["sessionId"], json!("fixture-resume-42"));
    assert_eq!(loads[0]["data"]["params"]["cwd"], json!(root.path));

    let cancels = events_named(&events, "session/cancel");
    let cancelled_ids: Vec<&Value> = cancels
        .iter()
        .map(|event| &event["data"]["sessionId"])
        .collect();
    assert_eq!(
        cancels.len(),
        3,
        "every live session must be cancelled exactly once: {cancels:?}"
    );
    assert!(
        cancelled_ids.contains(&&json!("fixture-resume-42")),
        "the loaded session must be cancelled by its request id: {cancels:?}"
    );
    assert!(
        cancelled_ids.contains(&&json!("fixture-resume-7")),
        "the resumed session must be cancelled by its request id: {cancels:?}"
    );
    assert!(
        cancelled_ids.contains(&&json!(created_session)),
        "the created session must be cancelled by its response id: {cancels:?}"
    );
    assert!(events_named(&events, "unmatched_response").is_empty());
}

fn wait_for_event(path: &Path, name: &str) {
    let needle = format!("\"event\":\"{name}\"");
    let deadline = Instant::now() + READY_BOUND;
    while Instant::now() < deadline {
        if fs::read_to_string(path)
            .map(|text| text.contains(&needle))
            .unwrap_or(false)
        {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("fixture did not acknowledge {name} at {}", path.display());
}

/// Requests queued before a coalesced permission answer. The bridge is still
/// forwarding this accepted prefix when the client closes its input, so the
/// answer is guaranteed to be waiting behind an earlier accepted backlog.
const QUEUED_PREFIX_REQUESTS: usize = 512;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn queued_permission_answer_is_forwarded_before_the_synthetic_cancel() {
    let root = TestRoot::new("eof-permission");
    let marker = format!("fixture-benign-marker-{}", std::process::id());
    let mut proxy = Proxy::spawn(&root, "normal", &[]);
    let _ = proxy.initialize().await;
    let (session_id, _) = proxy.new_session(&root.path).await;
    let prompt_id = proxy
        .send_request(
            "session/prompt",
            json!({
                "sessionId": session_id,
                "prompt": [{ "type": "text", "text": "answer then eof" }]
            }),
        )
        .await;

    let permission_id = loop {
        let message = proxy.read().await;
        if message.get("method") == Some(&json!("session/request_permission")) {
            break message["id"].clone();
        }
    };

    // One system write: an accepted request prefix, the permission answer, and
    // then client EOF. The synthetic shutdown cancel must not overtake the
    // answer the proxy already accepted.
    let mut batch = Vec::with_capacity(QUEUED_PREFIX_REQUESTS + 1);
    for offset in 0..QUEUED_PREFIX_REQUESTS {
        batch.push(json!({
            "jsonrpc": "2.0",
            "id": 10_000 + offset,
            "method": "fixture/noop",
            "params": { "n": offset }
        }));
    }
    batch.push(json!({
        "jsonrpc": "2.0",
        "id": permission_id,
        "result": { "outcome": { "outcome": "selected", "optionId": "allow" } }
    }));
    proxy.send_batch(&batch).await;
    proxy.close_stdin();

    // Keep reading while the proxy shuts down. The queued fixed errors and the
    // prompt result must physically drain here; otherwise `finish`, which
    // waits for process exit before reading, would itself block the flush.
    let mut drained = Vec::new();
    let response = loop {
        let message = proxy.read().await;
        if message.get("id") == Some(&json!(prompt_id))
            && (message.get("result").is_some() || message.get("error").is_some())
        {
            break message;
        }
        drained.push(message);
    };
    let (status, trailing, stderr) = proxy.finish(EXIT_WATCHDOG).await;
    assert!(
        status.success(),
        "client EOF must stay clean: {status:?}, stderr={}",
        String::from_utf8_lossy(&stderr)
    );
    assert_eq!(
        response["result"]["stopReason"],
        json!("end_turn"),
        "the permission answer must reach the harness before the shutdown sweep: {response}"
    );
    assert!(
        trailing
            .iter()
            .chain(drained.iter())
            .all(|message| message.get("id") != Some(&json!(prompt_id))),
        "the prompt received a second terminal outcome: {trailing:?}"
    );
    assert_stderr_is_fixed_codes(&stderr, &marker);

    let events = read_events(&root.record_path());
    assert_eq!(
        events_named(&events, "permission_response").len(),
        1,
        "the coalesced permission answer must reach the harness exactly once: {events:?}"
    );
    let permission = events
        .iter()
        .position(|event| event["event"] == json!("permission_response"))
        .expect("harness recorded the permission response");
    let cancel = events
        .iter()
        .position(|event| event["event"] == json!("session/cancel"))
        .expect("harness recorded the synthetic cancel");
    assert!(
        permission < cancel,
        "the accepted permission answer must precede the synthetic cancel: {events:?}"
    );
    assert!(
        events_named(&events, "unmatched_response").is_empty(),
        "the harness received the answer out of order: {events:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_forwards_an_earlier_update_before_its_prompt_result() {
    let root = TestRoot::new("update-before-result");
    let marker = format!("fixture-benign-marker-{}", std::process::id());
    let mut proxy = Proxy::spawn(&root, "reply_update_then_exit", &[]);
    let _ = proxy.initialize().await;
    let (session_id, _) = proxy.new_session(&root.path).await;
    let prompt_id = proxy
        .send_request(
            "session/prompt",
            json!({
                "sessionId": session_id,
                "prompt": [{ "type": "text", "text": "update then result" }]
            }),
        )
        .await;
    let working = proxy.read().await;
    assert_eq!(working["method"], json!("session/update"));

    proxy.close_stdin();
    let (status, trailing, stderr) = proxy.finish(EXIT_WATCHDOG).await;
    assert!(status.success(), "{status:?}, stderr={stderr:?}");

    let response = single_response(&trailing, prompt_id);
    assert_eq!(
        response["result"]["stopReason"],
        json!("end_turn"),
        "the recorded peer result must survive shutdown: {trailing:?}"
    );
    let update = trailing
        .iter()
        .position(|message| {
            message.get("method") == Some(&json!("session/update"))
                && message["params"]["update"]["content"]["text"] == json!("before-result")
        })
        .unwrap_or_else(|| {
            panic!("the earlier update was not forwarded before the proxy exited: {trailing:?}")
        });
    let result = trailing
        .iter()
        .position(|message| {
            message.get("id") == Some(&json!(prompt_id))
                && (message.get("result").is_some() || message.get("error").is_some())
        })
        .expect("prompt result in trailing output");
    assert!(
        update < result,
        "the fallback settlement overtook an earlier update: {trailing:?}"
    );
    assert_stderr_is_fixed_codes(&stderr, &marker);

    let events = read_events(&root.record_path());
    assert_eq!(events_named(&events, "session/cancel").len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn in_flight_session_load_completes_and_is_cancelled_once_during_shutdown() {
    let root = TestRoot::new("in-flight-load");
    let marker = format!("fixture-benign-marker-{}", std::process::id());
    let mut proxy = Proxy::spawn(&root, "delayed_load", &[]);
    let _ = proxy.initialize().await;

    let load_id = proxy
        .send_request(
            "session/load",
            json!({
                "sessionId": "fixture-inflight-load",
                "cwd": root.path,
                "mcpServers": []
            }),
        )
        .await;
    // The harness has received the request and is about to write its `{}`
    // success. Close the client input so that success is delivered while the
    // bridge is already settling.
    wait_for_event(&root.record_path(), "session/load");
    proxy.close_stdin();

    let started = Instant::now();
    let (status, trailing, stderr) = proxy.finish(EXIT_WATCHDOG).await;
    assert!(
        started.elapsed() < SHUTDOWN_HARD_BOUND + SHUTDOWN_SCHEDULING_ALLOWANCE,
        "an in-flight setup must settle inside the bounded shutdown: {:?}",
        started.elapsed()
    );
    assert!(status.success(), "{status:?}, stderr={stderr:?}");

    // The harness genuinely answered the load downstream, but a setup whose
    // completion is processed after shutdown is refused deliberately: the SDK
    // notification route proves queue admission, not application receipt of
    // the cancellation.
    let events = read_events(&root.record_path());
    let responded = events_named(&events, "setup_responded");
    assert_eq!(
        responded.len(),
        1,
        "the fixture must have answered the load exactly once: {events:?}"
    );
    assert_eq!(responded[0]["data"]["method"], json!("session/load"));
    assert_eq!(
        responded[0]["data"]["sessionId"],
        json!("fixture-inflight-load")
    );

    let response = single_response(&trailing, load_id);
    assert_eq!(
        response["error"]["code"],
        json!(-32603),
        "the late setup must receive one typed refusal: {response}"
    );
    assert_eq!(
        response["error"]["data"]["method"],
        json!("session/load"),
        "the refusal must stay correlated with the request: {response}"
    );
    assert_eq!(
        response["error"]["data"]["reason"],
        json!("proxy_shutting_down"),
        "the deliberate refusal is not a peer termination: {response}"
    );
    assert_stderr_is_fixed_codes(&stderr, &marker);

    let cancels = events_named(&events, "session/cancel");
    assert_eq!(
        cancels.len(),
        1,
        "the requested load id must be cancelled exactly once: {cancels:?}"
    );
    assert_eq!(
        cancels[0]["data"]["sessionId"],
        json!("fixture-inflight-load")
    );
    assert_eq!(events_named(&events, "session/load").len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn blocked_stdin_keeps_a_late_setup_cancel_away_and_still_refuses_once() {
    let root = TestRoot::new("blocked-late-load");
    let marker = format!("fixture-benign-marker-{}", std::process::id());
    let mut proxy = Proxy::spawn(
        &root,
        "blocked_late_load",
        &[("FAKE_ACP_SPAWN_DESCENDANT", "1")],
    );
    let _ = proxy.initialize().await;
    let events = read_events(&root.record_path());
    let pids = recorded_pids(&events);
    assert!(pids.0.len() >= 2, "expected harness and descendant pids");

    let load_id = proxy
        .send_request(
            "session/load",
            json!({
                "sessionId": "fixture-blocked-load",
                "cwd": root.path,
                "mcpServers": []
            }),
        )
        .await;
    // The fixture records the request before its delay. The client then fills
    // the harness stdin pipe with accepted traffic and stops reading output at
    // the test side, so the synthetic cancel can never reach the application.
    wait_for_event(&root.record_path(), "session/load");
    let payload = "x".repeat(8 * 1024);
    let mut batch = Vec::new();
    batch.push(json!({
        "jsonrpc": "2.0",
        "method": "fixture/block",
        "params": { "reason": "late-setup" }
    }));
    for _ in 0..48 {
        batch.push(json!({
            "jsonrpc": "2.0",
            "method": "fixture/bulk",
            "params": { "payload": payload }
        }));
    }
    proxy.send_batch(&batch).await;

    let started = Instant::now();
    proxy.close_stdin();
    // The delayed answer proves the setup genuinely completed downstream after
    // the shutdown cause.
    wait_for_event(&root.record_path(), "setup_responded");

    let (status, trailing, stderr) = proxy.finish(EXIT_WATCHDOG).await;
    let elapsed = started.elapsed();
    assert!(
        elapsed >= SHUTDOWN_HARD_BOUND
            && elapsed < SHUTDOWN_HARD_BOUND + SHUTDOWN_SCHEDULING_ALLOWANCE,
        "a cancel that cannot reach a blocked harness must end at the one \
         absolute deadline: {elapsed:?}"
    );
    assert!(
        status.success(),
        "the client-facing sink stayed writable, so the fixed refusal is a \
         clean proxy exit: {status:?}, stderr={stderr:?}"
    );
    let response = single_response(&trailing, load_id);
    assert_eq!(response["error"]["code"], json!(-32603));
    assert_eq!(response["error"]["data"]["method"], json!("session/load"));
    assert_eq!(
        response["error"]["data"]["reason"],
        json!("proxy_shutting_down"),
        "exactly one deliberate refusal despite the blocked cancel: {response}"
    );
    assert_stderr_is_fixed_codes(&stderr, &marker);

    let events = read_events(&root.record_path());
    assert_eq!(events_named(&events, "session/load").len(), 1);
    let responded = events_named(&events, "setup_responded");
    assert_eq!(
        responded.len(),
        1,
        "the late setup must genuinely succeed downstream: {events:?}"
    );
    assert_eq!(
        responded[0]["data"]["sessionId"],
        json!("fixture-blocked-load")
    );
    assert!(
        events_named(&events, "session/cancel").is_empty(),
        "the blocked stdin must keep the cancellation away from the harness: {events:?}"
    );
    assert_eq!(events_named(&events, "stdin_blocked").len(), 1);
    for pid in &pids.0 {
        wait_process_gone(*pid);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_flushes_a_pending_result_after_a_paused_client_resumes_reading() {
    let root = TestRoot::new("paused-reader");
    let marker = format!("fixture-benign-marker-{}", std::process::id());
    let mut proxy = Proxy::spawn(&root, "flood", &[]);
    let _ = proxy.initialize().await;
    let (session_id, _) = proxy.new_session(&root.path).await;
    let prompt_id = proxy
        .send_request(
            "session/prompt",
            json!({
                "sessionId": session_id,
                "prompt": [{ "type": "text", "text": "flood then cancel" }]
            }),
        )
        .await;
    let first = proxy.read().await;
    assert_eq!(first["method"], json!("session/update"));
    let first_text = first["params"]["update"]["content"]["text"]
        .as_str()
        .unwrap_or_default();
    assert!(
        first_text.starts_with("flood-000-"),
        "the fixture backlog must start with the first update: {}",
        &first_text[..first_text.len().min(32)]
    );

    // Stop reading for longer than the old one-second flush grace, then resume
    // well inside the absolute hard bound.
    let started = Instant::now();
    proxy.close_stdin();
    tokio::time::sleep(Duration::from_millis(1500)).await;

    let mut result = None;
    while result.is_none() {
        let message = proxy.read().await;
        if message.get("id") == Some(&json!(prompt_id))
            && (message.get("result").is_some() || message.get("error").is_some())
        {
            result = Some(message);
        }
    }
    let result = result.expect("prompt result after resuming");
    assert!(
        started.elapsed() < SHUTDOWN_HARD_BOUND,
        "the physical flush must finish after the reader resumes and before the hard bound"
    );
    let (status, trailing, stderr) = proxy.finish(EXIT_WATCHDOG).await;
    assert!(status.success(), "{status:?}, stderr={stderr:?}");
    assert_eq!(
        result["result"]["stopReason"],
        json!("cancelled"),
        "the pending prompt must settle from the harness answer: {result}"
    );
    let duplicates = trailing
        .iter()
        .filter(|message| {
            message.get("id") == Some(&json!(prompt_id))
                && (message.get("result").is_some() || message.get("error").is_some())
        })
        .count();
    assert_eq!(duplicates, 0, "the pending result was read exactly once");
    assert_stderr_is_fixed_codes(&stderr, &marker);

    let events = read_events(&root.record_path());
    assert_eq!(events_named(&events, "flood_complete").len(), 1);
    assert_eq!(events_named(&events, "session/cancel").len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_without_a_reading_client_reports_failure_not_clean_success() {
    let root = TestRoot::new("blocked-reader");
    let marker = format!("fixture-benign-marker-{}", std::process::id());
    let mut proxy = Proxy::spawn(&root, "flood", &[("FAKE_ACP_SPAWN_DESCENDANT", "1")]);
    let _ = proxy.initialize().await;
    let (session_id, _) = proxy.new_session(&root.path).await;
    let _ = proxy
        .send_request(
            "session/prompt",
            json!({
                "sessionId": session_id,
                "prompt": [{ "type": "text", "text": "never read" }]
            }),
        )
        .await;
    let first = proxy.read().await;
    assert_eq!(first["method"], json!("session/update"));
    let events = read_events(&root.record_path());
    let pids = recorded_pids(&events);

    // The client never reads again. The accepted report backlog cannot drain
    // before the absolute deadline, so the proxy must not claim a clean exit.
    let started = Instant::now();
    proxy.close_stdin();
    let (status, stderr) = proxy.finish_without_stdout(Duration::from_secs(12)).await;
    let elapsed = started.elapsed();
    assert_eq!(
        status.code(),
        Some(1),
        "an unflushed output must be a fixed proxy failure: {status:?}, stderr={stderr:?}"
    );
    assert_eq!(
        String::from_utf8_lossy(&stderr).trim(),
        "acp_proxy_failed",
        "the proxy must emit one fixed diagnostic, not a clean acknowledgement"
    );
    assert!(
        elapsed >= SHUTDOWN_HARD_BOUND,
        "the hard deadline, not an earlier claim, must bound the failed flush: {elapsed:?}"
    );
    assert!(
        elapsed < SHUTDOWN_HARD_BOUND + SHUTDOWN_SCHEDULING_ALLOWANCE,
        "the forced drop must exit within the measured scheduling allowance: {elapsed:?}"
    );
    assert_stderr_is_fixed_codes(&stderr, &marker);
    for pid in &pids.0 {
        wait_process_gone(*pid);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn missing_harness_fails_bounded_with_a_fixed_code() {
    let mut child = Command::new(binary())
        .args([
            "acp",
            "proxy",
            "--",
            "/definitely/missing/rustscript-acp-harness",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn acp proxy with a missing harness");
    drop(child.stdin.take());
    let output = tokio::time::timeout(Duration::from_secs(10), child.wait_with_output())
        .await
        .expect("missing harness handling must be bounded")
        .expect("wait for acp proxy");
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty(), "stdout must stay protocol-only");
    assert_eq!(
        String::from_utf8_lossy(&output.stderr).trim(),
        "acp_harness_unavailable"
    );
}

#[test]
fn acp_proxy_cli_keeps_the_harness_argv_exact_and_documents_read_only() {
    use rustscript_agent::cli::{CliError, CliInvocation, parse_cli_args};

    let invocation = parse_cli_args(
        [
            "acp",
            "proxy",
            "--read-only",
            "--",
            "/opt/fixture-harness",
            "--flag",
            "hello world",
            "--acp",
        ]
        .map(OsString::from),
    )
    .expect("valid acp proxy invocation");
    let CliInvocation::AcpProxy(config) = invocation else {
        panic!("acp proxy parsed as the wrong command");
    };
    assert_eq!(config.command(), Path::new("/opt/fixture-harness"));
    assert_eq!(
        config.arguments(),
        &[
            "--flag".to_owned(),
            "hello world".to_owned(),
            "--acp".to_owned()
        ]
    );
    assert!(config.read_only());

    assert!(matches!(
        parse_cli_args(["acp", "--help"].map(OsString::from)),
        Ok(CliInvocation::Help)
    ));
    let usage = rustscript_agent::cli::cli_usage();
    assert!(
        usage.contains("acp proxy [--read-only] -- HARNESS"),
        "the ACP proxy shape must stay documented: {usage}"
    );
    assert!(
        usage.contains("--read-only selects the read-only profile for injected RustScript tools"),
        "--read-only must document its scope: {usage}"
    );
    for invalid in [
        vec!["acp", "proxy"],
        vec![
            "acp",
            "proxy",
            "--read-only",
            "--read-only",
            "--",
            "/bin/true",
        ],
        vec!["acp", "proxy", "--unknown", "--", "/bin/true"],
        vec!["acp", "proxy", "--"],
        vec!["acp", "unknown"],
    ] {
        assert_eq!(
            parse_cli_args(invalid.into_iter().map(OsString::from)),
            Err(CliError::InvalidArguments),
            "ambiguous ACP CLI form must be rejected"
        );
    }

    assert!(matches!(
        parse_cli_args(["auth", "status"].map(OsString::from)),
        Ok(CliInvocation::Auth(_))
    ));
    assert!(matches!(
        parse_cli_args(
            [
                "tools",
                "serve",
                "--stdio",
                "--workspace",
                "/fixture/workspace"
            ]
            .map(OsString::from)
        ),
        Ok(CliInvocation::ToolsServe(_))
    ));
}

#[test]
fn acp_proxy_config_enforces_bounded_harness_argv() {
    use rustscript_agent::acp::config::{
        AcpProxyConfig, MAX_HARNESS_ARGUMENT_BYTES, MAX_HARNESS_ARGUMENTS, MAX_HARNESS_ARGV_BYTES,
    };

    assert!(
        AcpProxyConfig::new(PathBuf::new(), Vec::new(), false).is_err(),
        "an empty harness command is invalid"
    );
    assert!(
        AcpProxyConfig::new(
            PathBuf::from("/bin/true"),
            vec!["ok".to_owned(); MAX_HARNESS_ARGUMENTS + 1],
            false
        )
        .is_err()
    );
    assert!(
        AcpProxyConfig::new(
            PathBuf::from("/bin/true"),
            vec!["x".repeat(MAX_HARNESS_ARGUMENT_BYTES + 1)],
            false
        )
        .is_err()
    );
    assert!(
        AcpProxyConfig::new(
            PathBuf::from("/bin/true"),
            vec![
                "x".repeat(MAX_HARNESS_ARGUMENT_BYTES);
                MAX_HARNESS_ARGV_BYTES / MAX_HARNESS_ARGUMENT_BYTES + 1
            ],
            false
        )
        .is_err()
    );
    let valid = AcpProxyConfig::new(PathBuf::from("/bin/true"), vec![], true)
        .expect("valid bounded config");
    assert!(valid.read_only());
}

const RESOURCE_LINE_BYTES: usize = 1024 * 1024;

#[tokio::test]
async fn resource_client_line_limit_is_checked_before_newline() {
    let root = TestRoot::new("client-line-limit");
    let mut proxy = Proxy::spawn(&root, "normal", &[]);
    let _ = proxy.initialize().await;
    let head = br#"{"jsonrpc":"2.0","id":43,"method":"fixture/echo","params":{"text":""#;
    let tail = b"\"}}";
    let mut line = head.to_vec();
    line.resize(RESOURCE_LINE_BYTES - tail.len(), b'x');
    line.extend_from_slice(tail);
    line.push(b'\n');
    proxy
        .stdin
        .as_mut()
        .unwrap()
        .write_all(&line)
        .await
        .unwrap();
    assert_eq!(proxy.read_response(43).await.0["error"]["code"], -32601);

    line.pop();
    line.push(b' ');
    proxy
        .stdin
        .as_mut()
        .unwrap()
        .write_all(&line)
        .await
        .unwrap();
    // Leave stdin open: the proxy must not wait for LF or EOF.
    let (status, trailing, stderr) = proxy.finish(Duration::from_secs(8)).await;
    assert!(!status.success());
    assert!(trailing.is_empty());
    assert_eq!(stderr, b"acp_proxy_failed\n");
}

#[tokio::test]
async fn resource_harness_line_limit_is_checked_before_newline() {
    let root = TestRoot::new("harness-line-limit");
    let mut proxy = Proxy::spawn(&root, "normal", &[]);
    let _ = proxy.initialize().await;
    let accepted = exchange(
        &mut proxy,
        json!(9),
        "fixture/wire_size",
        &json!({
            "bytes": RESOURCE_LINE_BYTES, "newline": true,
        }),
    )
    .await;
    assert!(accepted["result"]["text"].as_str().unwrap().len() > RESOURCE_LINE_BYTES - 100);
    let pids = recorded_pids(&read_events(&root.record_path()));
    let id = proxy
        .send_request(
            "fixture/wire_size",
            json!({
                "bytes": RESOURCE_LINE_BYTES + 1, "newline": false,
            }),
        )
        .await;
    let (status, trailing, stderr) = proxy.finish(Duration::from_secs(8)).await;
    assert!(!status.success());
    assert_eq!(stderr, b"acp_harness_exited\n");
    assert!(single_response(&trailing, id).get("error").is_some());
    for pid in &pids.0 {
        wait_process_gone(*pid);
    }
}

#[tokio::test]
async fn resource_malformed_input_stops_without_reflecting_raw_data() {
    for invalid in [
        "{\"provider\":\"synthetic-provider-secret\"\n",
        "{\"jsonrpc\":\"not-2.0\",\"id\":17,\"method\":\"fixture/noop\"}\n",
    ] {
        let root = TestRoot::new("parse-error");
        let mut proxy = Proxy::spawn(&root, "normal", &[]);
        let _ = proxy.initialize().await;
        proxy
            .stdin
            .as_mut()
            .unwrap()
            .write_all(invalid.as_bytes())
            .await
            .unwrap();
        let (status, trailing, stderr) = proxy.finish(Duration::from_secs(8)).await;
        assert!(!status.success());
        assert_eq!(stderr, b"acp_proxy_failed\n");
        assert!(
            trailing.is_empty(),
            "malformed bytes must never be reflected"
        );
    }
}

#[tokio::test]
async fn resource_duplicate_active_id_stops_before_forwarding_the_second_request() {
    let root = TestRoot::new("duplicate-request-id");
    let mut proxy = Proxy::spawn(&root, "normal", &[]);
    let _ = proxy.initialize().await;
    let id = proxy
        .send_request("fixture/hold", json!({ "barrier": true }))
        .await;
    wait_for_event(&root.record_path(), "held_barrier");
    proxy
        .send(json!({ "jsonrpc": "2.0", "id": id, "method": "fixture/noop" }))
        .await;
    let (status, trailing, stderr) = proxy.finish(Duration::from_secs(8)).await;
    assert!(!status.success());
    assert_eq!(stderr, b"acp_proxy_failed\n");
    assert!(single_response(&trailing, id).get("error").is_some());
    assert!(events_named(&read_events(&root.record_path()), "unsupported_request").is_empty());
}

#[tokio::test]
async fn resource_same_number_in_opposite_directions_is_independent_and_reusable() {
    let root = TestRoot::new("request-id-overlap");
    let mut proxy = Proxy::spawn(&root, "numeric_overlap", &[]);
    let _ = proxy.initialize().await;
    for value in ["first", "second"] {
        proxy
            .send(json!({ "jsonrpc": "2.0", "id": 71, "method": "fixture/hold" }))
            .await;
        let reverse = proxy.read().await;
        assert_eq!(reverse["method"], "fixture/client_request");
        proxy
            .respond(&reverse["id"], json!({ "echo": value }))
            .await;
        let (forward, _) = proxy.read_response(71).await;
        assert_eq!(forward["result"]["peerResult"]["echo"], value);
    }
    proxy.close_stdin();
    let (status, trailing, stderr) = proxy.finish(EXIT_WATCHDOG).await;
    assert!(status.success());
    assert!(trailing.is_empty() && stderr.is_empty());
    assert_eq!(
        events_named(&read_events(&root.record_path()), "numeric_response").len(),
        2
    );
}

#[tokio::test]
async fn resource_notification_receipts_preserve_params_and_fifo_on_the_wire() {
    let root = TestRoot::new("notification-receipts");
    let mut proxy = Proxy::spawn(&root, "normal", &[]);
    let _ = proxy.initialize().await;
    let params = [
        Value::Null,
        json!({"_meta": {"fixture": "ordinary"}, "extra": ["value"]}),
        json!(["rustscript-acp-write-receipt", 77]),
    ];
    for value in &params {
        proxy
            .send_notification("fixture/notice", value.clone())
            .await;
    }
    let barrier = proxy.send_request("fixture/barrier", json!({})).await;
    assert_eq!(
        proxy.read_response(barrier).await.0["error"]["code"],
        -32601
    );
    proxy.close_stdin();
    let (status, trailing, stderr) = proxy.finish(EXIT_WATCHDOG).await;
    assert!(status.success() && trailing.is_empty() && stderr.is_empty());
    let events = read_events(&root.record_path());
    let observed: Vec<_> = events_named(&events, "unsupported_request")
        .into_iter()
        .map(|event| (&event["data"]["method"], &event["data"]["params"]))
        .collect();
    assert_eq!(
        observed,
        vec![
            (&json!("fixture/notice"), &params[0]),
            (&json!("fixture/notice"), &params[1]),
            (&json!("fixture/notice"), &params[2]),
            (&json!("fixture/barrier"), &json!({})),
        ]
    );
}

#[tokio::test]
async fn resource_pending_window_releases_on_reply_and_settles_the_accepted_prefix() {
    const WINDOW: i64 = 1024;
    let root = TestRoot::new("pending-window");
    let mut proxy = Proxy::spawn(&root, "normal", &[]);
    let _ = proxy.initialize().await;
    let requests = (1..=WINDOW)
        .map(|id| {
            json!({
                "jsonrpc": "2.0", "id": id, "method": "fixture/hold",
                "params": { "barrier": id == WINDOW },
            })
        })
        .collect::<Vec<_>>();
    proxy.send_batch(&requests).await;
    wait_for_event(&root.record_path(), "held_barrier");
    proxy.send_notification("fixture/release", json!({})).await;
    assert_eq!(proxy.read_response(1).await.0["result"]["released"], true);
    proxy
        .send(json!({ "jsonrpc": "2.0", "id": 1, "method": "fixture/hold" }))
        .await;
    proxy
        .send(json!({ "jsonrpc": "2.0", "id": WINDOW + 1, "method": "fixture/noop" }))
        .await;
    let mut out = String::new();
    tokio::time::timeout(
        Duration::from_secs(8),
        proxy.stdout.as_mut().unwrap().read_to_string(&mut out),
    )
    .await
    .unwrap()
    .unwrap();
    let drained = out
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .collect::<Vec<_>>();
    let (status, trailing, stderr) = proxy.finish(EXIT_WATCHDOG).await;
    assert!(!status.success());
    assert_eq!(stderr, b"acp_proxy_failed\n");
    assert!(trailing.is_empty());
    assert_eq!(drained.len(), WINDOW as usize);
    for id in 1..=WINDOW {
        assert!(single_response(&drained, id).get("error").is_some());
    }
    assert!(events_named(&read_events(&root.record_path()), "unsupported_request").is_empty());
}

#[tokio::test]
async fn resource_session_capacity_includes_setup_and_reuses_existing_identity() {
    let root = TestRoot::new("session-capacity");
    let mut proxy = Proxy::spawn(&root, "normal", &[]);
    let _ = proxy.initialize().await;
    for _ in 0..31 {
        proxy.new_session(&root.path).await;
    }
    let held = proxy
        .send_request(
            "session/new",
            json!({
                "cwd": root.path, "mcpServers": [], "_meta": { "hold": true },
            }),
        )
        .await;
    wait_for_event(&root.record_path(), "setup_held");
    let refused = exchange(
        &mut proxy,
        json!(70),
        "session/load",
        &json!({
            "sessionId": "not-admitted", "cwd": root.path, "mcpServers": [],
        }),
    )
    .await;
    assert_eq!(refused["error"]["data"]["reason"], "proxy_session_limit");
    for method in ["session/load", "session/resume"] {
        let response = exchange(
            &mut proxy,
            json!(70),
            method,
            &json!({
                "sessionId": "fixture-session-1", "cwd": root.path, "mcpServers": [],
            }),
        )
        .await;
        assert!(response.get("result").is_some());
    }
    proxy.send_notification("fixture/release", json!({})).await;
    assert!(proxy.read_response(held).await.0.get("result").is_some());
    assert_eq!(proxy.new_session(&root.path).await.0, "fixture-session-32");
    let refused = exchange(
        &mut proxy,
        json!(70),
        "session/new",
        &json!({
            "cwd": root.path, "mcpServers": [],
        }),
    )
    .await;
    assert_eq!(refused["error"]["data"]["reason"], "proxy_session_limit");
    let events = finish_session_mcp(proxy, &root).await;
    assert_eq!(events_named(&events, "session/cancel").len(), 32);
    assert_eq!(events_named(&events, "setup_wire").len(), 35);
}

#[tokio::test]
async fn resource_stderr_is_drained_without_leaking_child_environment() {
    let root = TestRoot::new("stderr-bounded");
    let marker = "fake-credential-not-for-diagnostics";
    let mut proxy = Proxy::spawn(&root, "exit_on_prompt", &[("FAKE_ACP_DUMMY_AUTH", marker)]);
    let _ = proxy.initialize().await;
    let (session, _) = proxy.new_session(&root.path).await;
    assert_eq!(
        exchange(&mut proxy, json!(70), "fixture/stderr", &json!({})).await["result"]["drained"],
        true
    );
    let id = proxy
        .send_request(
            "session/prompt",
            json!({ "sessionId": session, "prompt": [] }),
        )
        .await;
    let (status, trailing, stderr) = proxy.finish(EXIT_WATCHDOG).await;
    assert!(!status.success());
    assert_eq!(stderr, b"acp_harness_exited\n");
    assert!(single_response(&trailing, id).get("error").is_some());
}

/// The readiness decisions are timing-sensitive inside `run_proxy`'s foreground
/// and cannot be produced deterministically through a packaged process: a
/// missing harness fails during spawn, before the client can be guaranteed to
/// have one request queued. `acp_proxy_bridge` compiles the real bridge source
/// into this test binary and drives `drive_upstream` with an owned readiness
/// channel instead of reimplementing its phases. The packaged cases above still
/// cover the observable ordering and lifecycle of the binary.
#[allow(dead_code)]
#[path = "acp_proxy_bridge/mod.rs"]
mod internal_bridge;
