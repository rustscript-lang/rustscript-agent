//! Real MCP transport behavior over in-memory duplex streams.
//!
//! Every test drives the official `rmcp` server lifecycle through
//! `RustScriptToolServer::serve_with_shutdown`, so initialization, framing,
//! `tools/list`, `tools/call`, notifications, and EOF are exercised on the
//! same code path as the packaged stdio binary.

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use rustscript_agent::mcp::ToolProfile;
use rustscript_agent::mcp::catalog;
use rustscript_agent::mcp::executor::{
    McpToolExecutor, McpToolExecutorConfig, McpToolExecutorError,
};
use rustscript_agent::mcp::result;
use rustscript_agent::mcp::server::{
    ERROR_CODE_DATA_KEY, REPLAY_DATA_KEY, RETAINED_ERROR_CODE, RustScriptToolServer, SERVER_NAME,
    TERMINAL_DATA_KEY, ToolServerOutcome, ToolServerQuit, executor_error_to_mcp_error,
};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream, ReadHalf, WriteHalf};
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
            "mcp-server-{label}-{}-{sequence}",
            std::process::id()
        ));
        let root = parent.join("workspace");
        fs::create_dir_all(&root).expect("create mcp server fixture");
        Self { parent, root }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.parent);
    }
}

fn executor(root: &PathBuf) -> Arc<McpToolExecutor> {
    Arc::new(
        McpToolExecutor::new(McpToolExecutorConfig::new(root))
            .unwrap_or_else(|error| panic!("construct standalone executor: {error}")),
    )
}

fn read_only_executor(root: &PathBuf) -> Arc<McpToolExecutor> {
    Arc::new(
        McpToolExecutor::new(McpToolExecutorConfig::new(root).with_profile(ToolProfile::ReadOnly))
            .unwrap_or_else(|error| panic!("construct read-only executor: {error}")),
    )
}

struct Client {
    reader: BufReader<ReadHalf<DuplexStream>>,
    writer: WriteHalf<DuplexStream>,
    next_id: i64,
    buffered: Vec<Value>,
}

impl Client {
    fn new(stream: DuplexStream) -> Self {
        let (reader, writer) = tokio::io::split(stream);
        Self {
            reader: BufReader::new(reader),
            writer,
            next_id: 1,
            buffered: Vec::new(),
        }
    }

    async fn send(&mut self, message: Value) {
        let mut line = serde_json::to_vec(&message).expect("serialize client message");
        line.push(b'\n');
        self.writer
            .write_all(&line)
            .await
            .expect("write client message");
        self.writer.flush().await.expect("flush client message");
    }

    async fn send_raw(&mut self, line: &str) {
        self.writer
            .write_all(line.as_bytes())
            .await
            .expect("write raw client bytes");
        self.writer.flush().await.expect("flush raw client bytes");
    }

    async fn next_message(&mut self) -> Option<Value> {
        let mut line = String::new();
        let read = tokio::time::timeout(Duration::from_secs(10), self.reader.read_line(&mut line))
            .await
            .ok()?
            .ok()?;
        if read == 0 {
            return None;
        }
        Some(serde_json::from_str(line.trim_end()).expect("server emitted non-JSON stdout"))
    }

    async fn next_message_within(&mut self, timeout: Duration) -> Option<Value> {
        let mut line = String::new();
        let read = tokio::time::timeout(timeout, self.reader.read_line(&mut line))
            .await
            .ok()?
            .ok()?;
        if read == 0 {
            return None;
        }
        Some(serde_json::from_str(line.trim_end()).expect("server emitted non-JSON stdout"))
    }

    fn allocate_id(&mut self) -> i64 {
        let id = self.next_id;
        self.next_id += 1;
        id
    }

    async fn request(&mut self, method: &str, params: Value) -> Value {
        let id = self.allocate_id();
        self.send(json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        }))
        .await;
        self.response_for(id).await
    }

    async fn request_without_params(&mut self, method: &str) -> Value {
        let id = self.allocate_id();
        self.send(json!({"jsonrpc": "2.0", "id": id, "method": method}))
            .await;
        self.response_for(id).await
    }

    async fn notify(&mut self, method: &str, params: Value) {
        self.send(json!({"jsonrpc": "2.0", "method": method, "params": params}))
            .await;
    }

    async fn response_for(&mut self, id: i64) -> Value {
        if let Some(position) = self
            .buffered
            .iter()
            .position(|message| message.get("id") == Some(&json!(id)))
        {
            return self.buffered.remove(position);
        }
        loop {
            let message = self
                .next_message()
                .await
                .unwrap_or_else(|| panic!("server closed before responding to id {id}"));
            if message.get("id") == Some(&json!(id)) {
                return message;
            }
            self.buffered.push(message);
        }
    }

    async fn initialize(&mut self) -> Value {
        let response = self
            .request(
                "initialize",
                json!({
                    "protocolVersion": "2025-06-18",
                    "capabilities": {},
                    "clientInfo": {"name": "mcp-tool-transport-tests", "version": "1"},
                }),
            )
            .await;
        self.notify("notifications/initialized", json!({})).await;
        response
    }
}

struct RunningServer {
    client: Client,
    task: JoinHandle<Result<ToolServerOutcome, rustscript_agent::mcp::server::ToolServerError>>,
}

fn success_message(message: &Value) -> &Value {
    message
        .get("result")
        .unwrap_or_else(|| panic!("expected a result, got {message}"))
}

fn error_message(message: &Value) -> &Value {
    message
        .get("error")
        .unwrap_or_else(|| panic!("expected an error, got {message}"))
}

fn tool_result(message: &Value) -> &Value {
    let result = success_message(message);
    assert!(
        result.get("isError").is_some(),
        "tools/call must return a CallToolResult: {message}"
    );
    result
}

fn tool_text(result: &Value) -> String {
    result["content"]
        .as_array()
        .expect("content blocks")
        .iter()
        .filter_map(|block| block.get("text").and_then(Value::as_str))
        .collect::<Vec<_>>()
        .join("\n")
}

fn error_code_of(result: &Value) -> Option<&str> {
    result["_meta"][result::ERROR_CODE_META_KEY].as_str()
}

// The helper above is intentionally explicit: the server side of a duplex
// pair is split into independent read and write halves, and the client keeps
// the other half of the same pair.
async fn serve_pair(server: RustScriptToolServer) -> RunningServer {
    let (server_io, client_io) = tokio::io::duplex(64 * 1024);
    let (server_reader, server_writer) = tokio::io::split(server_io);
    let client = Client::new(client_io);
    let task = tokio::spawn(server.serve_with_shutdown(server_reader, server_writer, None));
    RunningServer { client, task }
}

/// Test-only hold at the executor's pre-admission observation point.
#[cfg(feature = "workspace-io-fault")]
#[derive(Default)]
struct PreAdmissionGate {
    state: std::sync::Mutex<(bool, bool)>,
    changed: std::sync::Condvar,
}

#[cfg(feature = "workspace-io-fault")]
impl PreAdmissionGate {
    fn mark_started(&self) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.0 = true;
        self.changed.notify_all();
    }

    fn started(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .0
    }

    fn wait_released(&self) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        while !state.1 {
            state = self
                .changed
                .wait(state)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
        }
    }

    fn release(&self) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.1 = true;
        self.changed.notify_all();
    }
}

#[tokio::test]
async fn initialize_negotiates_the_protocol_and_advertises_only_tools() {
    let fixture = Fixture::new("initialize");
    let server = RustScriptToolServer::from_executor(executor(&fixture.root)).expect("server");
    let mut running = serve_pair(server).await;

    let response = running.client.initialize().await;
    let result = success_message(&response);

    assert_eq!(result["protocolVersion"], json!("2025-06-18"));
    assert_eq!(result["capabilities"], json!({"tools": {}}));
    assert_eq!(result["serverInfo"]["name"], json!(SERVER_NAME));
    assert_eq!(
        result["serverInfo"]["version"],
        json!(env!("CARGO_PKG_VERSION"))
    );
    assert!(
        result["capabilities"].get("resources").is_none(),
        "the tool server must not advertise resources: {result}"
    );
    assert!(
        result["capabilities"].get("prompts").is_none(),
        "the tool server must not advertise prompts: {result}"
    );

    drop(running.client);
    let outcome = tokio::time::timeout(Duration::from_secs(10), running.task)
        .await
        .expect("server exited on EOF")
        .expect("server task");
    let outcome = outcome.expect("clean serve");
    assert_eq!(outcome.quit, ToolServerQuit::Closed);
    assert!(outcome.cleanup.is_clean(), "outcome={outcome:?}");
}

#[tokio::test]
async fn tools_list_matches_the_admitted_registry_catalog_exactly() {
    let fixture = Fixture::new("list");
    let executor = executor(&fixture.root);
    let expected = catalog::catalog_from_registry(executor.registry(), executor.profile())
        .expect("catalog from executor");
    let server = RustScriptToolServer::from_executor(Arc::clone(&executor)).expect("server");
    let mut running = serve_pair(server).await;
    running.client.initialize().await;

    let response = running.client.request("tools/list", json!({})).await;
    let tools = success_message(&response)["tools"]
        .as_array()
        .expect("tools array")
        .clone();
    assert_eq!(tools.len(), expected.len());
    for (wire, expected) in tools.iter().zip(expected.iter()) {
        assert_eq!(
            wire,
            &serde_json::to_value(expected).expect("serialize expected tool"),
            "tools/list must copy the descriptor exactly"
        );
    }

    let names: Vec<&str> = tools
        .iter()
        .map(|tool| tool["name"].as_str().expect("tool name"))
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

    let read_file = &tools[0];
    assert_eq!(read_file["annotations"]["readOnlyHint"], json!(true));
    assert_eq!(read_file["annotations"]["openWorldHint"], json!(false));
    assert_eq!(read_file["_meta"][catalog::RISK_META_KEY], json!("read"));
    assert_eq!(
        read_file["_meta"][catalog::TOOLSET_META_KEY],
        json!("coding")
    );
    assert_eq!(
        read_file["inputSchema"],
        executor
            .registry()
            .descriptor("read_file")
            .expect("read_file descriptor")
            .schema
    );

    let terminal = tools
        .iter()
        .find(|tool| tool["name"] == json!("terminal"))
        .expect("terminal tool");
    assert_eq!(terminal["annotations"]["openWorldHint"], json!(true));
    assert_eq!(terminal["annotations"]["readOnlyHint"], json!(false));

    drop(running.client);
    let _ = tokio::time::timeout(Duration::from_secs(10), running.task).await;
}

#[tokio::test]
async fn read_only_profile_lists_only_its_read_risk_tools() {
    let fixture = Fixture::new("read-only-list");
    let server =
        RustScriptToolServer::from_executor(read_only_executor(&fixture.root)).expect("server");
    let mut running = serve_pair(server).await;
    running.client.initialize().await;

    let response = running.client.request("tools/list", json!({})).await;
    let names: Vec<String> = success_message(&response)["tools"]
        .as_array()
        .expect("tools array")
        .iter()
        .map(|tool| tool["name"].as_str().expect("tool name").to_string())
        .collect();
    assert_eq!(
        names,
        vec!["read_file".to_string(), "search_files".to_string()]
    );

    drop(running.client);
    let _ = tokio::time::timeout(Duration::from_secs(10), running.task).await;
}

#[tokio::test]
async fn tools_call_read_file_round_trips_the_canonical_result() {
    let fixture = Fixture::new("read-call");
    fs::write(fixture.root.join("hello.txt"), "hello\n").expect("write fixture file");
    let server = RustScriptToolServer::from_executor(executor(&fixture.root)).expect("server");
    let mut running = serve_pair(server).await;
    running.client.initialize().await;

    let response = running
        .client
        .request(
            "tools/call",
            json!({"name": "read_file", "arguments": {"path": "hello.txt"}}),
        )
        .await;
    let result = tool_result(&response);

    assert_eq!(result["isError"], json!(false));
    assert_eq!(tool_text(result), "hello\n");
    assert_eq!(
        result["structuredContent"],
        json!({"offset": 1, "line_count": 1})
    );
    assert_eq!(result["_meta"][result::TRUNCATED_META_KEY], json!(false));
    assert_eq!(result["_meta"][result::ARTIFACTS_META_KEY], json!([]));

    drop(running.client);
    let _ = tokio::time::timeout(Duration::from_secs(10), running.task).await;
}

#[tokio::test]
async fn coding_profile_writes_and_patches_workspace_files() {
    let fixture = Fixture::new("write-patch");
    let server = RustScriptToolServer::from_executor(executor(&fixture.root)).expect("server");
    let mut running = serve_pair(server).await;
    running.client.initialize().await;

    let write = running
        .client
        .request(
            "tools/call",
            json!({"name": "write_file", "arguments": {"path": "notes.txt", "content": "one\n"}}),
        )
        .await;
    assert_eq!(tool_result(&write)["isError"], json!(false));
    assert_eq!(
        fs::read_to_string(fixture.root.join("notes.txt")).expect("written file"),
        "one\n"
    );

    let patch = running
        .client
        .request(
            "tools/call",
            json!({
                "name": "patch",
                "arguments": {"path": "notes.txt", "old_string": "one\n", "new_string": "two\n"}
            }),
        )
        .await;
    assert_eq!(tool_result(&patch)["isError"], json!(false));
    assert_eq!(
        fs::read_to_string(fixture.root.join("notes.txt")).expect("patched file"),
        "two\n"
    );

    drop(running.client);
    let outcome = tokio::time::timeout(Duration::from_secs(10), running.task)
        .await
        .expect("server exited on EOF")
        .expect("server task")
        .expect("clean serve");
    assert!(outcome.cleanup.is_clean(), "outcome={outcome:?}");
}

#[tokio::test]
async fn terminal_and_process_preserve_the_owned_handle_lifecycle() {
    let fixture = Fixture::new("process-lifecycle");
    let executor = executor(&fixture.root);
    let server = RustScriptToolServer::from_executor(Arc::clone(&executor)).expect("server");
    let mut running = serve_pair(server).await;
    running.client.initialize().await;

    let spawn = running
        .client
        .request(
            "tools/call",
            json!({
                "name": "terminal",
                "arguments": {
                    "argv": ["/bin/sh", "-c", "printf process-ready"],
                    "background": true
                }
            }),
        )
        .await;
    let spawn = tool_result(&spawn);
    assert_eq!(spawn["isError"], json!(false));
    assert_eq!(spawn["structuredContent"]["background"], json!(true));
    let process_id = spawn["structuredContent"]["process_id"]
        .as_str()
        .expect("background terminal returns a process id")
        .to_string();
    assert_eq!(executor.process_table_len(), 1);

    let wait = running
        .client
        .request(
            "tools/call",
            json!({
                "name": "process",
                "arguments": {"action": "wait", "process_id": process_id, "timeout_ms": 3000}
            }),
        )
        .await;
    let wait = tool_result(&wait);
    assert_eq!(wait["isError"], json!(false));
    assert!(
        tool_text(wait).contains("process-ready"),
        "wait content={:?}",
        tool_text(wait)
    );

    let kill = running
        .client
        .request(
            "tools/call",
            json!({
                "name": "process",
                "arguments": {"action": "kill", "process_id": process_id}
            }),
        )
        .await;
    assert_eq!(tool_result(&kill)["isError"], json!(false));

    drop(running.client);
    let outcome = tokio::time::timeout(Duration::from_secs(10), running.task)
        .await
        .expect("server exited on EOF")
        .expect("server task")
        .expect("clean serve");
    assert!(outcome.cleanup.is_clean(), "outcome={outcome:?}");
    assert!(executor.is_closed());
}

#[tokio::test]
async fn read_only_profile_rejects_write_and_execute_before_any_effect() {
    let fixture = Fixture::new("read-only-refusal");
    let executor = read_only_executor(&fixture.root);
    let server = RustScriptToolServer::from_executor(Arc::clone(&executor)).expect("server");
    let mut running = serve_pair(server).await;
    running.client.initialize().await;

    let write = running
        .client
        .request(
            "tools/call",
            json!({"name": "write_file", "arguments": {"path": "blocked.txt", "content": "nope\n"}}),
        )
        .await;
    let write = error_message(&write);
    assert_eq!(write["code"], json!(-32602));
    assert_eq!(write["data"][ERROR_CODE_DATA_KEY], json!("disabled_tool"));
    assert_eq!(write["data"][TERMINAL_DATA_KEY], json!(true));
    assert!(!fixture.root.join("blocked.txt").exists());

    let terminal = running
        .client
        .request(
            "tools/call",
            json!({"name": "terminal", "arguments": {"argv": ["/bin/true"]}}),
        )
        .await;
    let terminal = error_message(&terminal);
    assert_eq!(
        terminal["data"][ERROR_CODE_DATA_KEY],
        json!("disabled_tool")
    );

    assert_eq!(executor.admitted_call_count(), 0);
    assert_eq!(executor.process_table_len(), 0);

    drop(running.client);
    let _ = tokio::time::timeout(Duration::from_secs(10), running.task).await;
}

#[tokio::test]
async fn path_escape_and_disallowed_process_cwd_fail_with_typed_tool_errors() {
    let fixture = Fixture::new("path-escape");
    fs::write(
        fixture.parent.join("outside-secret.txt"),
        "outside-secret\n",
    )
    .expect("write outside fixture");
    let server = RustScriptToolServer::from_executor(executor(&fixture.root)).expect("server");
    let mut running = serve_pair(server).await;
    running.client.initialize().await;

    let read = running
        .client
        .request(
            "tools/call",
            json!({"name": "read_file", "arguments": {"path": "../outside-secret.txt"}}),
        )
        .await;
    let read = tool_result(&read);
    assert_eq!(read["isError"], json!(true));
    assert_eq!(error_code_of(read), Some("path_denied"));
    assert!(!tool_text(read).contains("outside-secret"));

    let terminal = running
        .client
        .request(
            "tools/call",
            json!({"name": "terminal", "arguments": {"argv": ["/bin/true"], "cwd": "../"}}),
        )
        .await;
    let terminal = tool_result(&terminal);
    assert_eq!(terminal["isError"], json!(true));
    assert_eq!(error_code_of(terminal), Some("invalid_cwd"));

    drop(running.client);
    let _ = tokio::time::timeout(Duration::from_secs(10), running.task).await;
}

#[tokio::test]
async fn malformed_messages_are_bounded_and_do_not_kill_the_session() {
    let fixture = Fixture::new("malformed");
    let server = RustScriptToolServer::from_executor(executor(&fixture.root)).expect("server");
    let mut running = serve_pair(server).await;
    running.client.initialize().await;

    // Invalid JSON syntax is ignored by the official transport.
    running.client.send_raw("this is not json\n").await;
    let ping = running.client.request_without_params("ping").await;
    assert_eq!(success_message(&ping), &json!({}));

    // Well-formed JSON that is not a valid JSON-RPC request receives the
    // protocol Invalid Request error with a null id and the session survives.
    running
        .client
        .send(json!({"jsonrpc": "2.0", "id": 90, "method": 3}))
        .await;
    let invalid = running
        .client
        .next_message()
        .await
        .expect("invalid request response");
    assert_eq!(error_message(&invalid)["code"], json!(-32600));
    assert_eq!(invalid["id"], Value::Null);

    let ping = running.client.request_without_params("ping").await;
    assert_eq!(success_message(&ping), &json!({}));

    drop(running.client);
    let _ = tokio::time::timeout(Duration::from_secs(10), running.task).await;
}

#[tokio::test]
async fn cancelled_notification_stops_the_running_call_and_keeps_the_session_alive() {
    let fixture = Fixture::new("cancel");
    let executor = executor(&fixture.root);
    let server = RustScriptToolServer::from_executor(Arc::clone(&executor)).expect("server");
    let mut running = serve_pair(server).await;
    running.client.initialize().await;

    let id = running.client.allocate_id();
    running
        .client
        .send(json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": {
                "name": "terminal",
                "arguments": {
                    "argv": ["/bin/sh", "-c", "sleep 30; printf done > cancelled-marker.txt"]
                }
            }
        }))
        .await;

    let admitted = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if executor.admitted_call_count() == 1 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert!(admitted.is_ok(), "the call was never admitted");

    running
        .client
        .notify(
            "notifications/cancelled",
            json!({"requestId": id, "reason": "test cancellation"}),
        )
        .await;

    let stopped = tokio::time::timeout(Duration::from_secs(8), async {
        loop {
            if executor.process_table_len() == 0 && executor.open_token_count() == 0 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    assert!(stopped.is_ok(), "cancellation did not stop the owned child");

    // The SDK drops the response for a cancelled request; nothing else is sent.
    assert!(
        running
            .client
            .next_message_within(Duration::from_millis(500))
            .await
            .is_none(),
        "a cancelled call must not emit a late response"
    );
    assert!(!fixture.root.join("cancelled-marker.txt").exists());

    let ping = running.client.request_without_params("ping").await;
    assert_eq!(success_message(&ping), &json!({}));

    drop(running.client);
    let outcome = tokio::time::timeout(Duration::from_secs(10), running.task)
        .await
        .expect("server exited on EOF")
        .expect("server task")
        .expect("clean serve");
    assert!(outcome.cleanup.is_clean(), "outcome={outcome:?}");
}

/// A cancellation that arrives while the worker is still queued must be
/// recorded at the executor before admission, so releasing the worker cannot
/// execute the effect and then have the SDK silently suppress the reply.
#[cfg(feature = "workspace-io-fault")]
#[tokio::test]
async fn cancellation_before_admission_is_durable_and_prevents_the_effect() {
    let fixture = Fixture::new("cancel-before-admission");
    let executor = executor(&fixture.root);
    let gate = Arc::new(PreAdmissionGate::default());
    let observed = Arc::clone(&gate);
    executor.set_pre_admission_observer_for_test(Arc::new(move |call_id: &str| {
        if call_id.starts_with("mcp-call-") {
            observed.mark_started();
            observed.wait_released();
        }
    }));
    let server = RustScriptToolServer::from_executor(Arc::clone(&executor))
        .expect("server")
        .with_cancel_grace_for_test(Duration::from_millis(100));
    let server_handle = server.clone();
    let mut running = serve_pair(server).await;
    running.client.initialize().await;

    let id = running.client.allocate_id();
    running
        .client
        .send(json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": {
                "name": "write_file",
                "arguments": {
                    "path": "cancelled-before-admission.txt",
                    "content": "leaked\n"
                }
            }
        }))
        .await;
    tokio::time::timeout(Duration::from_secs(10), async {
        while !gate.started() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the worker reached the pre-admission hold");

    running
        .client
        .notify(
            "notifications/cancelled",
            json!({"requestId": id, "reason": "pre-admission cancellation"}),
        )
        .await;
    // The handler must record the cancellation while the worker is held.
    tokio::time::timeout(Duration::from_secs(5), async {
        while executor.pending_pre_admission_cancellations_for_test() == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the cancellation must be recorded before the worker is released");
    // The worker is still held. The handler must exhaust its (test-shortened)
    // grace and answer with the synthetic cancellation without releasing it.
    tokio::time::timeout(Duration::from_secs(5), async {
        while server_handle.cancelled_after_grace_for_test() == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the handler's grace must expire while the worker is still held");
    assert_eq!(
        server_handle.cancelled_after_grace_for_test(),
        1,
        "exactly one handler must take the grace-timeout path"
    );
    assert!(
        running
            .client
            .next_message_within(Duration::from_millis(200))
            .await
            .is_none(),
        "the expired handler must not emit a late response"
    );
    gate.release();

    assert!(
        running
            .client
            .next_message_within(Duration::from_millis(1000))
            .await
            .is_none(),
        "a cancelled call must not emit a late response"
    );
    // Give a silently admitted worker time to publish its effect, so the
    // no-effect assertion below is meaningful rather than a timing artifact.
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(
        !fixture.root.join("cancelled-before-admission.txt").exists(),
        "a call cancelled before admission must not create a file"
    );
    assert_eq!(
        executor.admitted_call_count(),
        0,
        "the cancelled call must be refused at admission, not silently executed"
    );
    assert_eq!(
        executor.pending_pre_admission_cancellations_for_test(),
        0,
        "admission consumes the recorded cancellation"
    );

    // The admitted refusal is typed as cancelled, not a dropped success.
    assert!(executor.cancel_call("pre-admission-direct"));
    let direct = executor
        .execute_tool(
            Some("pre-admission-direct"),
            "write_file",
            &json!({"path": "direct-cancelled.txt", "content": "leaked\n"}),
        )
        .expect_err("a recorded pre-admission cancellation must refuse the call");
    assert!(
        matches!(
            direct,
            McpToolExecutorError::Cancelled { ref call_id } if call_id == "pre-admission-direct"
        ),
        "error={direct:?}"
    );
    assert!(!fixture.root.join("direct-cancelled.txt").exists());

    drop(running.client);
    let outcome = tokio::time::timeout(Duration::from_secs(10), running.task)
        .await
        .expect("server exited on EOF")
        .expect("server task")
        .expect("clean serve");
    assert!(outcome.cleanup.is_clean(), "outcome={outcome:?}");
}

#[tokio::test]
async fn concurrent_calls_keep_independent_state_and_respect_the_call_quota() {
    let fixture = Fixture::new("concurrent");
    let executor = executor(&fixture.root);
    let server = RustScriptToolServer::from_executor(Arc::clone(&executor)).expect("server");
    let mut running = serve_pair(server).await;
    running.client.initialize().await;

    let first_id = running.client.allocate_id();
    let second_id = running.client.allocate_id();
    for (id, path, content) in [
        (first_id, "first.txt", "first\n"),
        (second_id, "second.txt", "second\n"),
    ] {
        running
            .client
            .send(json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": {"name": "write_file", "arguments": {"path": path, "content": content}}
            }))
            .await;
    }
    for id in [first_id, second_id] {
        let response = running.client.response_for(id).await;
        assert_eq!(tool_result(&response)["isError"], json!(false));
    }
    assert_eq!(
        fs::read_to_string(fixture.root.join("first.txt")).expect("first file"),
        "first\n"
    );
    assert_eq!(
        fs::read_to_string(fixture.root.join("second.txt")).expect("second file"),
        "second\n"
    );

    drop(running.client);
    let _ = tokio::time::timeout(Duration::from_secs(10), running.task).await;

    // A separate server with a two-call lifetime quota admits exactly two of
    // three concurrent calls; the refusal is a typed protocol error.
    let fixture = Fixture::new("quota");
    fs::write(fixture.root.join("hello.txt"), "hello\n").expect("hello");
    let quota = Arc::new(
        McpToolExecutor::new(McpToolExecutorConfig::new(&fixture.root).with_max_tool_calls(2))
            .expect("quota executor"),
    );
    let server = RustScriptToolServer::from_executor(Arc::clone(&quota)).expect("server");
    let mut running = serve_pair(server).await;
    running.client.initialize().await;

    let ids: Vec<i64> = (0..3).map(|_| running.client.allocate_id()).collect();
    for id in &ids {
        running
            .client
            .send(json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": {"name": "read_file", "arguments": {"path": "hello.txt"}}
            }))
            .await;
    }
    let mut succeeded = 0;
    let mut refused = 0;
    for id in ids {
        let response = running.client.response_for(id).await;
        if let Some(error) = response.get("error") {
            assert_eq!(
                error["data"][ERROR_CODE_DATA_KEY],
                json!("call_quota_exhausted")
            );
            refused += 1;
        } else {
            assert_eq!(tool_result(&response)["isError"], json!(false));
            succeeded += 1;
        }
    }
    assert_eq!((succeeded, refused), (2, 1));

    drop(running.client);
    let _ = tokio::time::timeout(Duration::from_secs(10), running.task).await;
}

#[tokio::test]
async fn closing_the_transport_cancels_running_calls_and_reports_clean_cleanup() {
    let fixture = Fixture::new("eof-cleanup");
    let executor = executor(&fixture.root);
    let server = RustScriptToolServer::from_executor(Arc::clone(&executor)).expect("server");
    let mut running = serve_pair(server).await;
    running.client.initialize().await;

    let id = running.client.allocate_id();
    running
        .client
        .send(json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": {
                "name": "terminal",
                "arguments": {
                    "argv": ["/bin/sh", "-c", "sleep 30; printf done > eof-marker.txt"]
                }
            }
        }))
        .await;
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if executor.admitted_call_count() == 1 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("call admitted");

    drop(running.client);
    let outcome = tokio::time::timeout(Duration::from_secs(12), running.task)
        .await
        .expect("EOF shutdown is bounded")
        .expect("server task")
        .expect("clean serve");

    assert_eq!(outcome.quit, ToolServerQuit::Closed);
    assert!(outcome.cleanup.is_clean(), "outcome={outcome:?}");
    assert!(executor.is_closed());
    assert_eq!(executor.process_table_len(), 0);
    assert!(!fixture.root.join("eof-marker.txt").exists());
}

#[tokio::test]
async fn executor_lifetime_bounds_the_server_without_peer_eof() {
    let fixture = Fixture::new("lifetime");
    let server = RustScriptToolServer::new(
        McpToolExecutorConfig::new(&fixture.root).with_server_lifetime(Duration::from_millis(400)),
    )
    .expect("server");
    let mut running = serve_pair(server).await;
    running.client.initialize().await;

    let outcome = tokio::time::timeout(Duration::from_secs(10), running.task)
        .await
        .expect("lifetime shutdown is bounded")
        .expect("server task")
        .expect("clean serve");
    assert_eq!(outcome.quit, ToolServerQuit::LifetimeElapsed);
    assert!(outcome.cleanup.is_clean(), "outcome={outcome:?}");
}

#[test]
fn retained_executor_error_is_nonterminal_and_forbids_replay() {
    let error = McpToolExecutorError::Retained {
        call_id: "call-retained".to_string(),
    };
    let wire = executor_error_to_mcp_error(&error);

    assert_eq!(wire.code.0, RETAINED_ERROR_CODE);
    assert_eq!(
        wire.data.as_ref().expect("typed data")[ERROR_CODE_DATA_KEY],
        json!("retained")
    );
    assert_eq!(
        wire.data.as_ref().expect("typed data")[TERMINAL_DATA_KEY],
        json!(false),
        "retention must not be presented as a terminal tool failure"
    );
    assert_eq!(
        wire.data.as_ref().expect("typed data")[REPLAY_DATA_KEY],
        json!(false),
        "retention must never be replayed"
    );
    assert_eq!(
        wire.data.as_ref().expect("typed data")["call_id"],
        json!("call-retained")
    );
    assert!(wire.message.contains("retained"));
}

#[tokio::test]
async fn reused_request_ids_do_not_collide_in_the_executor_ledger() {
    let fixture = Fixture::new("reused-id");
    fs::write(fixture.root.join("hello.txt"), "hello\n").expect("hello");
    let server = RustScriptToolServer::from_executor(executor(&fixture.root)).expect("server");
    let mut running = serve_pair(server).await;
    running.client.initialize().await;

    // JSON-RPC ids are unique only among in-flight requests. The server must
    // accept the same id again after the first response.
    for _ in 0..2 {
        running
            .client
            .send(json!({
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {"name": "read_file", "arguments": {"path": "hello.txt"}}
            }))
            .await;
        let response = running.client.response_for(7).await;
        assert_eq!(tool_text(tool_result(&response)), "hello\n");
    }

    drop(running.client);
    let _ = tokio::time::timeout(Duration::from_secs(10), running.task).await;
}

#[test]
fn tool_server_errors_are_typed_and_bounded() {
    let error = RustScriptToolServer::new(McpToolExecutorConfig::new("relative/workspace"))
        .err()
        .expect("relative workspace rejected");
    assert_eq!(error.code(), "tools_workspace_not_absolute");

    let missing = Fixture::new("missing-workspace").parent.join("not-there");
    let error = RustScriptToolServer::new(McpToolExecutorConfig::new(&missing))
        .err()
        .expect("missing workspace rejected");
    assert_eq!(error.code(), "tools_workspace_unresolvable");

    let file = Fixture::new("file-workspace");
    let path = file.parent.join("workspace-file.txt");
    fs::write(&path, "not a directory").expect("workspace file");
    let error = RustScriptToolServer::new(McpToolExecutorConfig::new(&path))
        .err()
        .expect("file workspace rejected");
    assert_eq!(error.code(), "tools_workspace_not_directory");

    let fixture = Fixture::new("bad-config");
    let error =
        RustScriptToolServer::new(McpToolExecutorConfig::new(&fixture.root).with_max_tool_calls(0))
            .err()
            .expect("invalid bounds rejected");
    assert_eq!(error.code(), "tools_config_invalid");
    assert!(
        error.message().expect("config message").len() <= 512,
        "diagnostics are bounded: {error:?}"
    );
}

/// A tools/call that was already dispatched into the blocking pool, but is
/// still held before admission, must be refused when the terminal overflow
/// latch closes. The worker is released only after the latch, while the async
/// runtime is deliberately blocked so the watchdog's teardown cannot close
/// admission first: the refusal can only come from admission's own gate check.
#[cfg(feature = "workspace-io-fault")]
#[tokio::test]
async fn terminal_overflow_refuses_a_worker_held_before_admission() {
    let fixture = Fixture::new("overflow-held-admission");
    let executor = executor(&fixture.root);
    let gate = Arc::new(PreAdmissionGate::default());
    executor.set_pre_admission_observer_for_test(Arc::new({
        let gate = Arc::clone(&gate);
        move |_| {
            gate.mark_started();
            gate.wait_released();
        }
    }));
    let server = RustScriptToolServer::from_executor(Arc::clone(&executor)).expect("server");
    let observer = server.clone();
    let mut running = serve_pair(server).await;
    running.client.initialize().await;

    let id = running.client.next_id;
    running.client.next_id += 1;
    running
        .client
        .send(json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": {
                "name": "write_file",
                "arguments": {"path": "overflow-held.txt", "content": "leaked\n"}
            }
        }))
        .await;

    let started_deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    while !gate.started() {
        assert!(
            tokio::time::Instant::now() < started_deadline,
            "the call never reached the pre-admission hold"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Close the terminal input latch exactly as a reader-queue overflow does.
    observer.terminate_input_for_test();
    gate.release();
    // Block the only async worker so the watchdog cannot run: on the old
    // behavior the released worker would admit and publish the write.
    std::thread::sleep(Duration::from_millis(1500));

    assert_eq!(
        executor.admitted_call_count(),
        0,
        "a queued call must be refused by admission's terminal gate"
    );
    assert!(
        !fixture.root.join("overflow-held.txt").exists(),
        "a refused queued call must not publish an effect"
    );

    drop(running.client);
    let outcome = tokio::time::timeout(Duration::from_secs(15), running.task)
        .await
        .expect("terminal input must start bounded cleanup")
        .expect("serve task")
        .expect("clean serve");
    assert_eq!(
        outcome.quit,
        ToolServerQuit::InputTerminated,
        "outcome={outcome:?}"
    );
}

/// A full reader queue is terminal for protocol input.
///
/// The pump must not discard the overflow chunk and then resume forwarding:
/// a parser that lost an arbitrary chunk can drop a cancellation or accept a
/// spliced request. Once the queue overflows, no later byte may reach the
/// parser, new calls must be refused, and bounded cleanup must start.
#[cfg(feature = "workspace-io-fault")]
#[tokio::test]
async fn reader_queue_overflow_is_terminal_and_refuses_later_input() {
    use std::pin::Pin;
    use std::task::{Context as TaskContext, Poll};

    use tokio::io::AsyncWrite;

    /// Accepts a few bytes of the initialize response, then stalls forever.
    /// rmcp blocks in `send`, so it never drains the reader pump.
    struct StalledWriter {
        written: usize,
    }

    impl AsyncWrite for StalledWriter {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _context: &mut TaskContext<'_>,
            buffer: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            if self.written >= 8 {
                return Poll::Pending;
            }
            let take = buffer.len().min(8 - self.written);
            self.written += take;
            Poll::Ready(Ok(take))
        }

        fn poll_flush(
            self: Pin<&mut Self>,
            _context: &mut TaskContext<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: Pin<&mut Self>,
            _context: &mut TaskContext<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    let fixture = Fixture::new("input-overflow");
    let executor = executor(&fixture.root);
    let server = RustScriptToolServer::from_executor(Arc::clone(&executor)).expect("server");
    let observer = server.clone();
    let (server_io, mut client_io) = tokio::io::duplex(64 * 1024);
    let task =
        tokio::spawn(server.serve_with_shutdown(server_io, StalledWriter { written: 0 }, None));

    let mut initialize = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "overflow-test", "version": "1"}
        }
    }))
    .expect("serialize initialize");
    initialize.push(b'\n');
    client_io
        .write_all(&initialize)
        .await
        .expect("write initialize");

    // Fill the pump's bounded pre-read queue while rmcp is blocked writing
    // the initialize response into the stalled writer. Cleanup may start as
    // soon as the latch is set; a closed peer then proves no later byte can
    // reach the parser either.
    let flood = vec![b'x'; 8 * 1024];
    for _ in 0..160 {
        if observer.input_terminated_for_test() {
            break;
        }
        match client_io.write_all(&flood).await {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => break,
            Err(error) => panic!("write flood: {error:?}"),
        }
    }
    tokio::time::timeout(Duration::from_secs(10), async {
        while !observer.input_terminated_for_test() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the reader queue overflow must latch the terminal input state");

    // These bytes arrive after the overflow. A transport that resumed
    // forwarding could act on the cancellation or the synthesized request.
    let mut tail = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "method": "notifications/cancelled",
        "params": {"requestId": 2, "reason": "overflow"}
    }))
    .expect("serialize cancellation");
    tail.push(b'\n');
    tail.extend_from_slice(
        &serde_json::to_vec(&json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "write_file",
                "arguments": {"path": "overflow-request.txt", "content": "leaked\n"}
            }
        }))
        .expect("serialize synthesized request"),
    );
    tail.push(b'\n');
    // A broken pipe means cleanup already closed the peer, which is an even
    // stronger proof that these bytes cannot be parsed.
    let _ = client_io.write_all(&tail).await;
    drop(client_io);

    let outcome = tokio::time::timeout(Duration::from_secs(15), task)
        .await
        .expect("terminal input must start bounded cleanup")
        .expect("serve task")
        .expect("clean serve");
    assert_eq!(
        outcome.quit,
        ToolServerQuit::InputTerminated,
        "outcome={outcome:?}"
    );
    assert_eq!(
        executor.admitted_call_count(),
        0,
        "a terminal transport must refuse new calls"
    );
    assert!(
        !fixture.root.join("overflow-request.txt").exists(),
        "bytes after the overflow must never be forwarded to the parser"
    );
}
