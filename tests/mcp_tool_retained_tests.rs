//! Wire-level proof that a retained executor disposition is nonterminal.
//!
//! This target requires the `workspace-io-fault` test seam because a retained
//! decision can only be produced while a real publisher still holds its
//! permit. The seam installs that publisher; the MCP service, executor,
//! dispatch, and effect still run for real.

use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use rustscript_agent::mcp::executor::{McpToolExecutor, McpToolExecutorConfig};
use rustscript_agent::mcp::server::{
    ERROR_CODE_DATA_KEY, REPLAY_DATA_KEY, RETAINED_ERROR_CODE, RustScriptToolServer,
    TERMINAL_DATA_KEY,
};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream};

struct Fixture {
    parent: PathBuf,
    root: PathBuf,
}

impl Fixture {
    fn new(label: &str) -> Self {
        let base = std::env::var_os("RUSTSCRIPT_AGENT_TEST_TMP")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let parent = base.join(format!("mcp-retained-{label}-{}", std::process::id()));
        let root = parent.join("workspace");
        fs::create_dir_all(&root).expect("create retained fixture");
        Self { parent, root }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.parent);
    }
}

#[derive(Default)]
struct GateState {
    started: bool,
    released: bool,
}

#[derive(Default)]
struct Gate {
    state: Mutex<GateState>,
    changed: Condvar,
}

impl Gate {
    fn mark_started(&self) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.started = true;
        self.changed.notify_all();
    }

    fn wait_started(&self) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        while !state.started {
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
        state.released = true;
        self.changed.notify_all();
    }

    fn wait_released(&self) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        while !state.released {
            state = self
                .changed
                .wait(state)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
        }
    }
}

/// Publisher that keeps its permit across the guest `tool_commit` decision.
struct Publisher {
    gate: Arc<Gate>,
    handle: Arc<Mutex<Option<std::thread::JoinHandle<()>>>>,
}

impl Publisher {
    fn install(executor: &Arc<McpToolExecutor>) -> Self {
        let lifecycle = Arc::clone(executor.lifecycle_for_test());
        let gate = Arc::new(Gate::default());
        let handle = Arc::new(Mutex::new(None::<std::thread::JoinHandle<()>>));
        let observed = Arc::clone(&gate);
        let publisher_handle = Arc::clone(&handle);
        let publisher_lifecycle = Arc::clone(&lifecycle);
        lifecycle.inject_commit_attempt_observer_for_test(Arc::new(move |token: &str| {
            let token = token.to_string();
            let gate = Arc::clone(&observed);
            let thread_gate = Arc::clone(&gate);
            let lifecycle = Arc::clone(&publisher_lifecycle);
            let worker = std::thread::spawn(move || {
                let _permit = lifecycle
                    .enter_publication(&token)
                    .expect("publisher permit");
                thread_gate.mark_started();
                thread_gate.wait_released();
            });
            *publisher_handle
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(worker);
            gate.wait_started();
        }));
        Self { gate, handle }
    }

    fn release(self) {
        self.gate.release();
        self.handle
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
            .expect("publisher thread")
            .join()
            .expect("publisher thread");
    }
}

struct Client {
    reader: BufReader<tokio::io::ReadHalf<DuplexStream>>,
    writer: tokio::io::WriteHalf<DuplexStream>,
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
        let mut line = serde_json::to_vec(&message).expect("serialize");
        line.push(b'\n');
        self.writer.write_all(&line).await.expect("write");
        self.writer.flush().await.expect("flush");
    }

    async fn read(&mut self) -> Value {
        let mut line = String::new();
        let read = tokio::time::timeout(Duration::from_secs(30), self.reader.read_line(&mut line))
            .await
            .expect("timed out")
            .expect("read");
        assert!(read > 0, "server closed before responding");
        serde_json::from_str(line.trim_end()).expect("JSON protocol line")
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
            let response = self.read().await;
            if response.get("id") == Some(&json!(id)) {
                return response;
            }
            self.buffered.push(response);
        }
    }
}

async fn serve(executor: Arc<McpToolExecutor>) -> (Client, tokio::task::JoinHandle<()>) {
    let (server_io, client_io) = tokio::io::duplex(64 * 1024);
    let (server_reader, server_writer) = tokio::io::split(server_io);
    let server = RustScriptToolServer::from_executor(executor).expect("server");
    let task = tokio::spawn(async move {
        let _ = server
            .serve_with_shutdown(server_reader, server_writer, None)
            .await;
    });
    (Client::new(client_io), task)
}

#[tokio::test]
async fn retained_call_returns_a_nonterminal_protocol_error_without_replaying_the_effect() {
    let fixture = Fixture::new("wire");
    let executor = Arc::new(
        McpToolExecutor::new(McpToolExecutorConfig::new(&fixture.root)).expect("executor"),
    );
    let publisher = Publisher::install(&executor);
    let (mut client, server_task) = serve(Arc::clone(&executor)).await;

    let init = client
        .request(
            "initialize",
            Some(json!({
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "retained-wire-test", "version": "1"}
            })),
        )
        .await;
    assert!(init.get("result").is_some(), "init={init}");
    client
        .send(json!({"jsonrpc": "2.0", "method": "notifications/initialized"}))
        .await;

    let response = client
        .request(
            "tools/call",
            Some(json!({
                "name": "terminal",
                "arguments": {
                    "argv": ["/bin/sh", "-c", "printf x >> runs.txt"],
                    "timeout_ms": 5000
                }
            })),
        )
        .await;

    let error = response
        .get("error")
        .unwrap_or_else(|| panic!("retention must not be a tool result: {response}"));
    assert!(
        response.get("result").is_none(),
        "retention must not produce a CallToolResult: {response}"
    );
    assert_eq!(error["code"], json!(RETAINED_ERROR_CODE));
    assert_eq!(error["data"][ERROR_CODE_DATA_KEY], json!("retained"));
    assert_eq!(
        error["data"][TERMINAL_DATA_KEY],
        json!(false),
        "retention is a nonterminal disposition"
    );
    assert_eq!(error["data"][REPLAY_DATA_KEY], json!(false));
    assert_eq!(error["data"]["call_id"], json!("mcp-call-0"));

    // The effect ran exactly once and stays owned by the pending publisher;
    // the server neither re-executed the call nor reported a tool failure.
    assert_eq!(
        fs::read_to_string(fixture.root.join("runs.txt")).expect("effect output"),
        "x"
    );
    assert_eq!(executor.open_token_count(), 1);
    assert_eq!(executor.committed_token_count(), 0);

    publisher.release();
    executor.settle_retained_for_test();
    assert_eq!(executor.open_token_count(), 0);
    assert_eq!(executor.committed_token_count(), 1);
    assert_eq!(
        fs::read_to_string(fixture.root.join("runs.txt")).expect("effect output"),
        "x",
        "settling a retained call must not execute it again"
    );

    drop(client);
    let _ = tokio::time::timeout(Duration::from_secs(10), server_task).await;
}
