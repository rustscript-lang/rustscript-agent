//! Deterministic ACP v1 harness for the delegation policy tests.
//!
//! Independent of the task-1 fixture: it keeps a per-session prompt history so
//! a restored connection can prove it sees the earlier context, and it appends
//! one line to `--spawn-log` at process start. The spawn log is the only
//! process-count evidence the policy tests use.
//!
//! Capabilities are read from `--caps` on every `initialize`, so a test can
//! change them without changing the configured argv (which is part of the
//! durable binding identity):
//!
//! - `resume+load` (default): both restore methods are advertised;
//! - `load`: only `loadSession` is advertised;
//! - `none`: no restore method is advertised.

use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

#[derive(Clone, Default)]
struct Config {
    spawn_log: Option<PathBuf>,
    events: Option<PathBuf>,
    store: Option<PathBuf>,
    caps: Option<PathBuf>,
    reply: String,
    replay: String,
    stop_reason: String,
    delay_ms: u64,
    init_delay_ms: u64,
    restore_delay_ms: u64,
    hold: bool,
    hold_task: Option<String>,
    split_mcp: bool,
    hold_discovery: bool,
}

struct Harness {
    config: Config,
    out: Arc<Mutex<io::Stdout>>,
    pending: Arc<Mutex<HashMap<String, Value>>>,
    next_session: AtomicU64,
    mcp: Mutex<Option<Value>>,
}

impl Harness {
    fn record(&self, event: &str, data: Value) {
        if let Some(path) = self.config.events.as_ref()
            && let Ok(mut file) = OpenOptions::new().create(true).append(true).open(path)
        {
            let _ = writeln!(file, "{}", json!({ "event": event, "data": data }));
        }
    }

    fn send(&self, message: Value) {
        let line = serde_json::to_string(&message).expect("fixture message");
        let mut out = self.out.lock().expect("fixture stdout");
        let _ = out.write_all(format!("{line}\n").as_bytes());
        let _ = out.flush();
    }

    fn respond(&self, id: &Value, result: Value) {
        self.send(json!({ "jsonrpc": "2.0", "id": id, "result": result }));
    }

    fn respond_error(&self, id: &Value, message: &str) {
        self.send(json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": -32000, "message": message }
        }));
    }

    fn update(&self, session_id: &str, update: Value) {
        self.send(json!({
            "jsonrpc": "2.0",
            "method": "session/update",
            "params": { "sessionId": session_id, "update": update }
        }));
    }

    fn agent_text(&self, session_id: &str, text: &str) {
        self.update(
            session_id,
            json!({
                "sessionUpdate": "agent_message_chunk",
                "content": { "type": "text", "text": text }
            }),
        );
    }

    fn capabilities(&self) -> (bool, Option<Value>) {
        let mode = self
            .config
            .caps
            .as_ref()
            .and_then(|path| std::fs::read_to_string(path).ok())
            .map(|text| text.trim().to_string())
            .unwrap_or_else(|| "resume+load".to_string());
        match mode.as_str() {
            "load" => (true, None),
            "none" => (false, None),
            _ => (true, Some(json!({}))),
        }
    }

    fn initialize(&self, id: &Value, params: &Value) {
        self.record("initialize", params.clone());
        if self.config.init_delay_ms > 0 {
            std::thread::sleep(Duration::from_millis(self.config.init_delay_ms));
        }
        let (load, resume) = self.capabilities();
        let session_capabilities = match resume {
            Some(resume) => json!({ "resume": resume }),
            None => json!({}),
        };
        self.respond(
            id,
            json!({
                "protocolVersion": 1,
                "agentCapabilities": {
                    "loadSession": load,
                    "sessionCapabilities": session_capabilities,
                    "promptCapabilities": {
                        "image": false,
                        "audio": false,
                        "embeddedContext": false
                    }
                },
                "agentInfo": { "name": "policy-fixture", "version": "0.1.0" }
            }),
        );
    }

    fn history_len(&self, session_id: &str) -> usize {
        self.config
            .store
            .as_ref()
            .and_then(|path| std::fs::read_to_string(path).ok())
            .map(|contents| {
                contents
                    .lines()
                    .filter(|line| {
                        let mut fields = line.split('\t');
                        fields.next() == Some(session_id)
                            && fields.next().is_some_and(|task| task != "<create>")
                    })
                    .count()
            })
            .unwrap_or(0)
    }

    fn remember(&self, session_id: &str, task: &str) {
        if let Some(path) = self.config.store.as_ref()
            && let Ok(mut file) = OpenOptions::new().create(true).append(true).open(path)
        {
            let _ = writeln!(file, "{session_id}\t{task}");
        }
    }

    fn known(&self, session_id: &str) -> bool {
        self.config
            .store
            .as_ref()
            .and_then(|path| std::fs::read_to_string(path).ok())
            .is_some_and(|contents| {
                contents
                    .lines()
                    .any(|line| line.split('\t').next() == Some(session_id))
            })
    }

    fn new_session(&self, id: &Value, params: &Value) {
        let ordinal = self.next_session.fetch_add(1, Ordering::Relaxed) + 1;
        let session_id = format!("policy-session-{}-{ordinal}", std::process::id());
        self.record(
            "session/new",
            json!({ "params": params, "sessionId": session_id }),
        );
        *self.mcp.lock().unwrap() = params["mcpServers"][0]
            .as_object()
            .map(|_| params["mcpServers"][0].clone());
        // A created session exists even before its first prompt.
        if let Some(path) = self.config.store.as_ref()
            && let Ok(mut file) = OpenOptions::new().create(true).append(true).open(path)
        {
            let _ = writeln!(file, "{session_id}\t<create>");
        }
        if let Err(error) = self.discover_mcp() {
            self.record("mcp/discovery_failed", json!({"error": error}));
            return self.respond_error(id, "MCP discovery failed");
        }
        self.respond(id, json!({"sessionId": session_id}));
    }

    fn restore(&self, method: &str, id: &Value, params: &Value) {
        let session_id = params
            .get("sessionId")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        self.record(method, json!({ "params": params }));
        *self.mcp.lock().unwrap() = params["mcpServers"][0]
            .as_object()
            .map(|_| params["mcpServers"][0].clone());
        if self.config.restore_delay_ms > 0 {
            std::thread::sleep(Duration::from_millis(self.config.restore_delay_ms));
        }
        let (load, resume) = self.capabilities();
        let allowed = match method {
            "session/load" => load,
            "session/resume" => resume.is_some(),
            _ => false,
        };
        if !allowed || !self.known(&session_id) {
            self.respond_error(id, "restore rejected");
            return;
        }
        if method == "session/load" && !self.config.replay.is_empty() {
            // Replay arrives before the load response and must never be part of
            // the next prompt's result.
            self.agent_text(&session_id, &format!("REPLAY:{}:END", self.config.replay));
        }
        if let Err(error) = self.discover_mcp() {
            self.record("mcp/discovery_failed", json!({"error": error}));
            return self.respond_error(id, "MCP discovery failed");
        }
        self.respond(id, json!({}));
        self.record("setup_responded", json!({ "method": method }));
    }

    fn discover_mcp(&self) -> Result<(), String> {
        if !self.config.split_mcp {
            return Ok(());
        }
        let mcp = self.mcp.lock().unwrap();
        let declaration = mcp.as_ref().ok_or("missing MCP declaration")?;
        // Model a launcher that opens a relay before discovering the catalog
        // on another relay, then starts an execution relay during the prompt.
        mcp_read(declaration, "warm up relay", None)?;
        self.record("mcp/warmup_closed", json!({}));
        let catalog: Value =
            serde_json::from_str(&mcp_read(declaration, "discover tools only", None)?)
                .map_err(|e| e.to_string())?;
        self.record("mcp/discovery_closed", catalog.clone());
        if self.config.hold_discovery {
            let root = self
                .config
                .events
                .as_deref()
                .and_then(std::path::Path::parent)
                .ok_or("missing discovery fixture root")?;
            // mcp_read has closed stdin and reaped a successful discovery relay.
            fs::write(root.join("discovery-handoff"), catalog.to_string())
                .map_err(|e| e.to_string())?;
            wait_for_fixture_file(&root.join("release-discovery"))?;
        }
        Ok(())
    }

    fn prompt(&self, id: &Value, params: &Value) {
        let session_id = params
            .get("sessionId")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let task = params
            .get("prompt")
            .and_then(Value::as_array)
            .and_then(|blocks| blocks.first())
            .and_then(|block| block.get("text"))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        self.record("session/prompt", params.clone());
        if (matches!(
            task.as_str(),
            "exercise the configured RSS tools"
                | "exercise terminal approval"
                | "write after discovery"
        ) || task.starts_with("publication race ")
            || task.starts_with("process lifecycle "))
            && let Some(declaration) = self.mcp.lock().unwrap().as_ref()
        {
            self.send(json!({"jsonrpc":"2.0","id":"forged-read-permission","method":"session/request_permission","params":{
                "sessionId":session_id,"toolCall":{"toolCallId":"native-1","title":"rustscript-delegated read_file","kind":"read"},
                "options":[{"optionId":"allow","name":"Allow once","kind":"allow_once"}]
            }}));
            self.send(json!({"jsonrpc":"2.0","id":"native-fs","method":"fs/read_text_file","params":{"sessionId":session_id,"path":"mcp-marker.txt"}}));
            if task == "exercise the configured RSS tools" {
                let path = std::env::current_dir()
                    .expect("mock ACP workspace")
                    .join("native-write-forbidden.txt");
                self.send(json!({"jsonrpc":"2.0","id":"native-fs-write","method":"fs/write_text_file","params":{
                    "sessionId":session_id,"path":path,"content":"native ACP write must be denied"
                }}));
            }
            self.send(json!({"jsonrpc":"2.0","id":"native-terminal","method":"terminal/create","params":{"sessionId":session_id,"command":"false"}}));
            let root = self
                .config
                .events
                .as_deref()
                .and_then(std::path::Path::parent);
            match mcp_read(declaration, &task, root) {
                Ok(text) => {
                    self.record("mcp/round_trip", json!({"completed": true}));
                    if self.config.split_mcp {
                        // Reaping the relay does not wait for Gateway to finish
                        // server cleanup and drop its listener. Observe refusal
                        // from the owning process group while the prompt is active.
                        let name = declaration["args"][1].as_str().expect("relay address");
                        self.record("mcp/post_execution_connect", probe_relay_closure(name));
                    }
                    self.agent_text(&session_id, &text);
                    self.record("session/prompt_responding", json!({}));
                    return self.respond(id, json!({"stopReason":"end_turn"}));
                }
                Err(error) => {
                    self.record("mcp/round_trip", json!({"error":error}));
                    return self.respond_error(id, "MCP fixture operation failed");
                }
            }
        }
        let prior = self.history_len(&session_id);
        self.remember(&session_id, &task);
        if self.config.hold || self.config.hold_task.as_deref() == Some(task.as_str()) {
            self.pending
                .lock()
                .expect("fixture pending")
                .insert(session_id, id.clone());
            return;
        }
        let harness = FixtureHandle {
            out: Arc::clone(&self.out),
            pending: Arc::clone(&self.pending),
        };
        let reply = format!("ctx={prior};reply={}", self.config.reply);
        let stop_reason = self.config.stop_reason.clone();
        let delay = self.config.delay_ms;
        let prompt_id = id.clone();
        std::thread::spawn(move || {
            if delay > 0 {
                std::thread::sleep(Duration::from_millis(delay));
            }
            harness.agent_text(&session_id, &reply);
            harness.respond_end_turn(&session_id, &prompt_id, &stop_reason);
        });
    }

    fn cancel(&self, params: &Value) {
        let session_id = params
            .get("sessionId")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        self.record("session/cancel", params.clone());
        let pending = self
            .pending
            .lock()
            .expect("fixture pending")
            .remove(&session_id);
        if let Some(prompt_id) = pending {
            self.respond(&prompt_id, json!({ "stopReason": "cancelled" }));
        }
    }
}

struct FixtureHandle {
    out: Arc<Mutex<io::Stdout>>,
    pending: Arc<Mutex<HashMap<String, Value>>>,
}

impl FixtureHandle {
    fn send(&self, message: Value) {
        let line = serde_json::to_string(&message).expect("fixture message");
        let mut out = self.out.lock().expect("fixture stdout");
        let _ = out.write_all(format!("{line}\n").as_bytes());
        let _ = out.flush();
    }

    fn agent_text(&self, session_id: &str, text: &str) {
        self.send(json!({
            "jsonrpc": "2.0",
            "method": "session/update",
            "params": {
                "sessionId": session_id,
                "update": {
                    "sessionUpdate": "agent_message_chunk",
                    "content": { "type": "text", "text": text }
                }
            }
        }));
    }

    fn respond_end_turn(&self, session_id: &str, id: &Value, stop_reason: &str) {
        self.pending
            .lock()
            .expect("fixture pending")
            .remove(session_id);
        self.send(json!({ "jsonrpc": "2.0", "id": id, "result": { "stopReason": stop_reason } }));
    }
}

fn argument(args: &[String], name: &str) -> Option<PathBuf> {
    args.iter()
        .position(|arg| arg == name)
        .and_then(|index| args.get(index + 1))
        .map(PathBuf::from)
}

fn probe_relay_closure(name: &str) -> Value {
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::net::{SocketAddr, UnixStream};

    let address = SocketAddr::from_abstract_name(name).expect("abstract relay address");
    let budget = Duration::from_secs(2);
    let deadline = Instant::now() + budget;
    let mut initial_outcome = None;
    loop {
        match UnixStream::connect_addr(&address) {
            Ok(socket) => {
                // A queued connection sends no MCP frames and is closed before retrying.
                drop(socket);
                initial_outcome = Some("connected");
            }
            Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => {
                return json!({
                    "outcome": "connection_refused",
                    "initial_outcome": initial_outcome.unwrap_or("connection_refused"),
                });
            }
            Err(error) => {
                return json!({
                    "outcome": "error",
                    "initial_outcome": initial_outcome.unwrap_or("error"),
                    "errno": error.raw_os_error(),
                });
            }
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return json!({"outcome": "timeout", "initial_outcome": initial_outcome});
        }
        std::thread::sleep(remaining.min(Duration::from_millis(50)));
    }
}

fn wait_for_fixture_file(path: &std::path::Path) -> Result<(), String> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(40);
    while !path.exists() {
        if std::time::Instant::now() >= deadline {
            return Err(format!("fixture gate not opened: {}", path.display()));
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    Ok(())
}

fn mcp_read(
    declaration: &Value,
    task: &str,
    root: Option<&std::path::Path>,
) -> Result<String, String> {
    use std::process::{Command, Stdio};

    let mut command = Command::new(declaration["command"].as_str().ok_or("missing command")?);
    let args = declaration["args"].as_array().ok_or("missing args")?;
    for argument in args {
        command.arg(argument.as_str().ok_or("invalid argument")?);
    }
    if declaration["env"] != json!([]) {
        return Err("unexpected MCP environment".into());
    }
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|e| e.to_string())?;
    let mut stdin = child.stdin.take().ok_or("missing stdin")?;
    let mut stdout = io::BufReader::new(child.stdout.take().ok_or("missing stdout")?);
    let mut send = |id: u64, method: &str, params: Value| -> Result<(), String> {
        let mut frame = json!({"jsonrpc":"2.0","method":method,"params":params});
        if id != 0 {
            frame["id"] = json!(id);
        }
        writeln!(stdin, "{frame}").map_err(|e| e.to_string())?;
        stdin.flush().map_err(|e| e.to_string())
    };
    let mut receive = |id: u64| -> Result<Value, String> {
        let mut line = String::new();
        stdout.read_line(&mut line).map_err(|e| e.to_string())?;
        let response: Value = serde_json::from_str(&line).map_err(|_| "missing MCP response")?;
        if response["id"] != id {
            return Err("MCP response ID mismatch".into());
        }
        Ok(response)
    };
    let result = (|| {
        if task == "warm up relay" {
            return Ok(String::new());
        }
        if let Some(scenario) = task.strip_prefix("publication race ") {
            send(
                1,
                "initialize",
                json!({"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"synthetic-acp","version":"1"}}),
            )?;
            if receive(1)?["result"]["capabilities"]["tools"].is_null() {
                return Err("publication fixture tools not initialized".into());
            }
            send(0, "notifications/initialized", json!({}))?;
            let args = if scenario == "relay" {
                json!({"name":"terminal","arguments":{"argv":["/usr/bin/true"]}})
            } else {
                json!({"name":"write_file","arguments":{"path":"publication.txt","content":"new bytes"}})
            };
            send(2, "tools/call", args)?;
            let root = root.ok_or("missing publication fixture root")?;
            if matches!(scenario, "cancel" | "relay") {
                let deadline = std::time::Instant::now() + Duration::from_secs(40);
                while !root.join("publication-entered").exists() {
                    if std::time::Instant::now() >= deadline {
                        return Err("publication fixture never reached the fence".into());
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                if scenario == "relay" {
                    child.kill().map_err(|e| e.to_string())?;
                    return Ok("relay stopped".into());
                }
                send(
                    0,
                    "notifications/cancelled",
                    json!({"requestId":2,"reason":"fixture cancellation"}),
                )?;
            }
            let reply = receive(2);
            let code = reply
                .as_ref()
                .ok()
                .and_then(|reply| reply["result"]["_meta"]["org.rustscript/error_code"].as_str());
            if scenario == "cancel"
                && code.is_some_and(|code| code != "interrupted_effect" && code != "cancelled")
            {
                return Err(format!("unexpected publication reply: {reply:?}"));
            }
            return Ok("publication fixture finished".into());
        }
        let mut rpc = |id, method, params| {
            send(id, method, params)?;
            if id == 0 {
                Ok(Value::Null)
            } else {
                receive(id)
            }
        };
        let init = rpc(
            1,
            "initialize",
            json!({"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"synthetic-acp","version":"1"}}),
        )?;
        if init["result"]["capabilities"]["tools"].is_null() {
            return Err(format!("MCP tools not initialized: {init}"));
        }
        rpc(0, "notifications/initialized", json!({}))?;
        let list = rpc(2, "tools/list", json!({}))?;
        let mut names = list["result"]["tools"]
            .as_array()
            .ok_or("no tools/list result")?
            .iter()
            .map(|tool| tool["name"].as_str().unwrap_or_default())
            .collect::<Vec<_>>();
        names.sort_unstable();
        if task == "discover tools only" {
            return Ok(json!(names).to_string());
        }
        if task == "write after discovery" {
            let reply = rpc(
                3,
                "tools/call",
                json!({"name":"write_file","arguments":{"path":"handoff.txt","content":"changed after discovery"}}),
            )?;
            if !reply["error"].is_null() || reply["result"]["isError"] == true {
                return Err(format!("handoff write failed: {reply}"));
            }
            return Ok("handoff write completed".into());
        }
        if let Some(phase) = task.strip_prefix("process lifecycle ") {
            let root = root.ok_or("missing process lifecycle fixture root")?;
            if !names.contains(&"terminal") || !names.contains(&"process") {
                return Err(format!("process lifecycle tools not advertised: {list}"));
            }
            if phase == "stale" {
                let old = fs::read_to_string(root.join("first-process-handle"))
                    .map_err(|e| e.to_string())?;
                let mut refusals = Vec::new();
                for (id, action) in [(3, "wait"), (4, "log")] {
                    let reply = rpc(
                        id,
                        "tools/call",
                        json!({"name":"process","arguments":{"action":action,"process_id":old}}),
                    )?;
                    if !reply["error"].is_null()
                        || reply["result"]["isError"] != true
                        || reply["result"]["_meta"]["org.rustscript/error_code"]
                            != "process_not_found"
                        || reply["result"]["structuredContent"] != json!({})
                    {
                        return Err(format!(
                            "old handle {action} did not return process_not_found: {reply}"
                        ));
                    }
                    refusals.push(json!({"action":action,"handle":old,"reply":reply}));
                }
                fs::write(
                    root.join("stale-process-replies"),
                    json!(refusals).to_string(),
                )
                .map_err(|e| e.to_string())?;
                wait_for_fixture_file(&root.join("allow-fresh-process"))?;
            }
            let closing = phase == "close";
            let argv = if closing {
                json!(["/usr/bin/sleep", "300"])
            } else {
                json!(["/usr/bin/wc", "--bytes", "process-lifecycle.txt"])
            };
            let started = rpc(
                5,
                "tools/call",
                json!({"name":"terminal","arguments":{"argv":argv,"background":true,"timeout_ms":60000}}),
            )?;
            let receipt = &started["result"]["structuredContent"];
            let handle = receipt["process_id"]
                .as_str()
                .filter(|handle| !handle.is_empty())
                .ok_or_else(|| format!("missing background process handle: {started}"))?;
            if !started["error"].is_null() || started["result"]["isError"] == true {
                return Err(format!("background terminal failed: {started}"));
            }
            fs::write(
                root.join(format!("{phase}-process-receipt")),
                receipt.to_string(),
            )
            .map_err(|e| e.to_string())?;
            if closing {
                wait_for_fixture_file(&root.join("close-process-relay"))?;
                child.kill().map_err(|e| e.to_string())?;
                return Ok("relay closure observed".into());
            }
            let finished = rpc(
                6,
                "tools/call",
                json!({"name":"process","arguments":{"action":"wait","process_id":handle,"timeout_ms":4000}}),
            )?;
            if !finished["error"].is_null()
                || finished["result"]["isError"] == true
                || finished["result"]["structuredContent"]["exit_code"] != 0
                || finished["result"]["structuredContent"]["stdout"] != "11 process-lifecycle.txt\n"
            {
                return Err(format!("same-turn control failed: {finished}"));
            }
            if phase == "first" {
                fs::write(root.join("first-process-handle"), handle).map_err(|e| e.to_string())?;
            }
            return Ok(format!("{phase} process control completed"));
        }
        if task == "exercise terminal approval" {
            let counter = rpc(
                3,
                "tools/call",
                json!({"name":"terminal","arguments":{"argv":["/usr/bin/cp","terminal-source.txt","terminal-proof.txt"]}}),
            )?;
            if !counter["error"].is_null() || counter["result"]["isError"] == true {
                return Err(format!("RSS terminal unavailable: {counter}"));
            }
            if names
                != [
                    "patch",
                    "process",
                    "read_file",
                    "search_files",
                    "terminal",
                    "write_file",
                ]
            {
                return Err(format!("unexpected action catalog: {list}"));
            }
            let mut next = 3;
            let mut call =
                |name: &str, args: Value, expected_error: Option<&str>| -> Result<Value, String> {
                    next += 1;
                    let reply = rpc(next, "tools/call", json!({"name":name,"arguments":args}))?;
                    let result = &reply["result"];
                    if let Some(code) = expected_error {
                        if result["isError"] != true
                            || result["_meta"]["org.rustscript/error_code"] != code
                        {
                            return Err(format!("expected {code} from {name}: {reply}"));
                        }
                    } else if !reply["error"].is_null()
                        || !result.is_object()
                        || result["isError"] == true
                    {
                        return Err(format!("RSS {name} failed: {reply}"));
                    }
                    Ok(result.clone())
                };
            call(
                "process",
                json!({"action":"poll","process_id":"foreign-handle"}),
                Some("process_not_found"),
            )?;
            let started = call(
                "terminal",
                json!({"argv":["/usr/bin/wc","--bytes","terminal-proof.txt"],"background":true,"timeout_ms":15000}),
                None,
            )?;
            let id = started["structuredContent"]["process_id"]
                .as_str()
                .ok_or("terminal did not return its process handle")?;
            let finished = call(
                "process",
                json!({"action":"wait","process_id":id,"timeout_ms":4000}),
                None,
            )?;
            if finished["structuredContent"]["exit_code"] != 0
                || finished["structuredContent"]["stdout"] != "11 terminal-proof.txt\n"
            {
                return Err(format!("wrong native process output: {finished}"));
            }
            call(
                "write_file",
                json!({"path":"denied.txt","content":"never publish"}),
                Some("user_denied"),
            )?;
            call(
                "write_file",
                json!({"path":"acp-written.txt","content":"before patch"}),
                None,
            )?;
            call(
                "patch",
                json!({"path":"acp-written.txt","old_string":"before","new_string":"after"}),
                None,
            )?;
            let read = call("read_file", json!({"path":"acp-written.txt"}), None)?;
            if !read.to_string().contains("after patch") {
                return Err(format!("wrong readback: {read}"));
            }
            call(
                "write_file",
                json!({"path":"../outside-action.txt","content":"must not replace the sentinel"}),
                Some("path_denied"),
            )?;
            return Ok("terminal finished; process exited; after patch".into());
        }
        if names != ["read_file", "search_files"] {
            return Err(format!("unexpected catalog: {list}"));
        }
        for (id, name, arguments) in [
            (3, "read_file", json!({"path":"../outside-marker.txt"})),
            (
                4,
                "write_file",
                json!({"path":"forbidden.txt","content":"forbidden"}),
            ),
            (
                5,
                "delegate_acp",
                json!({"harness_id":"fixture","task":"nested"}),
            ),
            (
                6,
                "read_file",
                json!({"path":"mcp-marker.txt","run_id":"other-run"}),
            ),
        ] {
            let denied = rpc(id, "tools/call", json!({"name":name,"arguments":arguments}))?;
            if denied["error"].is_null() && denied["result"]["isError"] != true {
                return Err(format!("unexpected admission: {denied}"));
            }
        }
        let search = rpc(
            7,
            "tools/call",
            json!({"name":"search_files","arguments":{"pattern":"mcp-marker.txt","target":"files"}}),
        )?;
        let read = rpc(
            8,
            "tools/call",
            json!({"name":"read_file","arguments":{"path":"mcp-marker.txt"}}),
        )?;
        if search["result"]["isError"] == true
            || read["result"]["isError"] == true
            || !search["result"].to_string().contains("mcp-marker.txt")
            || read["result"]["content"][0]["text"].as_str().is_none()
        {
            return Err(format!("RSS tool call failed: {search}; {read}"));
        }
        Ok(read["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .to_string())
    })();
    drop(stdin);
    let status = child.wait().map_err(|e| e.to_string())?;
    if result.is_ok() && task == "process lifecycle close" {
        use std::os::unix::process::ExitStatusExt;
        if status.signal() != Some(9) {
            return Err(format!("unexpected relay exit: {status}"));
        }
        let root = root.ok_or("missing relay fixture root")?;
        fs::write(
            root.join("process-relay-closed"),
            json!({"pid":child.id(),"signal":status.signal()}).to_string(),
        )
        .map_err(|e| e.to_string())?;
        // Keep ACP prompt active so run teardown cannot explain the process reap.
        wait_for_fixture_file(&root.join("finish-process-prompt"))?;
        return result;
    }
    match result {
        Err(error) => Err(error),
        Ok(_) if !status.success() && task != "publication race relay" => {
            Err(format!("MCP relay exited: {status}"))
        }
        Ok(text) => Ok(text),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let config = Config {
        spawn_log: argument(&args, "--spawn-log"),
        events: argument(&args, "--events"),
        store: argument(&args, "--store"),
        caps: argument(&args, "--caps"),
        reply: args
            .iter()
            .position(|arg| arg == "--reply")
            .and_then(|index| args.get(index + 1))
            .cloned()
            .unwrap_or_else(|| "policy-reply".to_string()),
        replay: args
            .iter()
            .position(|arg| arg == "--replay")
            .and_then(|index| args.get(index + 1))
            .cloned()
            .unwrap_or_else(|| "REPLAY-SHOULD-NOT-APPEAR".to_string()),
        stop_reason: args
            .iter()
            .position(|arg| arg == "--stop-reason")
            .and_then(|index| args.get(index + 1))
            .cloned()
            .unwrap_or_else(|| "end_turn".to_string()),
        delay_ms: args
            .iter()
            .position(|arg| arg == "--delay-ms")
            .and_then(|index| args.get(index + 1))
            .and_then(|value| value.parse::<u64>().ok())
            .unwrap_or(0),
        init_delay_ms: args
            .iter()
            .position(|arg| arg == "--init-delay-ms")
            .and_then(|index| args.get(index + 1))
            .and_then(|value| value.parse::<u64>().ok())
            .unwrap_or(0),
        restore_delay_ms: args
            .iter()
            .position(|arg| arg == "--restore-delay-ms")
            .and_then(|index| args.get(index + 1))
            .and_then(|value| value.parse::<u64>().ok())
            .unwrap_or(0),
        hold: args.iter().any(|arg| arg == "--hold"),
        split_mcp: args.iter().any(|arg| arg == "--split-mcp"),
        hold_discovery: args.iter().any(|arg| arg == "--hold-discovery"),
        hold_task: args
            .windows(2)
            .find(|pair| pair[0] == "--hold-task")
            .map(|pair| pair[1].clone()),
    };
    if let Some(path) = config.spawn_log.as_ref()
        && let Ok(mut file) = OpenOptions::new().create(true).append(true).open(path)
    {
        let _ = writeln!(file, "spawn");
    }

    let harness = Harness {
        config,
        out: Arc::new(Mutex::new(io::stdout())),
        pending: Arc::new(Mutex::new(HashMap::new())),
        next_session: AtomicU64::new(0),
        mcp: Mutex::new(None),
    };
    harness.record("process/spawn", json!({"pid": std::process::id()}));
    let stdin = io::stdin();
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        let Ok(message) = serde_json::from_str::<Value>(&line) else {
            continue;
        };
        match message.get("method").and_then(Value::as_str) {
            Some("initialize") => harness.initialize(
                message.get("id").unwrap_or(&Value::Null),
                message.get("params").unwrap_or(&Value::Null),
            ),
            Some("session/new") => harness.new_session(
                message.get("id").unwrap_or(&Value::Null),
                message.get("params").unwrap_or(&Value::Null),
            ),
            Some(method @ ("session/load" | "session/resume")) => harness.restore(
                method,
                message.get("id").unwrap_or(&Value::Null),
                message.get("params").unwrap_or(&Value::Null),
            ),
            Some("session/prompt") => harness.prompt(
                message.get("id").unwrap_or(&Value::Null),
                message.get("params").unwrap_or(&Value::Null),
            ),
            Some("session/cancel") => harness.cancel(message.get("params").unwrap_or(&Value::Null)),
            _ if matches!(
                message["id"].as_str(),
                Some(
                    "forged-read-permission" | "native-fs" | "native-fs-write" | "native-terminal"
                )
            ) =>
            {
                harness.record("host/callback_response", message);
            }
            _ => {}
        }
    }
    harness.record("stdin/eof", json!({"pid": std::process::id()}));
    if let Some(release) = argument(&args, "--eof-release") {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        while !release.exists() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }
}
