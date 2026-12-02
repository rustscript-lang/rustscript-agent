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
use std::fs::OpenOptions;
use std::io::{self, BufRead, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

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
}

struct Harness {
    config: Config,
    out: Arc<Mutex<io::Stdout>>,
    pending: Arc<Mutex<HashMap<String, Value>>>,
    next_session: AtomicU64,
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
        self.record("session/new", json!({ "params": params, "sessionId": session_id }));
        // A created session exists even before its first prompt.
        if let Some(path) = self.config.store.as_ref()
            && let Ok(mut file) = OpenOptions::new().create(true).append(true).open(path)
        {
            let _ = writeln!(file, "{session_id}\t<create>");
        }
        self.respond(id, json!({ "sessionId": session_id }));
    }

    fn restore(&self, method: &str, id: &Value, params: &Value) {
        let session_id = params
            .get("sessionId")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        self.record(method, json!({ "params": params }));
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
        self.respond(id, json!({}));
        self.record("setup_responded", json!({ "method": method }));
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
        self.send(
            json!({ "jsonrpc": "2.0", "id": id, "result": { "stopReason": stop_reason } }),
        );
    }
}

fn argument(args: &[String], name: &str) -> Option<PathBuf> {
    args.iter()
        .position(|arg| arg == name)
        .and_then(|index| args.get(index + 1))
        .map(PathBuf::from)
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
        hold_task: args.windows(2).find(|pair| pair[0] == "--hold-task").map(|pair| pair[1].clone()),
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
            Some("session/cancel") => {
                harness.cancel(message.get("params").unwrap_or(&Value::Null))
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
