//! Deterministic ACP v1 harness for delegated-client tests.
//!
//! Compiled by `tests/acp_delegation_client_tests.rs` with `rustc`. It speaks
//! newline-delimited JSON-RPC over stdio and records every request in a JSONL
//! event log. Configuration is argv-only; no environment variable is needed.
//!
//! Modes:
//! - `normal`: both `resume` and `load` are advertised.
//! - `load_only`: only `loadSession` is advertised.
//! - `resume_only`: only `sessionCapabilities.resume` is advertised.
//! - `no_restore`: neither restore method is advertised.
//! - `reject_restore`: advertise restore but reject the restore request.
//! - `permission`: ask for permission before answering the prompt.
//! - `unsupported`: call `fs/read_text_file` before answering the prompt.
//! - `flood`: stream a configured number of updates before answering.
//! - `stubborn`: hold the prompt and ignore cancellation and stdin EOF.
//! - `crash`: exit while the prompt is pending.
//! - `late`: send an update after the prompt response.
//! - `decoy`: send a mismatched response and updates before the real response.
//! - `bad-update`: send wrong-session and schema-invalid updates first.
//! - `terminal`: request a terminal callback before answering.
//! - `permission-flood`: send many permission requests before answering.
//! - `exit-after-prompt`: answer once and exit, so the leader dies first.
//! - `group-helper`: keep a signal-ignoring helper in the same process group.
//! - `hang-setup`: record `session/new` and never answer it.
//! - `reject-first-new`: answer the first `session/new` with a protocol error
//!   after the `--fence` file appears, then behave normally.
//!
//! Sessions are remembered in `--store` so a fresh child process can restore
//! an ID created by an earlier child.

use std::collections::HashMap;
use std::env;
use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, Write};
use std::path::PathBuf;

use serde_json::{Value, json};

#[derive(Clone)]
struct Config {
    events: Option<PathBuf>,
    mode: String,
    store: Option<PathBuf>,
    reply: String,
    replay: String,
    stop_reason: String,
    descendant: bool,
    permission: bool,
    unsupported: bool,
    flood: usize,
    flood_bytes: usize,
    stubborn: bool,
    late: Option<String>,
    crash: bool,
    reject_restore: bool,
    big_frame: bool,
    utf8_cut: bool,
    sentinel: Option<PathBuf>,
    protocol_version: u64,
    decoy: bool,
    bad_update: bool,
    terminal: bool,
    permission_flood: usize,
    exit_after_prompt: bool,
    group_helper_seconds: Option<String>,
    helper_marker: Option<PathBuf>,
    hang_setup: bool,
    reject_first_new: bool,
    fence: Option<PathBuf>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            events: None,
            mode: "normal".to_owned(),
            store: None,
            reply: "delegated-reply".to_owned(),
            replay: "REPLAY-SHOULD-NOT-APPEAR".to_owned(),
            stop_reason: "end_turn".to_owned(),
            descendant: false,
            permission: false,
            unsupported: false,
            flood: 0,
            flood_bytes: 0,
            stubborn: false,
            late: None,
            crash: false,
            reject_restore: false,
            big_frame: false,
            utf8_cut: false,
            sentinel: None,
            protocol_version: 1,
            decoy: false,
            bad_update: false,
            terminal: false,
            permission_flood: 0,
            exit_after_prompt: false,
            group_helper_seconds: None,
            helper_marker: None,
            hang_setup: false,
            reject_first_new: false,
            fence: None,
        }
    }
}

struct Pending {
    session_id: String,
    prompt_id: Value,
}

struct Harness {
    config: Config,
    events: Option<File>,
    out: io::Stdout,
    sessions: HashMap<String, Pending>,
    flood: Option<(Value, String)>,
    flood_remaining: usize,
    next_session: u64,
    next_request: u64,
    new_requests: u64,
}

impl Harness {
    fn record(&mut self, event: &str, data: Value) {
        if let Some(file) = self.events.as_mut() {
            let _ = writeln!(file, "{}", json!({ "event": event, "data": data }));
            let _ = file.flush();
        }
    }

    fn send(&mut self, message: Value) {
        let line = serde_json::to_string(&message).expect("fixture message serializes");
        let _ = self
            .out
            .write_all(format!("{line}\n").as_bytes())
            .and_then(|()| self.out.flush());
    }

    fn respond(&mut self, id: &Value, result: Value) {
        self.send(json!({ "jsonrpc": "2.0", "id": id, "result": result }));
    }

    fn respond_error(&mut self, id: &Value, code: i64, message: &str) {
        self.send(json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": code, "message": message }
        }));
    }

    fn update(&mut self, session_id: &str, update: Value) {
        self.send(json!({
            "jsonrpc": "2.0",
            "method": "session/update",
            "params": { "sessionId": session_id, "update": update }
        }));
    }

    fn agent_text(&mut self, session_id: &str, text: &str) {
        self.update(
            session_id,
            json!({
                "sessionUpdate": "agent_message_chunk",
                "content": { "type": "text", "text": text }
            }),
        );
    }

    fn initialize(&mut self, id: &Value, params: &Value) {
        self.record("initialize", params.clone());
        if self.config.big_frame {
            let padding = "x".repeat(1024 * 1024 + 256);
            let _ = self.out.write_all(padding.as_bytes());
            let _ = self.out.write_all(b"\n");
            let _ = self.out.flush();
            return;
        }
        let (load, resume) = match self.config.mode.as_str() {
            "load_only" => (true, None),
            "resume_only" => (false, Some(json!({}))),
            "no_restore" => (false, None),
            _ => (true, Some(json!({}))),
        };
        let session_capabilities = match resume {
            Some(resume) => json!({ "resume": resume }),
            None => json!({}),
        };
        self.respond(
            id,
            json!({
                "protocolVersion": self.config.protocol_version,
                "agentCapabilities": {
                    "loadSession": load,
                    "sessionCapabilities": session_capabilities,
                    "promptCapabilities": {
                        "image": false,
                        "audio": false,
                        "embeddedContext": false
                    }
                },
                "agentInfo": {
                    "name": "delegation-fixture",
                    "title": "Delegation Fixture",
                    "version": "0.1.0"
                }
            }),
        );
    }

    fn remember(&mut self, session_id: &str) {
        if let Some(path) = self.config.store.as_ref()
            && let Ok(mut file) = OpenOptions::new().create(true).append(true).open(path)
        {
            let _ = writeln!(file, "{session_id}");
        }
    }

    fn known(&self, session_id: &str) -> bool {
        self.config.store.as_ref().is_none_or(|path| {
            std::fs::read_to_string(path).is_ok_and(|contents| {
                contents.lines().any(|line| line.trim() == session_id)
            })
        })
    }

    fn new_session(&mut self, id: &Value, params: &Value) {
        self.new_requests += 1;
        if self.config.hang_setup {
            // Observation fence for the client-side shutdown test: the request
            // is on the wire and will never be answered.
            self.record(
                "session/new",
                json!({ "params": params, "attempt": self.new_requests }),
            );
            return;
        }
        if self.config.reject_first_new && self.new_requests == 1 {
            self.record(
                "session/new",
                json!({ "params": params, "attempt": self.new_requests }),
            );
            // Wait for the test's fence file so the caller can abandon its wait
            // before this protocol error is produced.
            if let Some(fence) = self.config.fence.clone() {
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
                while !fence.exists() && std::time::Instant::now() < deadline {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
            }
            self.respond_error(id, -32000, "first session/new rejected");
            return;
        }
        self.next_session += 1;
        let session_id = format!("fixture-session-{}-{}", std::process::id(), self.next_session);
        self.remember(&session_id);
        self.record(
            "session/new",
            json!({ "params": params, "sessionId": session_id }),
        );
        self.respond(id, json!({ "sessionId": session_id }));
    }

    fn restore(&mut self, method: &str, id: &Value, params: &Value) {
        let session_id = params
            .get("sessionId")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        self.record(
            method,
            json!({ "params": params, "sessionId": session_id }),
        );
        let allowed = match (self.config.mode.as_str(), method) {
            ("no_restore", _) => false,
            ("load_only", "session/resume") => false,
            ("resume_only", "session/load") => false,
            _ => true,
        };
        if self.config.reject_restore
            || self.config.mode == "reject_restore"
            || !allowed
            || !self.known(&session_id)
        {
            self.respond_error(id, -32000, "restore rejected");
            return;
        }
        if method == "session/load" && !self.config.replay.is_empty() {
            // Replay must be written before the load response. The client's
            // phase boundary drops it from the next prompt result.
            let replay = format!("REPLAY:{}:END", self.config.replay);
            self.agent_text(&session_id, &replay);
        }
        self.respond(id, json!({}));
        self.record("setup_responded", json!({ "method": method }));
    }

    fn prompt(&mut self, id: &Value, params: &Value) {
        let session_id = params
            .get("sessionId")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        self.record("session/prompt", params.clone());
        if self.config.crash {
            std::process::exit(3);
        }
        if self.config.permission_flood > 0 {
            self.flood = Some((id.clone(), session_id.clone()));
            self.flood_remaining = self.config.permission_flood;
            for index in 0..self.config.permission_flood {
                let request_id = json!(format!("fixture-permission-flood-{index}"));
                self.record(
                    "permission_request",
                    json!({ "id": request_id, "sessionId": session_id }),
                );
                self.send(json!({
                    "jsonrpc": "2.0",
                    "id": request_id,
                    "method": "session/request_permission",
                    "params": {
                        "sessionId": session_id,
                        "toolCall": {
                            "toolCallId": format!("fixture-flood-call-{index}"),
                            "title": "Fixture flood read",
                            "kind": "read",
                            "status": "pending"
                        },
                        "options": [
                            { "optionId": "allow", "name": "Allow", "kind": "allow_once" },
                            { "optionId": "deny", "name": "Deny", "kind": "reject_once" }
                        ]
                    }
                }));
            }
            return;
        }
        if self.config.terminal {
            self.next_request += 1;
            let request_id = json!(format!("fixture-terminal-{}", self.next_request));
            self.record(
                "terminal_request",
                json!({ "id": request_id, "sessionId": session_id }),
            );
            self.sessions.insert(
                request_id.to_string(),
                Pending {
                    session_id,
                    prompt_id: id.clone(),
                },
            );
            self.send(json!({
                "jsonrpc": "2.0",
                "id": request_id,
                "method": "terminal/create",
                "params": {
                    "sessionId": params.get("sessionId").cloned().unwrap_or(Value::Null),
                    "command": "sh",
                    "args": ["-c", "echo opened > \"$1\"", "sh", self.config.sentinel]
                }
            }));
            return;
        }
        if self.config.bad_update {
            // A well-formed update for a session this client does not own.
            self.update(
                "fixture-session-other",
                json!({
                    "sessionUpdate": "agent_message_chunk",
                    "content": { "type": "text", "text": "WRONG-SESSION" }
                }),
            );
            // Unknown update kind: typed SessionNotification parsing must fail.
            self.send(json!({
                "jsonrpc": "2.0",
                "method": "session/update",
                "params": {
                    "sessionId": session_id,
                    "update": { "sessionUpdate": "bogus_update" }
                }
            }));
            // Known kind with a content block missing its required field.
            self.send(json!({
                "jsonrpc": "2.0",
                "method": "session/update",
                "params": {
                    "sessionId": session_id,
                    "update": {
                        "sessionUpdate": "agent_message_chunk",
                        "content": { "type": "text" }
                    }
                }
            }));
            self.agent_text(&session_id, "VALID-");
        }
        if self.config.decoy {
            // A response-shaped frame whose id is the prompt id encoded as a
            // JSON string. It must not close the prompt text phase.
            let decoy_id = match id {
                Value::Number(number) => json!(number.to_string()),
                Value::String(text) => json!(format!("{text}-decoy")),
                _ => json!("decoy"),
            };
            self.record("decoy_response", json!({ "id": decoy_id }));
            self.respond(&decoy_id, json!({ "stopReason": "end_turn" }));
            self.agent_text(&session_id, "P-");
            // An unrelated response id must be dropped as well.
            self.respond(
                &json!("unrelated-response"),
                json!({ "stopReason": "end_turn" }),
            );
            self.agent_text(&session_id, "S-");
        }
        if self.config.flood > 0 {
            for index in 0..self.config.flood {
                let prefix = format!("flood-{index:03}-");
                let size = self.config.flood_bytes.saturating_sub(prefix.len());
                self.agent_text(&session_id, &format!("{prefix}{}", "x".repeat(size)));
            }
            self.respond(id, json!({ "stopReason": "end_turn" }));
            return;
        }
        if self.config.unsupported {
            self.next_request += 1;
            let request_id = json!(format!("fixture-fs-{}", self.next_request));
            self.record(
                "unsupported_request",
                json!({ "id": request_id, "path": self.config.sentinel }),
            );
            self.sessions.insert(
                request_id.to_string(),
                Pending {
                    session_id,
                    prompt_id: id.clone(),
                },
            );
            self.send(json!({
                "jsonrpc": "2.0",
                "id": request_id,
                "method": "fs/read_text_file",
                "params": {
                    "sessionId": params.get("sessionId").cloned().unwrap_or(Value::Null),
                    "path": self.config.sentinel
                }
            }));
            return;
        }
        if self.config.permission {
            self.next_request += 1;
            let request_id = json!(format!("fixture-permission-{}", self.next_request));
            self.record(
                "permission_request",
                json!({ "id": request_id, "sessionId": session_id }),
            );
            self.agent_text(&session_id, "working");
            self.sessions.insert(
                request_id.to_string(),
                Pending {
                    session_id,
                    prompt_id: id.clone(),
                },
            );
            self.send(json!({
                "jsonrpc": "2.0",
                "id": request_id,
                "method": "session/request_permission",
                "params": {
                    "sessionId": params.get("sessionId").cloned().unwrap_or(Value::Null),
                    "toolCall": {
                        "toolCallId": "fixture-call-1",
                        "title": "Fixture read",
                        "kind": "read",
                        "status": "pending"
                    },
                    "options": [
                        { "optionId": "allow", "name": "Allow", "kind": "allow_once" },
                        { "optionId": "deny", "name": "Deny", "kind": "reject_once" }
                    ]
                }
            }));
            return;
        }
        if self.config.stubborn {
            self.agent_text(&session_id, "working");
            self.sessions.insert(
                format!("prompt:{id}"),
                Pending {
                    session_id,
                    prompt_id: id.clone(),
                },
            );
            return;
        }
        self.finish_prompt(id, &session_id);
        if self.config.exit_after_prompt {
            std::process::exit(0);
        }
    }

    fn finish_prompt(&mut self, id: &Value, session_id: &str) {
        self.update(
            session_id,
            json!({
                "sessionUpdate": "agent_thought_chunk",
                "content": { "type": "text", "text": "THOUGHT-SHOULD-NOT-APPEAR" }
            }),
        );
        self.update(
            session_id,
            json!({
                "sessionUpdate": "tool_call",
                "toolCallId": "fixture-call-1",
                "title": "Fixture read",
                "kind": "read",
                "status": "pending"
            }),
        );
        if self.config.utf8_cut {
            let mut text = "a".repeat(32_766);
            text.push('€');
            self.agent_text(session_id, &text);
        } else {
            let reply = self.config.reply.clone();
            self.agent_text(session_id, &reply);
        }
        self.respond(id, json!({ "stopReason": self.config.stop_reason }));
        if let Some(late) = self.config.late.clone() {
            self.agent_text(session_id, &late);
        }
    }

    fn cancel(&mut self, params: &Value) {
        let session_id = params
            .get("sessionId")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        self.record("session/cancel", params.clone());
        if self.config.stubborn {
            return;
        }
        let key = self
            .sessions
            .iter()
            .find(|(_, pending)| pending.session_id == session_id)
            .map(|(key, _)| key.clone());
        if let Some(key) = key {
            if let Some(pending) = self.sessions.remove(&key) {
                self.respond(&pending.prompt_id, json!({ "stopReason": "cancelled" }));
            }
        }
    }

    fn response(&mut self, id: &Value, message: &Value) {
        if id
            .as_str()
            .is_some_and(|id| id.starts_with("fixture-permission-flood-"))
        {
            self.record(
                "permission_response",
                json!({ "result": message.get("result"), "error": message.get("error") }),
            );
            self.flood_remaining = self.flood_remaining.saturating_sub(1);
            if self.flood_remaining == 0
                && let Some((prompt_id, session_id)) = self.flood.take()
            {
                self.finish_prompt(&prompt_id, &session_id);
            }
            return;
        }
        let Some(pending) = self.sessions.remove(&id.to_string()) else {
            self.record("unmatched_response", message.clone());
            return;
        };
        if id
            .as_str()
            .is_some_and(|id| id.starts_with("fixture-terminal-"))
        {
            self.record(
                "terminal_response",
                json!({ "result": message.get("result"), "error": message.get("error") }),
            );
        } else if id.as_str().is_some_and(|id| id.starts_with("fixture-permission-")) {
            self.record(
                "permission_response",
                json!({ "result": message.get("result"), "error": message.get("error") }),
            );
        } else {
            self.record(
                "unsupported_response",
                json!({ "result": message.get("result"), "error": message.get("error") }),
            );
        }
        self.finish_prompt(&pending.prompt_id, &pending.session_id);
    }
}

fn parse_args() -> Config {
    let mut config = Config::default();
    let mut args = env::args().skip(1);
    while let Some(argument) = args.next() {
        let mut value = |name: &str| {
            args.next()
                .unwrap_or_else(|| panic!("missing value for {name}"))
        };
        match argument.as_str() {
            "--events" => config.events = Some(PathBuf::from(value("--events"))),
            "--mode" => config.mode = value("--mode"),
            "--store" => config.store = Some(PathBuf::from(value("--store"))),
            "--reply" => config.reply = value("--reply"),
            "--replay" => config.replay = value("--replay"),
            "--stop-reason" => config.stop_reason = value("--stop-reason"),
            "--late" => config.late = Some(value("--late")),
            "--flood" => config.flood = value("--flood").parse().expect("flood count"),
            "--flood-bytes" => {
                config.flood_bytes = value("--flood-bytes").parse().expect("flood bytes")
            }
            "--sentinel" => config.sentinel = Some(PathBuf::from(value("--sentinel"))),
            "--descendant" => config.descendant = true,
            "--permission" => config.permission = true,
            "--unsupported" => config.unsupported = true,
            "--stubborn" => config.stubborn = true,
            "--crash" => config.crash = true,
            "--reject-restore" => config.reject_restore = true,
            "--big-frame" => config.big_frame = true,
            "--utf8-cut" => config.utf8_cut = true,
            "--protocol-version" => {
                config.protocol_version = value("--protocol-version")
                    .parse()
                    .expect("protocol version")
            }
            "--decoy" => config.decoy = true,
            "--bad-update" => config.bad_update = true,
            "--terminal" => config.terminal = true,
            "--permission-flood" => {
                config.permission_flood = value("--permission-flood")
                    .parse()
                    .expect("permission flood count")
            }
            "--exit-after-prompt" => config.exit_after_prompt = true,
            "--group-helper" => config.group_helper_seconds = Some(value("--group-helper")),
            "--helper-marker" => config.helper_marker = Some(PathBuf::from(value("--helper-marker"))),
            "--hang-setup" => config.hang_setup = true,
            "--reject-first-new" => config.reject_first_new = true,
            "--fence" => config.fence = Some(PathBuf::from(value("--fence"))),
            other => panic!("unsupported fixture argument: {other}"),
        }
    }
    config
}

fn main() {
    let config = parse_args();
    let events = config
        .events
        .as_ref()
        .and_then(|path| OpenOptions::new().create(true).append(true).open(path).ok());
    let mut harness = Harness {
        config,
        events,
        out: io::stdout(),
        sessions: HashMap::new(),
        flood: None,
        flood_remaining: 0,
        next_session: 0,
        next_request: 0,
        new_requests: 0,
    };
    harness.record(
        "start",
        json!({ "pid": std::process::id(), "args": env::args().skip(1).collect::<Vec<_>>() }),
    );
    if harness.config.descendant {
        match std::process::Command::new("sleep").arg("120").spawn() {
            Ok(child) => harness.record("descendant", json!({ "pid": child.id() })),
            Err(error) => harness.record("descendant_error", json!(error.to_string())),
        }
    }
    if let Some(seconds) = harness.config.group_helper_seconds.clone() {
        // Stays in the harness process group, ignores SIGTERM, optionally
        // writes a marker after its own delay and then exits.
        let mut helper = std::process::Command::new("sh");
        helper
            .arg("-c")
            .arg("trap '' TERM; sleep \"$1\"; if [ -n \"$2\" ]; then : > \"$2\"; fi")
            .arg("sh")
            .arg(&seconds)
            .arg(
                harness
                    .config
                    .helper_marker
                    .as_ref()
                    .map(|path| path.to_string_lossy().into_owned())
                    .unwrap_or_default(),
            );
        match helper.spawn() {
            Ok(child) => harness.record("group_helper", json!({ "pid": child.id() })),
            Err(error) => harness.record("group_helper_error", json!(error.to_string())),
        }
    }

    let stdin = io::stdin();
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        if line.trim().is_empty() {
            continue;
        }
        let message: Value = match serde_json::from_str(&line) {
            Ok(message) => message,
            Err(error) => {
                harness.record("parse_error", json!(error.to_string()));
                continue;
            }
        };
        let method = message.get("method").and_then(Value::as_str);
        let id = message.get("id");
        match method {
            Some("initialize") => {
                if let Some(id) = id {
                    harness.initialize(id, message.get("params").unwrap_or(&Value::Null));
                }
            }
            Some("session/new") => {
                if let Some(id) = id {
                    harness.new_session(id, message.get("params").unwrap_or(&Value::Null));
                }
            }
            Some(method @ ("session/load" | "session/resume")) => {
                if let Some(id) = id {
                    harness.restore(method, id, message.get("params").unwrap_or(&Value::Null));
                }
            }
            Some("session/prompt") => {
                if let Some(id) = id {
                    harness.prompt(id, message.get("params").unwrap_or(&Value::Null));
                }
            }
            Some("session/cancel") => {
                harness.cancel(message.get("params").unwrap_or(&Value::Null));
            }
            Some(method) => {
                harness.record(
                    "unsupported_request",
                    json!({ "method": method, "id": id, "params": message.get("params") }),
                );
                if let Some(id) = id {
                    harness.respond_error(id, -32601, "method not found");
                }
            }
            None => {
                if let Some(id) = id {
                    harness.response(id, &message);
                }
            }
        }
    }
    harness.record("stdin_eof", json!({}));
    if harness.config.stubborn {
        loop {
            std::thread::sleep(std::time::Duration::from_secs(60));
        }
    }
}
