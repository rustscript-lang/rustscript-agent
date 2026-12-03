//! Test-only deterministic ACP v1 downstream harness.
//!
//! This fixture is compiled by `tests/acp_proxy_tests.rs` with `rustc` so the
//! integration tests can exercise the packaged `rustscript-agent acp proxy`
//! binary over real pipes without adding a second shipped binary target.
//!
//! It speaks one JSON-RPC object per line using `serde_json`. It is a peer
//! implementation for tests, not production transport code; the production
//! path uses `agent-client-protocol` framing only.
//!
//! Modes (`FAKE_ACP_MODE`):
//! - `normal` (default): initialize, session/new, session/prompt with
//!   streamed updates and one permission request.
//! - `cancel`: prompt emits one update and stays pending until
//!   `session/cancel` names that session.
//! - `exit_on_prompt`: record the prompt, write the stderr marker, exit 3
//!   without answering so the proxy must fail the pending request upstream.
//! - `coalesced`: answer the prompt and emit a `session/update` in one write so
//!   the proxy must keep the response ahead of the notification.
//! - `hold`: answer `session/new` and `initialize`, stream one update for a
//!   prompt, then ignore both cancellation and the prompt while keeping stdout
//!   open; exit on stdin EOF.
//! - `stubborn`: like `hold` for prompts, but also ignore stdin EOF for a long
//!   time so the proxy must terminate the owned process group.
//! - `blocked`: stop reading stdin when `fixture/block` arrives, keeping stdout
//!   open, so forwarded traffic fills the pipe and the proxy must enforce its
//!   shutdown deadline.
//! - `reply_update_then_exit`: hold one prompt, then on `session/cancel` write a
//!   `session/update` followed by the prompt result in one system write and exit,
//!   exposing a settlement that must not overtake the earlier update.
//! - `delayed_load`: answer `session/load` and `session/resume` with `{}` after a
//!   short delay, so a setup accepted before shutdown completes while the proxy
//!   is already settling.
//! - `blocked_late_load`: the same delayed setup answer, then block on the
//!   `fixture/block` notification without reading stdin again, so a filled pipe
//!   keeps the proxy's synthetic cancellation away from this application.
//! - `flood`: stream a known, finite update backlog for one prompt before holding
//!   it, so a client that stops reading blocks the proxy's physical stdout flush.
//! - `own_mcp`: start the session's injected stdio server and drive real tools.
//!
//! `FAKE_ACP_RECORD` is a JSONL event log: every received request or
//! notification is appended as `{"event": <name>, "data": <payload>}`. Tests
//! assert the recorded declarations and payloads after the proxy exits.

use std::collections::HashMap;
use std::env;
use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, Write};
use std::process::Command;
use std::time::Duration;

use serde_json::{Value, json};

mod owning_mcp;

const DEFAULT_MARKER: &str = "fixture-benign-stderr-marker";
/// Number of `session/update` notifications `flood` streams for one prompt.
const FLOOD_UPDATES: usize = 96;
/// Text payload of each flooded update, before JSON framing.
const FLOOD_TEXT_BYTES: usize = 16 * 1024;
/// Delay before a `delayed_load` setup response, measured from the request.
const DELAYED_LOAD: Duration = Duration::from_millis(250);

struct PendingPrompt {
    session_id: String,
    prompt_id: Value,
}

struct Harness {
    mode: String,
    events: Option<File>,
    out: io::Stdout,
    sessions: HashMap<String, PendingPrompt>,
    next_session: u64,
    next_permission: u64,
    mcp: Option<owning_mcp::Mcp>,
}

impl Harness {
    fn record(&mut self, event: &str, data: Value) {
        if let Some(file) = self.events.as_mut() {
            // Tests read the log while this peer is running and may terminate
            // it during shutdown. Append the JSON and delimiter together.
            let mut line = serde_json::to_vec(&json!({ "event": event, "data": data }))
                .expect("serialize fixture event");
            line.push(b'\n');
            file.write_all(&line).expect("append fixture event");
        }
    }

    fn send(&mut self, message: Value) {
        let line = serde_json::to_string(&message).expect("serialize fixture message");
        let result = self
            .out
            .write_all(format!("{line}\n").as_bytes())
            .and_then(|()| self.out.flush());
        if let Err(error) = result {
            // The proxy may stop reading its child's stdout during teardown.
            // Keep serving stdin so the test can still assert what the proxy
            // forwarded before it closed the connection.
            self.record(
                "stdout_write_error",
                json!({ "kind": error.kind().to_string() }),
            );
        }
    }

    /// Write two protocol lines in one system write. This is the same-write
    /// peer shape that exposes an unordered settlement overtaking a later
    /// notification.
    fn send_pair(&mut self, first: Value, second: Value) {
        let first = serde_json::to_string(&first).expect("serialize fixture message");
        let second = serde_json::to_string(&second).expect("serialize fixture message");
        let result = self
            .out
            .write_all(format!("{first}\n{second}\n").as_bytes())
            .and_then(|()| self.out.flush());
        if let Err(error) = result {
            self.record(
                "stdout_write_error",
                json!({ "kind": error.kind().to_string() }),
            );
        }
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

    fn update_message(&self, session_id: &str, update: Value) -> Value {
        json!({
            "jsonrpc": "2.0",
            "method": "session/update",
            "params": { "sessionId": session_id, "update": update }
        })
    }

    fn update(&mut self, session_id: &str, update: Value) {
        let message = self.update_message(session_id, update);
        self.send(message);
    }

    fn initialize(&mut self, id: &Value, params: &Value) {
        self.record("initialize", params.clone());
        let version = params
            .get("protocolVersion")
            .cloned()
            .unwrap_or_else(|| json!(1));
        self.respond(
            id,
            json!({
                "protocolVersion": version,
                "agentCapabilities": {
                    "loadSession": self.mode != "resume_only",
                    "sessionCapabilities": if self.mode == "load_only" {
                        json!({ "_meta": { "fixture": "no-resume" } })
                    } else {
                        json!({ "resume": {}, "_meta": { "fixture": "resume" } })
                    },
                    "promptCapabilities": {
                        "image": false,
                        "audio": false,
                        "embeddedContext": false
                    }
                },
                "agentInfo": {
                    "name": "fake-acp-harness",
                    "title": "Fake ACP Harness",
                    "version": "0.1.0"
                },
                "_meta": { "fixture": "agent-meta" }
            }),
        );
    }

    fn new_session(&mut self, method: &str, id: &Value, params: &Value) {
        if method != "session/new" {
            // ACP v1 `session/load` and `session/resume` responses carry no
            // session id: the request already names the session.
            let session_id = params
                .get("sessionId")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            self.record(method, json!({ "params": params, "sessionId": session_id }));
            if matches!(self.mode.as_str(), "delayed_load" | "blocked_late_load") {
                // Complete a setup that was accepted before shutdown while the
                // proxy is already settling.
                std::thread::sleep(DELAYED_LOAD);
            }
            self.respond(id, json!({}));
            self.record(
                "setup_responded",
                json!({ "method": method, "sessionId": session_id }),
            );
            return;
        }
        self.next_session += 1;
        let session_id = format!("fixture-session-{}", self.next_session);
        self.record(method, json!({ "params": params, "sessionId": session_id }));
        if self.mode == "own_mcp" {
            match owning_mcp::start(self, params) {
                Ok(mcp) => self.mcp = Some(mcp),
                Err(error) => {
                    self.record("mcp_error", json!(error));
                    self.respond_error(id, -32603, &error);
                    return;
                }
            }
        }
        self.respond(id, json!({ "sessionId": session_id }));
    }

    fn prompt(&mut self, id: &Value, params: &Value) {
        let session_id = params
            .get("sessionId")
            .and_then(Value::as_str)
            .expect("prompt sessionId")
            .to_owned();
        self.record("session/prompt", params.clone());
        if self.mode == "own_mcp" {
            let result = match self.mcp.take() {
                Some(mut mcp) => {
                    let result = mcp.turn(self, &session_id);
                    self.mcp = Some(mcp);
                    result
                }
                None => Err("no owned MCP server".to_owned()),
            };
            match result {
                Ok(()) => self.respond(id, json!({ "stopReason": "end_turn" })),
                Err(error) => {
                    self.record("mcp_error", json!(error));
                    self.respond_error(id, -32603, &error);
                }
            }
            return;
        }

        if self.mode == "exit_on_prompt" {
            self.record("prompt_exit", json!({ "sessionId": session_id }));
            let marker =
                env::var("FAKE_ACP_STDERR_MARKER").unwrap_or_else(|_| DEFAULT_MARKER.to_owned());
            eprintln!("{marker}");
            std::process::exit(3);
        }

        if self.mode == "coalesced" {
            let response = json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": { "stopReason": "end_turn" }
            });
            let update = self.update_message(
                &session_id,
                json!({
                    "sessionUpdate": "agent_message_chunk",
                    "content": { "type": "text", "text": "after-response" }
                }),
            );
            self.send_pair(response, update);
            return;
        }

        if self.mode == "flood" {
            // A known, finite backlog: the proxy must read all of it and hand
            // it to the client sink, but a client that stops reading blocks the
            // physical flush well before the proxy's hard bound.
            for index in 0..FLOOD_UPDATES {
                let prefix = format!("flood-{index:03}-");
                let padding = "x".repeat(FLOOD_TEXT_BYTES.saturating_sub(prefix.len()));
                self.update(
                    &session_id,
                    json!({
                        "sessionUpdate": "agent_message_chunk",
                        "content": { "type": "text", "text": format!("{prefix}{padding}") }
                    }),
                );
            }
            self.record(
                "flood_complete",
                json!({ "updates": FLOOD_UPDATES, "textBytes": FLOOD_TEXT_BYTES }),
            );
            self.sessions.insert(
                format!("prompt:{id}"),
                PendingPrompt {
                    session_id,
                    prompt_id: id.clone(),
                },
            );
            return;
        }

        self.update(
            &session_id,
            json!({
                "sessionUpdate": "agent_message_chunk",
                "content": { "type": "text", "text": "working" }
            }),
        );

        if matches!(
            self.mode.as_str(),
            "cancel" | "hold" | "stubborn" | "reply_update_then_exit"
        ) {
            self.sessions.insert(
                format!("prompt:{id}"),
                PendingPrompt {
                    session_id,
                    prompt_id: id.clone(),
                },
            );
            return;
        }

        self.update(
            &session_id,
            json!({
                "sessionUpdate": "tool_call",
                "toolCallId": "fixture-call-1",
                "title": "Fixture read",
                "kind": "read",
                "status": "pending"
            }),
        );
        self.update(
            &session_id,
            json!({
                "sessionUpdate": "tool_call_update",
                "toolCallId": "fixture-call-1",
                "status": "in_progress"
            }),
        );

        self.next_permission += 1;
        let permission_id = json!(format!("fixture-permission-{}", self.next_permission));
        self.record(
            "permission_request",
            json!({ "sessionId": session_id, "permissionId": permission_id }),
        );
        self.sessions.insert(
            permission_id.to_string(),
            PendingPrompt {
                session_id: session_id.clone(),
                prompt_id: id.clone(),
            },
        );
        self.send(json!({
            "jsonrpc": "2.0",
            "id": permission_id,
            "method": "session/request_permission",
            "params": {
                "sessionId": session_id,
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
    }

    fn cancel(&mut self, params: &Value) {
        let session_id = params
            .get("sessionId")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        self.record("session/cancel", params.clone());

        if self.mode == "reply_update_then_exit" {
            let key = self
                .sessions
                .iter()
                .find(|(_, pending)| pending.session_id == session_id)
                .map(|(key, _)| key.clone());
            if let Some(key) = key {
                let pending = self
                    .sessions
                    .remove(&key)
                    .expect("pending prompt observed above");
                // One system write: the earlier update and the prompt result
                // are both read before the proxy observes the harness exit.
                let update = self.update_message(
                    &pending.session_id,
                    json!({
                        "sessionUpdate": "agent_message_chunk",
                        "content": { "type": "text", "text": "before-result" }
                    }),
                );
                let response = json!({
                    "jsonrpc": "2.0",
                    "id": pending.prompt_id,
                    "result": { "stopReason": "end_turn" }
                });
                self.send_pair(update, response);
            }
            std::process::exit(0);
        }

        if matches!(self.mode.as_str(), "hold" | "stubborn") {
            // Deliberately non-cooperative: the pending prompt stays pending.
            return;
        }
        let key = self
            .sessions
            .iter()
            .find(|(_, pending)| pending.session_id == session_id)
            .map(|(key, _)| key.clone());
        if let Some(key) = key {
            let pending = self
                .sessions
                .remove(&key)
                .expect("pending prompt observed above");
            self.respond(&pending.prompt_id, json!({ "stopReason": "cancelled" }));
        }
    }

    fn permission_response(&mut self, id: &Value, message: &Value) {
        self.record(
            "permission_response",
            json!({
                "id": id,
                "result": message.get("result").cloned(),
                "error": message.get("error").cloned(),
            }),
        );
        let Some(pending) = self.sessions.remove(&id.to_string()) else {
            self.record("unmatched_response", message.clone());
            return;
        };
        self.update(
            &pending.session_id,
            json!({
                "sessionUpdate": "tool_call_update",
                "toolCallId": "fixture-call-1",
                "status": "completed"
            }),
        );
        self.update(
            &pending.session_id,
            json!({
                "sessionUpdate": "agent_message_chunk",
                "content": { "type": "text", "text": "done" }
            }),
        );
        self.respond(&pending.prompt_id, json!({ "stopReason": "end_turn" }));
    }
}

fn main() {
    let mode = env::var("FAKE_ACP_MODE").unwrap_or_else(|_| "normal".to_owned());
    let events = env::var_os("FAKE_ACP_RECORD")
        .and_then(|path| OpenOptions::new().create(true).append(true).open(path).ok());
    let marker = env::var("FAKE_ACP_STDERR_MARKER").unwrap_or_else(|_| DEFAULT_MARKER.to_owned());
    eprintln!("{marker}");

    let mut harness = Harness {
        mode,
        events,
        out: io::stdout(),
        sessions: HashMap::new(),
        next_session: 0,
        next_permission: 0,
        mcp: None,
    };
    let args: Vec<String> = env::args().skip(1).collect();
    harness.record(
        "start",
        json!({
            "pid": std::process::id(),
            "args": args,
            "mode": harness.mode.clone()
        }),
    );

    if env::var_os("FAKE_ACP_SPAWN_DESCENDANT").is_some() {
        match Command::new("sleep").arg("120").spawn() {
            Ok(child) => harness.record("descendant", json!({ "pid": child.id() })),
            Err(error) => harness.record(
                "descendant_error",
                json!({ "error": error.kind().to_string() }),
            ),
        }
    }

    let stdin = io::stdin();
    let mut held = None;
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        if line.trim().is_empty() {
            continue;
        }
        let message: Value = match serde_json::from_str(&line) {
            Ok(message) => message,
            Err(error) => {
                harness.record("parse_error", json!({ "error": error.to_string() }));
                continue;
            }
        };
        let method = message.get("method").and_then(Value::as_str);
        let id = message.get("id");
        match method {
            Some("fixture/wire_size") => {
                let id = id.expect("wire size request id");
                let bytes = message["params"]["bytes"].as_u64().unwrap() as usize;
                let head = format!(r#"{{"jsonrpc":"2.0","id":{id},"result":{{"text":""#);
                let tail = "\"}}";
                let padding = "x".repeat(bytes - head.len() - tail.len());
                write!(harness.out, "{head}{padding}{tail}").ok();
                if message["params"]["newline"] == true {
                    writeln!(harness.out).ok();
                }
                harness.out.flush().ok();
            }
            Some("fixture/hold") => {
                held.get_or_insert_with(|| id.expect("held request id").clone());
                if message["params"]["barrier"] == true {
                    harness.record("held_barrier", json!({}));
                }
                if harness.mode == "numeric_overlap" {
                    harness.send(json!({ "jsonrpc": "2.0", "id": 71,
                        "method": "fixture/client_request", "params": {} }));
                }
            }
            Some("fixture/release") => {
                if let Some(id) = held.take() {
                    harness.respond(&id, json!({ "released": true }));
                }
            }
            Some("fixture/stderr") => {
                let secret = env::var("FAKE_ACP_DUMMY_AUTH").unwrap();
                let mut stderr = io::stderr().lock();
                for _ in 0..128 {
                    stderr.write_all(&[b'x'; 4096]).unwrap();
                }
                writeln!(stderr, "Bearer {secret}").unwrap();
                harness.respond(id.unwrap(), json!({ "drained": true }));
            }
            Some("initialize") => {
                if let Some(id) = id {
                    harness.initialize(id, message.get("params").unwrap_or(&Value::Null));
                } else {
                    harness.record("initialize_without_id", message.clone());
                }
            }
            Some(method @ ("session/new" | "session/load" | "session/resume")) => {
                harness.record("setup_wire", message.clone());
                if let Some(id) = id {
                    if message["params"]["_meta"]["hold"] == true {
                        held = Some(id.clone());
                        harness.record("setup_held", json!({}));
                        continue;
                    }
                    if matches!(
                        (harness.mode.as_str(), method),
                        ("load_only", "session/resume") | ("resume_only", "session/load")
                    ) {
                        harness.respond_error(id, -32601, "method not found");
                    } else {
                        harness.new_session(
                            method,
                            id,
                            message.get("params").unwrap_or(&Value::Null),
                        );
                    }
                }
            }
            Some("session/prompt") => {
                if let Some(id) = id {
                    harness.prompt(id, message.get("params").unwrap_or(&Value::Null));
                }
            }
            Some("notifications/initialized") => {
                harness.record(
                    "notifications/initialized",
                    message.get("params").cloned().unwrap_or(Value::Null),
                );
            }
            Some("fixture/block") => {
                harness.record(
                    "stdin_blocked",
                    message.get("params").cloned().unwrap_or(Value::Null),
                );
                if matches!(harness.mode.as_str(), "blocked" | "blocked_late_load") {
                    // Keep stdout open and stop reading stdin entirely. The
                    // proxy must not be able to finish a protocol drain once
                    // forwarded traffic fills this pipe.
                    loop {
                        std::thread::sleep(std::time::Duration::from_secs(60));
                    }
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
                let Some(id) = id else {
                    harness.record("stray_message", message.clone());
                    continue;
                };
                if harness.mode == "numeric_overlap" && id == &json!(71) {
                    harness.record("numeric_response", message.clone());
                    if let Some(id) = held.take() {
                        harness.respond(&id, json!({ "peerResult": message["result"] }));
                    }
                } else if id.as_str().map(|id| id.starts_with("fixture-permission-")) == Some(true)
                {
                    harness.permission_response(id, &message);
                } else {
                    harness.record("unmatched_response", message.clone());
                }
            }
        }
    }

    harness.record("stdin_eof", json!({ "mode": harness.mode.clone() }));
    if let Some(mcp) = harness.mcp.take() {
        if let Err(error) = mcp.finish(&mut harness) {
            harness.record("mcp_error", json!(error));
            eprintln!("{error}");
            std::process::exit(1);
        }
    }
    if matches!(
        harness.mode.as_str(),
        "stubborn" | "blocked" | "blocked_late_load"
    ) {
        harness.record("stubborn_sleep", json!({}));
        loop {
            std::thread::sleep(std::time::Duration::from_secs(60));
        }
    }
}
