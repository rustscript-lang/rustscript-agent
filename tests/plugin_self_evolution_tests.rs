//! M1+M2: a pure RSS extension is captured with its descriptor, then a new
//! Gateway run discovers it beside the builtin dispatcher and persists the
//! actual VM result. The provider is scripted. Gateway, store, VM, approval,
//! and tools are not.

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use rustscript_agent::build_agent_gateway_app;
use rustscript_agent::plugins::InstallAuthorization;
use rustscript_agent::{
    AdmitRunRequest, AgentGatewayConfig, AgentGatewayState, AgentProviderHost, CancellationReason,
    EXTENSION_SETTLE_WAIT_BOUND, RunCancellation, ScriptedProvider,
};
use serde_json::{Value, json};
use std::io::BufRead;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[path = "support/owned_async_child.rs"]
mod owned_async_child;
use owned_async_child::OwnedAsyncChild;

const TOKEN: &str = "owner-control-token";
const EMBEDDING_PACKAGE: &str = "org.rustscript.embedding.tools";
const WORDCOUNT_ID: &str = "org.example.tools.wordcount";
const WORDCOUNT_DESCRIPTION: &str = "Count characters in a text argument";
const WRITE_FILE_DESCRIPTION: &str = "Write complete workspace file contents";

struct Http {
    address: SocketAddr,
    shutdown: tokio::sync::oneshot::Sender<()>,
    server: tokio::task::JoinHandle<std::io::Result<()>>,
}

impl Http {
    async fn bind(state: AgentGatewayState) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (shutdown, stopped) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            axum::serve(
                listener,
                build_agent_gateway_app(state).into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(async move {
                let _ = stopped.await;
            })
            .await
        });
        Self {
            address,
            shutdown,
            server,
        }
    }

    async fn request(&self, method: &str, path: &str, body: Value) -> (u16, Value, String) {
        let client: hyper_util::client::legacy::Client<_, Full<Bytes>> =
            hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
                .build_http();
        let request = hyper::Request::builder()
            .method(method)
            .uri(format!("http://{}{path}", self.address))
            .header(hyper::header::AUTHORIZATION, format!("Bearer {TOKEN}"))
            .header(hyper::header::CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(body.to_string())))
            .unwrap();
        eprintln!("HTTP {method} {path}");
        let response = tokio::time::timeout(Duration::from_secs(120), client.request(request))
            .await
            .unwrap()
            .unwrap();
        let status = response.status().as_u16();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let raw = String::from_utf8_lossy(&bytes).into_owned();
        let parsed = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, parsed, raw)
    }

    async fn request_with_key(
        &self,
        method: &str,
        path: &str,
        body: Value,
        idempotency_key: &str,
    ) -> (u16, Value, String) {
        let client: hyper_util::client::legacy::Client<_, Full<Bytes>> =
            hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
                .build_http();
        let request = hyper::Request::builder()
            .method(method)
            .uri(format!("http://{}{path}", self.address))
            .header(hyper::header::AUTHORIZATION, format!("Bearer {TOKEN}"))
            .header(hyper::header::CONTENT_TYPE, "application/json")
            .header("idempotency-key", idempotency_key)
            .body(Full::new(Bytes::from(body.to_string())))
            .unwrap();
        let response = tokio::time::timeout(Duration::from_secs(120), client.request(request))
            .await
            .unwrap()
            .unwrap();
        let status = response.status().as_u16();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let raw = String::from_utf8_lossy(&bytes).into_owned();
        let parsed = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, parsed, raw)
    }

    async fn close(self) {
        let _ = self.shutdown.send(());
        tokio::time::timeout(Duration::from_secs(5), self.server)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }
}

struct GatedProvider {
    state: Mutex<GatedState>,
    gate: Condvar,
}

struct GatedState {
    requests: Vec<Value>,
    pending: Option<Value>,
    released: bool,
    close_after: bool,
    closed: bool,
    /// When true the blocked provider returns immediately once the run's
    /// cancellation records or its absolute deadline passes. When false it
    /// ignores cancellation and stays blocked until released, which keeps a
    /// worker alive through the service's cancellation grace.
    cancel_aware: bool,
}

impl GatedProvider {
    fn new() -> Self {
        Self::with_cancel_awareness(true)
    }

    /// A gate that ignores run cancellation/expiry and only answers an
    /// explicit release. Used to hold a worker through the cancellation grace
    /// so a stop can be injected deterministically after a recorded deadline.
    fn new_ignoring_cancellation() -> Self {
        Self::with_cancel_awareness(false)
    }

    fn with_cancel_awareness(cancel_aware: bool) -> Self {
        Self {
            state: Mutex::new(GatedState {
                requests: Vec::new(),
                pending: None,
                released: false,
                close_after: false,
                closed: false,
                cancel_aware,
            }),
            gate: Condvar::new(),
        }
    }

    fn wait_for_index(&self, index: usize, limit: Duration) -> Option<Value> {
        let mut state = self.state.lock().expect("gated provider");
        let started = std::time::Instant::now();
        while state.requests.len() <= index {
            let remaining = limit.saturating_sub(started.elapsed());
            if remaining.is_zero() {
                return None;
            }
            let (next, timed_out) = self
                .gate
                .wait_timeout(state, remaining)
                .expect("gated provider");
            state = next;
            if timed_out.timed_out() && state.requests.len() <= index {
                return None;
            }
        }
        Some(state.requests[index].clone())
    }

    fn request_count(&self) -> usize {
        self.state.lock().expect("gated provider").requests.len()
    }

    fn release(&self, response: Value) {
        self.release_inner(response, false);
    }

    fn release_final(&self, response: Value) {
        self.release_inner(response, true);
    }

    fn release_inner(&self, response: Value, close_after: bool) {
        let mut state = self.state.lock().expect("gated provider");
        state.pending = Some(json!({
            "ok": true,
            "response": response,
            "error": {}
        }));
        state.released = true;
        state.close_after = close_after;
        self.gate.notify_all();
    }
}

impl AgentProviderHost for GatedProvider {
    fn call(&self, request: &Value, cancellation: &RunCancellation) -> Value {
        {
            let mut state = self.state.lock().expect("gated provider");
            state.requests.push(request.clone());
            self.gate.notify_all();
            if state.closed {
                return json!({
                    "ok": false,
                    "response": {},
                    "error": {"code": "scripted_exhausted", "message": "gated provider is closed"}
                });
            }
            while state.pending.is_none() {
                if state.cancel_aware
                    && (cancellation.requested().is_some() || cancellation.deadline_passed())
                {
                    return json!({
                        "ok": false,
                        "response": {},
                        "error": {"code": "cancelled", "message": "gated provider released by cancellation"}
                    });
                }
                let (next, timeout) = self
                    .gate
                    .wait_timeout(state, Duration::from_millis(20))
                    .expect("gated provider");
                state = next;
                if timeout.timed_out() && state.pending.is_none() {
                    continue;
                }
            }
            let response = state.pending.take().expect("released response");
            if state.close_after {
                state.closed = true;
            }
            response
        }
    }
}

async fn wait_run_terminal(service: &rustscript_agent::AgentService, run_id: &str) -> Vec<Value> {
    let started = std::time::Instant::now();
    loop {
        let events = service.run_events(run_id);
        if events
            .iter()
            .any(|event| event["event"] == "run.completed" || event["event"] == "run.failed")
        {
            return events;
        }
        if started.elapsed() > Duration::from_secs(90) {
            panic!("run {run_id} did not finish: {events:?}");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn tool_result_text(messages: &Value, call_id: &str) -> String {
    let rows = messages
        .get("data")
        .and_then(Value::as_array)
        .or_else(|| messages.as_array())
        .unwrap_or_else(|| panic!("messages have no rows: {messages}"));
    for message in rows {
        let Some(blocks) = message.get("content").and_then(Value::as_array) else {
            continue;
        };
        for block in blocks {
            if block.get("type").and_then(Value::as_str) == Some("tool_result")
                && block.get("tool_call_id").and_then(Value::as_str) == Some(call_id)
            {
                let result = block.get("result").filter(|value| !value.is_null());
                let content = block
                    .get("content")
                    .filter(|value| value.as_str().map(|text| !text.is_empty()).unwrap_or(true));
                return result
                    .or(content)
                    .map(ToString::to_string)
                    .unwrap_or_default();
            }
        }
    }
    panic!("missing persisted tool_result {call_id}: {messages}");
}

fn m4_tool_block_text(messages: &Value, call_id: &str) -> String {
    let rows = messages
        .get("data")
        .and_then(Value::as_array)
        .or_else(|| messages.as_array())
        .unwrap_or_else(|| panic!("messages have no rows: {messages}"));
    for message in rows {
        let Some(blocks) = message.get("content").and_then(Value::as_array) else {
            continue;
        };
        for block in blocks {
            if block.get("type").and_then(Value::as_str) == Some("tool_result")
                && block.get("tool_call_id").and_then(Value::as_str) == Some(call_id)
            {
                return block.to_string();
            }
        }
    }
    panic!("missing persisted tool_result block {call_id}: {messages}");
}

/// Model-visible text of one tool result: the `content` string the agent
/// replays into the next provider request. The durable `result` field is not
/// enough for a live model, so assertions about model visibility use this.
fn tool_result_content(messages: &Value, call_id: &str) -> String {
    let rows = messages
        .get("data")
        .and_then(Value::as_array)
        .or_else(|| messages.as_array())
        .unwrap_or_else(|| panic!("messages have no rows: {messages}"));
    for message in rows {
        let Some(blocks) = message.get("content").and_then(Value::as_array) else {
            continue;
        };
        for block in blocks {
            if block.get("type").and_then(Value::as_str) == Some("tool_result")
                && block.get("tool_call_id").and_then(Value::as_str) == Some(call_id)
            {
                return block
                    .get("content")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
            }
        }
    }
    panic!("missing persisted tool_result content {call_id}: {messages}");
}

fn run_pin(config: &AgentGatewayConfig, db: &Path, run_id: &str) -> Value {
    let persistence =
        rustscript_agent::GatewayPersistence::open(config, db).expect("reopen pin store");
    rustscript_agent::plugins::PluginControlStore::new(&persistence)
        .pin_for_run(run_id)
        .expect("run pin")
}

fn private_root(label: &str) -> PathBuf {
    let root = PathBuf::from(std::env::var("RUSTSCRIPT_AGENT_TEST_TMP").expect("lease tmp")).join(
        format!("self-evolution-{label}-{}", uuid::Uuid::new_v4().simple()),
    );
    std::fs::create_dir_all(&root).unwrap();
    root
}

fn wordcount_source() -> &'static str {
    r#"pub fn run(context: map) -> map {
    let mut text: string = "";
    if context.has("arguments") {
        if type(context["arguments"]) == "map" {
            let arguments: map = context["arguments"];
            if arguments.has("text") {
                if type(arguments["text"].copy()) == "string" {
                    let coerced: string = arguments["text"];
                    text = coerced;
                }
            }
        }
    }
    {
        data: {
            length: text.length
        }
    }
}
"#
}

fn marked_length_source() -> &'static str {
    r#"pub fn run(context: map) -> map {
    let mut text: string = "";
    if context.has("arguments") {
        if type(context["arguments"]) == "map" {
            let arguments: map = context["arguments"];
            if arguments.has("text") {
                if type(arguments["text"].copy()) == "string" {
                    let coerced: string = arguments["text"];
                    text = coerced;
                }
            }
        }
    }
    {
        data: {
            length: 2,
            observed: text.length
        }
    }
}
"#
}

fn write_package(dir: &Path, id: &str, description: &str, source: &str, direct: &str) {
    std::fs::create_dir_all(dir).unwrap();
    let manifest = format!(
        "format: rustscript.plugin/v1\n\
id: {id}\n\
version: 1.0.0\n\
kind: tool\n\
runtime: \">=0.1.0, <0.2.0\"\n\
contract: agent.tool/v1\n\
host_abi: agent.cap/v1\n\
entry:\n  \
path: run.rss\n  \
export: run\n\
dependencies: []\n\
capabilities: []\n\
effects:\n  \
contract: agent.effects/v1\n  \
entries:\n    \
run:\n      \
direct: {direct}\n      \
delegated: []\n"
    );
    std::fs::write(dir.join("manifest.yaml"), manifest).unwrap();
    std::fs::write(dir.join("run.rss"), source).unwrap();
    std::fs::write(
        dir.join("tool.yaml"),
        format!(
            "name: wordcount\ndescription: {description}\nparameters:\n  type: object\n  additionalProperties: false\n  properties:\n    text:\n      type: string\n  required:\n    - text\n"
        ),
    )
    .unwrap();
}

fn host_config(root: &Path) -> (AgentGatewayConfig, PathBuf, PathBuf, InstallAuthorization) {
    let home = root.join("workspace-home");
    let workspace = root.join("workspace");
    let source = root.join("controlled-source");
    let dev = source.join("dev");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(&workspace).unwrap();
    std::fs::create_dir_all(&dev).unwrap();
    let config_text = format!(
        "version: 1\nmodel:\n  provider: local-test\n  model: synthetic\nproviders:\n  local-test:\n    protocol: codex-responses\n    base_url: https://127.0.0.1:1\nworkspaces:\n  allowed_roots:\n    - '{}'\n  default: '{}'\n  named:\n    lifecycle: '{}'\n",
        workspace.display(),
        workspace.display(),
        workspace.display()
    );
    std::fs::write(home.join("config.yaml"), config_text).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for path in [root, &home, &workspace, &source, &dev] {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
    }
    let mut config = AgentGatewayConfig {
        bearer_token: Some(TOKEN.into()),
        ..AgentGatewayConfig::default()
    };
    config.approvals.write = "allow".into();
    let auth = InstallAuthorization {
        admin: true,
        accepted_publishers: Vec::new(),
        unsigned_dev_space: Some(dev),
    };
    (config, home, source, auth)
}

fn tool_by_name<'a>(request: &'a Value, name: &str) -> &'a Value {
    request["tools"]
        .as_array()
        .unwrap_or_else(|| panic!("provider request has no tools array: {request}"))
        .iter()
        .find(|tool| tool["name"] == name)
        .unwrap_or_else(|| panic!("provider request missing {name}: {request}"))
}

fn tool_call(id: &str, name: &str, arguments: Value) -> Value {
    json!({
        "text": "",
        "tool_calls": [{"id": id, "name": name, "arguments": arguments}],
        "usage": {"input_tokens": 1, "output_tokens": 1, "total_tokens": 2},
        "reasoning": "",
        "stop_reason": "tool_calls"
    })
}

fn stop_turn() -> Value {
    json!({
        "text": "done",
        "tool_calls": [],
        "usage": {"input_tokens": 1, "output_tokens": 1, "total_tokens": 2},
        "reasoning": "",
        "stop_reason": "stop"
    })
}

#[derive(Clone, Copy, Debug, Default)]
struct ProviderProgress {
    entered: usize,
    returned: usize,
}

#[derive(Debug, PartialEq)]
enum ObservedRunTerminal {
    Completed,
    Failed(Value),
    Cancelled(Value),
}

// The real integration fixture took 73.58s in its focused run; keep over 2x
// headroom while bounding a run that never publishes a terminal event.
const RUN_OBSERVER_TEST_WATCHDOG: Duration = Duration::from_secs(180);

/// Observation window for the run terminal event.
///
/// The window closes no later than the advertised admission deadline: a
/// `run.completed` that only arrives after admission has expired must never be
/// accepted as a success. A deadline that has already passed when observation
/// starts yields a deadline of "now", so the observer fails immediately as an
/// observation timeout instead of granting extra time. The test watchdog stays
/// a separate upper bound so a run that never publishes a terminal event cannot
/// hang the suite.
fn run_observer_watchdog_deadline(
    deadline_at_ms: u64,
    observed_wall_time: SystemTime,
    observed_monotonic_time: tokio::time::Instant,
) -> tokio::time::Instant {
    let wall_deadline = UNIX_EPOCH
        .checked_add(Duration::from_millis(deadline_at_ms))
        .expect("admitted run deadline must fit system time");
    let remaining = wall_deadline
        .duration_since(observed_wall_time)
        .unwrap_or_default();
    let admitted_deadline = observed_monotonic_time + remaining;
    std::cmp::min(
        admitted_deadline,
        observed_monotonic_time + RUN_OBSERVER_TEST_WATCHDOG,
    )
}

/// The terminal event currently stored for the run, if any.
fn stored_terminal_event(events: &[Value]) -> Option<&Value> {
    events.iter().find(|event| {
        matches!(
            event["event"].as_str(),
            Some("run.completed" | "run.failed" | "run.cancelled")
        )
    })
}

fn observe_run_terminal(
    events: &[Value],
    progress: ProviderProgress,
) -> Option<ObservedRunTerminal> {
    let terminal = stored_terminal_event(events)?;
    match terminal["event"].as_str()? {
        "run.failed" => Some(ObservedRunTerminal::Failed(terminal["data"].clone())),
        "run.cancelled" => Some(ObservedRunTerminal::Cancelled(terminal["data"].clone())),
        "run.completed" => {
            let final_model_committed = events
                .iter()
                .any(|event| event["event"] == "model.completed" && event["data"]["turn"] == 4);
            if progress.returned == 4 && final_model_committed {
                Some(ObservedRunTerminal::Completed)
            } else {
                None
            }
        }
        _ => None,
    }
}

/// One observation tick bounded by the admitted deadline.
///
/// Ordering and re-sampling are the point: the admission deadline is checked
/// *before* the terminal predicate, and twice per tick. `now_before_read` is
/// sampled by the loop before it reads events; `now_after_read` is sampled
/// again once the event and progress reads have returned. A read or wait that
/// crosses the window turns the tick into an observation timeout even when the
/// pre-read sample was still inside it, so the observer never accepts a
/// terminal merely because it was timely on an earlier sample. Only a tick
/// whose two samples are both strictly inside the window may accept a
/// terminal, and the loop still checks the deadline before reading events at
/// all.
///
/// Stored terminals also carry `timestamp`, the epoch-millisecond commit
/// instant produced by `domain::timestamp()` (the same clock and unit as the
/// admitted `deadline_at_ms`, see `GatewayEvent::timestamp` in
/// `src/gateway/store.rs`), so a terminal committed after admission is rejected
/// even if the loop happened to read it inside the window. A fixture that omits
/// the stored commit time cannot prove admissibility and is rejected rather
/// than assumed timely.
fn observe_terminal_within_deadline(
    events: &[Value],
    progress: ProviderProgress,
    now_before_read: tokio::time::Instant,
    now_after_read: tokio::time::Instant,
    deadline: tokio::time::Instant,
    deadline_at_ms: u64,
) -> Option<ObservedRunTerminal> {
    if now_before_read >= deadline || now_after_read >= deadline {
        return None;
    }
    let terminal = observe_run_terminal(events, progress)?;
    let committed_at_ms = stored_terminal_event(events)?["timestamp"].as_u64()?;
    if committed_at_ms > deadline_at_ms {
        return None;
    }
    Some(terminal)
}

#[test]
fn run_observer_deadline_never_exceeds_the_admitted_boundary() {
    let wall_now = UNIX_EPOCH + Duration::from_secs(5_000);
    let monotonic_now = tokio::time::Instant::now();
    let now_ms = 5_000_000;

    let boundary_watchdog = run_observer_watchdog_deadline(now_ms, wall_now, monotonic_now);
    assert_eq!(
        boundary_watchdog, monotonic_now,
        "the observer must stop accepting terminals at the admitted deadline itself, not two seconds later"
    );

    let expired_watchdog = run_observer_watchdog_deadline(now_ms - 5_000, wall_now, monotonic_now);
    assert_eq!(
        expired_watchdog, monotonic_now,
        "an already expired admission deadline must fail as an observation timeout without waiting"
    );

    let future_watchdog = run_observer_watchdog_deadline(now_ms + 1_000, wall_now, monotonic_now);
    assert_eq!(
        future_watchdog,
        monotonic_now + Duration::from_secs(1),
        "the observation window must end at the admitted deadline and never extend past it"
    );
    assert!(
        future_watchdog <= monotonic_now + Duration::from_secs(1),
        "the observer must never accept run.completed after the admitted deadline"
    );

    let long_watchdog = run_observer_watchdog_deadline(now_ms + 300_000, wall_now, monotonic_now);
    assert_eq!(
        long_watchdog,
        monotonic_now + RUN_OBSERVER_TEST_WATCHDOG,
        "the test watchdog must bound waits independently of the configured run lifetime"
    );
    assert!(
        long_watchdog < monotonic_now + Duration::from_secs(300),
        "the watchdog cap must shorten the window, not replace the admitted deadline"
    );
}

#[test]
fn run_observer_reports_failure_or_cancellation_before_fourth_response() {
    let progress = ProviderProgress {
        entered: 1,
        returned: 1,
    };
    let failed = json!({"error_code": "controlled_failure", "message": "before turn four"});
    let cancelled = json!({"status": "cancelled", "reason": "controlled_cancel"});
    let observed = [
        ("run.failed", failed.clone()),
        ("run.cancelled", cancelled.clone()),
    ]
    .map(|(event, data)| observe_run_terminal(&[json!({"event": event, "data": data})], progress));

    assert_eq!(
        observed,
        [
            Some(ObservedRunTerminal::Failed(failed)),
            Some(ObservedRunTerminal::Cancelled(cancelled)),
        ],
        "terminal failure/cancellation must be reported without waiting for the success-only fourth-turn predicates"
    );
}

#[test]
fn run_observer_requires_fourth_response_and_commit_for_success() {
    let progress = ProviderProgress {
        entered: 4,
        returned: 3,
    };
    let mut events = vec![
        json!({"event": "run.completed", "data": {"status": "completed"}}),
        json!({"event": "model.completed", "data": {"turn": 3}}),
    ];
    assert_eq!(observe_run_terminal(&events, progress), None);

    events.push(json!({"event": "model.completed", "data": {"turn": 4}}));
    assert_eq!(observe_run_terminal(&events, progress), None);

    assert_eq!(
        observe_run_terminal(
            &events,
            ProviderProgress {
                entered: 4,
                returned: 4,
            }
        ),
        Some(ObservedRunTerminal::Completed)
    );
}

/// Stored events for a completed run whose terminal committed at
/// `committed_at_ms` (epoch milliseconds, the same clock as `deadline_at_ms`).
fn completed_run_events(committed_at_ms: u64) -> Vec<Value> {
    vec![
        json!({
            "event": "model.completed",
            "timestamp": committed_at_ms.saturating_sub(1),
            "data": {"turn": 4}
        }),
        json!({
            "event": "run.completed",
            "timestamp": committed_at_ms,
            "data": {"status": "completed"}
        }),
    ]
}

#[test]
fn run_observer_rejects_stored_completion_once_admission_deadline_passed() {
    let progress = ProviderProgress {
        entered: 4,
        returned: 4,
    };
    let deadline_at_ms = 5_000_000;
    // The terminal is already durable and was committed inside admission, so
    // only the deadline check running before the terminal predicate can reject
    // it. This is the exact shape the old loop accepted as success.
    let events = completed_run_events(deadline_at_ms - 1);
    let deadline = tokio::time::Instant::now();
    assert_eq!(
        observe_terminal_within_deadline(
            &events,
            progress,
            deadline,
            deadline,
            deadline,
            deadline_at_ms
        ),
        None,
        "a window whose remaining time is now must fail as an observation timeout even when a qualifying run.completed is already stored"
    );
    assert_eq!(
        observe_terminal_within_deadline(
            &events,
            progress,
            deadline + Duration::from_secs(5),
            deadline + Duration::from_secs(5),
            deadline,
            deadline_at_ms
        ),
        None,
        "an already expired admission deadline must never accept a stored run.completed"
    );
}

#[test]
fn run_observer_rejects_stored_terminal_committed_after_admission() {
    let progress = ProviderProgress {
        entered: 4,
        returned: 4,
    };
    let deadline_at_ms = 5_000_000;
    let now = tokio::time::Instant::now();
    let deadline = now + Duration::from_secs(10);
    let late = completed_run_events(deadline_at_ms + 1);
    assert_eq!(
        observe_terminal_within_deadline(&late, progress, now, now, deadline, deadline_at_ms),
        None,
        "a run.completed committed after the admitted deadline is not an admissible success"
    );
    let on_boundary = completed_run_events(deadline_at_ms);
    assert_eq!(
        observe_terminal_within_deadline(
            &on_boundary,
            progress,
            now,
            now,
            deadline,
            deadline_at_ms
        ),
        Some(ObservedRunTerminal::Completed),
        "a terminal committed exactly at the deadline still satisfies timestamp <= deadline_at_ms"
    );
    let mut unstamped = completed_run_events(deadline_at_ms - 1);
    for event in &mut unstamped {
        event.as_object_mut().unwrap().remove("timestamp");
    }
    assert_eq!(
        observe_terminal_within_deadline(&unstamped, progress, now, now, deadline, deadline_at_ms),
        None,
        "without a stored commit instant the observer cannot prove admissibility"
    );
}

#[test]
fn run_observer_accepts_completion_before_admission_deadline() {
    let progress = ProviderProgress {
        entered: 4,
        returned: 4,
    };
    let deadline_at_ms = 5_000_000;
    let now = tokio::time::Instant::now();
    let deadline = now + Duration::from_secs(10);
    let events = completed_run_events(deadline_at_ms - 60_000);
    assert_eq!(
        observe_terminal_within_deadline(&events, progress, now, now, deadline, deadline_at_ms),
        Some(ObservedRunTerminal::Completed),
        "a terminal committed before the deadline inside the observation window must still be accepted"
    );
    let insufficient = ProviderProgress {
        entered: 4,
        returned: 3,
    };
    assert_eq!(
        observe_terminal_within_deadline(&events, insufficient, now, now, deadline, deadline_at_ms),
        None,
        "the deadline bound must not relax the fourth-response success predicate"
    );
}

/// A tick that sampled only *before* the read is not enough: the read itself
/// can cross the window. The post-read sample is the one that authorizes
/// acceptance, so a terminal that was timely on the pre-read sample but is
/// observed after the deadline must still be rejected as an observation
/// timeout. The control keeps the both-samples-inside tick accepting.
#[test]
fn run_observer_rejects_terminal_when_read_crosses_admission_deadline() {
    let progress = ProviderProgress {
        entered: 4,
        returned: 4,
    };
    let deadline_at_ms = 5_000_000;
    let window_end = tokio::time::Instant::now();
    let before_read = window_end - Duration::from_secs(1);
    let after_read = window_end + Duration::from_secs(1);
    // The terminal itself is admissible: it was committed inside admission.
    let events = completed_run_events(deadline_at_ms - 60_000);
    assert_eq!(
        observe_terminal_within_deadline(
            &events,
            progress,
            before_read,
            after_read,
            window_end,
            deadline_at_ms
        ),
        None,
        "a tick whose post-read sample is past the deadline must time out even though its pre-read sample was inside the window and the stored terminal committed before admission"
    );
    assert_eq!(
        observe_terminal_within_deadline(
            &events,
            progress,
            before_read,
            before_read,
            window_end,
            deadline_at_ms
        ),
        Some(ObservedRunTerminal::Completed),
        "a tick whose pre-read and post-read samples are both inside the window still accepts a timely run.completed"
    );
}

#[derive(Clone)]
struct ProgressObservedProvider {
    inner: ScriptedProvider,
    progress: tokio::sync::watch::Sender<ProviderProgress>,
}

impl ProgressObservedProvider {
    fn new(inner: ScriptedProvider) -> (Self, tokio::sync::watch::Receiver<ProviderProgress>) {
        let (progress, receiver) = tokio::sync::watch::channel(ProviderProgress::default());
        (Self { inner, progress }, receiver)
    }
}

impl AgentProviderHost for ProgressObservedProvider {
    fn call(&self, request: &Value, cancellation: &RunCancellation) -> Value {
        self.progress
            .send_modify(|progress| progress.entered = progress.entered.saturating_add(1));
        let response = self.inner.call(request, cancellation);
        self.progress
            .send_modify(|progress| progress.returned = progress.returned.saturating_add(1));
        response
    }
}

async fn install_activate(http: &Http, package_rel: &str, package_id: &str) -> (String, u64) {
    let (status, installed, raw) = http
        .request(
            "POST",
            "/v1/plugins/install",
            json!({"package": package_rel, "deployment_space": "owner-space"}),
        )
        .await;
    assert_eq!(status, 200, "install {package_id}: {raw}");
    assert_eq!(installed["package_id"], package_id);
    let artifact = installed["artifact_id"].as_str().unwrap().to_string();
    let (status, resolved, raw) = http
        .request(
            "POST",
            "/v1/plugin-graphs/resolve",
            json!({
                "roots": [
                    {"id": EMBEDDING_PACKAGE, "version": "1.0.0"},
                    {"id": package_id, "version": "1.0.0"}
                ],
                "tool_package": EMBEDDING_PACKAGE,
                "extensions": [package_id],
                "deployment_space": "owner-space"
            }),
        )
        .await;
    assert_eq!(
        status, 200,
        "resolve tool_extensions for {package_id} must publish the captured descriptor, not reject the selection: {raw}"
    );
    assert_eq!(
        resolved["contract"]["mode"], "tool_extensions",
        "{resolved}"
    );
    let graph_id = resolved["graph_id"].as_str().unwrap().to_string();
    let (status, prepared, raw) = http
        .request(
            "POST",
            &format!("/v1/plugin-graphs/{graph_id}/prepare"),
            json!({}),
        )
        .await;
    assert_eq!(status, 200, "prepare: {raw}");
    assert_eq!(prepared["executable"], true, "{prepared}");
    let (status, activated, raw) = http
        .request(
            "POST",
            "/v1/plugin-activations",
            json!({
                "graph_id": graph_id,
                "deployment_space": "owner-space",
                "expected_generation": 0
            }),
        )
        .await;
    assert_eq!(status, 200, "activate: {raw}");
    let generation = activated["generation"].as_u64().unwrap();
    (artifact, generation)
}

#[tokio::test]
async fn active_graph_pins_registry_and_callable_together() {
    let root = private_root("discover");
    let package = root.join("controlled-source/dev/wordcount");
    write_package(
        &package,
        WORDCOUNT_ID,
        WORDCOUNT_DESCRIPTION,
        wordcount_source(),
        "[]",
    );
    let (config, home, source, auth) = host_config(&root);
    let db = root.join("gateway.sqlite");
    let state = AgentGatewayState::with_sqlite_path(config, &db)
        .unwrap()
        .with_workspace_home(&home)
        .with_plugin_control(auth, source, "owner-space")
        .unwrap();
    let service = state.service();
    let provider = ScriptedProvider::new();
    let (provider_observer, mut provider_progress) =
        ProgressObservedProvider::new(provider.clone());
    service.inject_provider_host(Arc::new(provider_observer));
    let http = Http::bind(state).await;
    let (_artifact, _generation) = install_activate(&http, "dev/wordcount", WORDCOUNT_ID).await;

    let (status, session, raw) = http.request("POST", "/api/sessions", json!({})).await;
    assert_eq!(status, 201, "{raw}");
    let session_id = session["session"]["id"].as_str().unwrap().to_string();
    provider.push_ok(tool_call("wc-7", "wordcount", json!({"text": "abc def"})));
    provider.push_ok(tool_call("wc-0", "wordcount", json!({"text": ""})));
    provider.push_ok(tool_call(
        "write-note",
        "write_file",
        json!({"path": "note.txt", "content": "builtin-observed"}),
    ));
    provider.push_ok(stop_turn());
    let (status, run, raw) = http
        .request(
            "POST",
            "/v1/runs",
            json!({
                "session_id": session_id,
                "input": "count and write",
                "workspace": "name:lifecycle"
            }),
        )
        .await;
    assert_eq!(status, 202, "{raw}");
    let run_id = run["run_id"].as_str().unwrap().to_string();
    let admitted_context = service
        .run_context(&run_id)
        .expect("admitted run context must retain its deadline");
    let deadline_at_ms = admitted_context.metadata["deadline_at_ms"]
        .as_u64()
        .expect("admitted run context must expose its deadline_at_ms");
    let observed_monotonic_time = tokio::time::Instant::now();
    let observed_wall_time = SystemTime::now();
    let observation_deadline =
        run_observer_watchdog_deadline(deadline_at_ms, observed_wall_time, observed_monotonic_time);
    let mut observed_terminal = None;
    loop {
        // Deadline first, then the terminal: once the observation window is
        // over, this tick fails as a timeout without reading (let alone
        // accepting) a `run.completed` that admission did not admit.
        let now = tokio::time::Instant::now();
        if now >= observation_deadline {
            break;
        }
        let events = service.run_events(&run_id);
        let progress = *provider_progress.borrow_and_update();
        // Re-sample after the reads: the store read and the progress snapshot
        // can themselves cross the admission deadline, so the pre-read sample
        // must not be the one that authorizes acceptance.
        let now_after_read = tokio::time::Instant::now();
        if let Some(terminal) = observe_terminal_within_deadline(
            &events,
            progress,
            now,
            now_after_read,
            observation_deadline,
            deadline_at_ms,
        ) {
            observed_terminal = Some(terminal);
            break;
        }
        tokio::select! {
            changed = provider_progress.changed() => {
                if changed.is_err() {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            }
            _ = tokio::time::sleep(Duration::from_millis(10)) => {}
            _ = tokio::time::sleep_until(observation_deadline) => break,
        }
    }
    let events = service.run_events(&run_id);
    let provider_progress = *provider_progress.borrow_and_update();
    assert_eq!(
        observed_terminal,
        Some(ObservedRunTerminal::Completed),
        "run did not reach the expected completed terminal after admission deadline {deadline_at_ms}: {events:?}"
    );
    assert_eq!(
        provider_progress.entered, 4,
        "expected all four provider calls to enter: {events:?}"
    );
    assert_eq!(
        provider_progress.returned, 4,
        "expected all four scripted responses to return: {events:?}"
    );
    assert!(
        events
            .iter()
            .any(|event| { event["event"] == "model.completed" && event["data"]["turn"] == 4 }),
        "final provider response was not durably committed: {events:?}"
    );
    assert!(
        events.iter().any(|event| event["event"] == "run.completed"),
        "run did not complete before its configured deadline: {events:?}"
    );
    let request = provider
        .requests()
        .into_iter()
        .next()
        .expect("provider received no request");
    let wordcount = tool_by_name(&request, "wordcount");
    let write_file = tool_by_name(&request, "write_file");
    assert_eq!(wordcount["description"], WORDCOUNT_DESCRIPTION);
    assert_eq!(write_file["description"], WRITE_FILE_DESCRIPTION);
    let persisted = serde_json::to_string(&events).unwrap()
        + &http
            .request(
                "GET",
                &format!("/api/sessions/{session_id}/messages"),
                json!({}),
            )
            .await
            .2;
    assert!(
        persisted.contains("\"length\":7") || persisted.contains("\"length\": 7"),
        "persisted RSS result must carry data.length=7, not a model sentence: {persisted}"
    );
    assert!(
        persisted.contains("\"length\":0") || persisted.contains("\"length\": 0"),
        "empty text must persist data.length=0: {persisted}"
    );
    let note = std::fs::read_to_string(root.join("workspace/note.txt")).unwrap_or_default();
    assert_eq!(
        note, "builtin-observed",
        "builtin write_file was not observed"
    );
    http.close().await;
}

#[tokio::test]
async fn graph_cut_does_not_mix_descriptors_or_change_inflight_pin() {
    let root = private_root("cut");
    let dev = root.join("controlled-source/dev");
    write_package(
        &dev.join("a"),
        WORDCOUNT_ID,
        "graph A descriptor",
        wordcount_source(),
        "[]",
    );
    let (config, home, source, auth) = host_config(&root);
    let db = root.join("gateway.sqlite");
    let state = AgentGatewayState::with_sqlite_path(config.clone(), &db)
        .unwrap()
        .with_workspace_home(&home)
        .with_plugin_control(auth.clone(), source.clone(), "owner-space")
        .unwrap();
    let provider = Arc::new(GatedProvider::new());
    let service = state.service();
    service.inject_provider_host(Arc::clone(&provider) as Arc<dyn AgentProviderHost>);
    let http = Http::bind(state).await;
    let (status, installed, raw) = http
        .request(
            "POST",
            "/v1/plugins/install",
            json!({"package": "dev/a", "deployment_space": "owner-space"}),
        )
        .await;
    assert_eq!(status, 200, "{raw}");
    let artifact_a = installed["artifact_id"].as_str().unwrap().to_string();
    let (status, resolved, raw) = http
        .request(
            "POST",
            "/v1/plugin-graphs/resolve",
            json!({
                "roots": [
                    {"id": EMBEDDING_PACKAGE, "version": "1.0.0"},
                    {"id": WORDCOUNT_ID, "version": "1.0.0"}
                ],
                "tool_package": EMBEDDING_PACKAGE,
                "extensions": [WORDCOUNT_ID],
                "deployment_space": "owner-space"
            }),
        )
        .await;
    assert_eq!(status, 200, "graph A resolve: {raw}");
    let graph_a = resolved["graph_id"].as_str().unwrap().to_string();
    let (status, _, raw) = http
        .request(
            "POST",
            &format!("/v1/plugin-graphs/{graph_a}/prepare"),
            json!({}),
        )
        .await;
    assert_eq!(status, 200, "prepare A: {raw}");
    let (status, activated_a, raw) = http
        .request(
            "POST",
            "/v1/plugin-activations",
            json!({
                "graph_id": graph_a,
                "deployment_space": "owner-space",
                "expected_generation": 0
            }),
        )
        .await;
    assert_eq!(status, 200, "{raw}");
    let generation_a = activated_a["generation"].as_u64().expect("A generation");
    let (status, session, raw) = http.request("POST", "/api/sessions", json!({})).await;
    assert_eq!(status, 201, "{raw}");
    let session_id = session["session"]["id"].as_str().unwrap().to_string();
    let (status, run, raw) = http
        .request(
            "POST",
            "/v1/runs",
            json!({
                "session_id": session_id,
                "input": "hold on A",
                "workspace": "name:lifecycle"
            }),
        )
        .await;
    assert_eq!(status, 202, "{raw}");
    let run_a = run["run_id"].as_str().unwrap().to_string();
    let admitted = provider
        .wait_for_index(0, Duration::from_secs(60))
        .unwrap_or_else(|| panic!("provider was not called for {run_a}"));
    assert_eq!(
        tool_by_name(&admitted, "wordcount")["description"],
        "graph A descriptor"
    );
    assert_eq!(
        tool_by_name(&admitted, "write_file")["description"],
        WRITE_FILE_DESCRIPTION
    );
    write_package(
        &dev.join("b"),
        "org.example.tools.lengthb",
        "graph B descriptor",
        marked_length_source(),
        "[]",
    );
    let (status, _, raw) = http
        .request(
            "POST",
            "/v1/plugins/install",
            json!({"package": "dev/b", "deployment_space": "owner-space"}),
        )
        .await;
    assert_eq!(status, 200, "{raw}");
    let (status, resolved_b, raw) = http
        .request(
            "POST",
            "/v1/plugin-graphs/resolve",
            json!({
                "roots": [
                    {"id": EMBEDDING_PACKAGE, "version": "1.0.0"},
                    {"id": "org.example.tools.lengthb", "version": "1.0.0"}
                ],
                "tool_package": EMBEDDING_PACKAGE,
                "extensions": ["org.example.tools.lengthb"],
                "deployment_space": "owner-space"
            }),
        )
        .await;
    assert_eq!(status, 200, "graph B resolve: {raw}");
    let graph_b = resolved_b["graph_id"].as_str().unwrap().to_string();
    let (status, _, raw) = http
        .request(
            "POST",
            &format!("/v1/plugin-graphs/{graph_b}/prepare"),
            json!({}),
        )
        .await;
    assert_eq!(status, 200, "prepare B: {raw}");
    let (status, activated_b, raw) = http
        .request(
            "POST",
            "/v1/plugin-activations",
            json!({
                "graph_id": graph_b,
                "deployment_space": "owner-space",
                "expected_generation": 1
            }),
        )
        .await;
    assert_eq!(status, 200, "{raw}");
    assert_ne!(activated_b["graph_id"], graph_a);
    let generation_b = activated_b["generation"].as_u64().expect("B generation");
    assert_ne!(generation_b, generation_a);
    assert_eq!(
        provider.request_count(),
        1,
        "A must still be parked on its first provider call"
    );
    let same_input = json!({"text": "abc def"});
    provider.release(tool_call("wc-a", "wordcount", same_input.clone()));
    let pinned = provider
        .wait_for_index(1, Duration::from_secs(60))
        .expect("A did not call the provider again after its tool result");
    assert_eq!(
        tool_by_name(&pinned, "wordcount")["description"],
        "graph A descriptor",
        "in-flight pin must keep graph A after B is active"
    );
    assert!(
        pinned["tools"]
            .as_array()
            .unwrap()
            .iter()
            .all(|tool| tool["description"] != "graph B descriptor"),
        "in-flight request picked up graph B: {pinned}"
    );
    let pinned_text = pinned.to_string();
    assert!(
        pinned_text.contains("\"length\":7") || pinned_text.contains("\"length\": 7"),
        "A tool VM result must be visible to the pinned provider call: {pinned}"
    );
    provider.release_final(json!({
        "text": "a-finished",
        "tool_calls": [],
        "usage": {"input_tokens": 1, "output_tokens": 1, "total_tokens": 2},
        "reasoning": "",
        "stop_reason": "stop"
    }));
    let events_a = wait_run_terminal(&service, &run_a).await;
    assert!(
        events_a
            .iter()
            .any(|event| event["event"] == "run.completed"),
        "A did not complete: {events_a:?}"
    );
    let requested_a = events_a
        .iter()
        .find(|event| event["event"] == "tool.requested")
        .expect("A tool request event");
    assert_eq!(requested_a["data"]["name"], "wordcount");
    let pin_a = run_pin(&config, &db, &run_a);
    assert_eq!(pin_a["graph_id"], graph_a, "A run pin changed: {pin_a}");
    let (status, messages_a, raw) = http
        .request(
            "GET",
            &format!("/api/sessions/{session_id}/messages"),
            json!({}),
        )
        .await;
    assert_eq!(status, 200, "{raw}");
    let result_a = tool_result_text(&messages_a, "wc-a");
    assert!(
        result_a.contains("\"length\":7") || result_a.contains("\"length\": 7"),
        "A tool result was not persisted: {messages_a}"
    );
    assert!(
        messages_a.to_string().contains("a-finished"),
        "A answer was not persisted: {messages_a}"
    );

    let provider_b = Arc::new(GatedProvider::new());
    service.inject_provider_host(Arc::clone(&provider_b) as Arc<dyn AgentProviderHost>);
    let (status, run, raw) = http
        .request(
            "POST",
            "/v1/runs",
            json!({
                "session_id": session_id,
                "input": "count on B",
                "workspace": "name:lifecycle"
            }),
        )
        .await;
    assert_eq!(status, 202, "{raw}");
    let run_b = run["run_id"].as_str().unwrap().to_string();
    let admitted_b = provider_b
        .wait_for_index(0, Duration::from_secs(60))
        .unwrap_or_else(|| panic!("B provider was not called for {run_b}"));
    assert_eq!(
        tool_by_name(&admitted_b, "wordcount")["description"],
        "graph B descriptor"
    );
    assert!(
        admitted_b["tools"]
            .as_array()
            .unwrap()
            .iter()
            .all(|tool| tool["description"] != "graph A descriptor"),
        "new run still advertised graph A: {admitted_b}"
    );
    assert_eq!(
        tool_by_name(&admitted_b, "write_file")["description"],
        WRITE_FILE_DESCRIPTION
    );
    provider_b.release(tool_call("wc-b", "wordcount", same_input));
    let followed_b = provider_b
        .wait_for_index(1, Duration::from_secs(60))
        .expect("B did not report its tool result");
    assert_eq!(
        tool_by_name(&followed_b, "wordcount")["description"],
        "graph B descriptor"
    );
    let followed_text = followed_b.to_string();
    assert!(
        followed_text.contains("\"length\":2") || followed_text.contains("\"length\": 2"),
        "same input must run B's program, not A's length: {followed_b}"
    );
    provider_b.release_final(json!({
        "text": "b-finished",
        "tool_calls": [],
        "usage": {"input_tokens": 1, "output_tokens": 1, "total_tokens": 2},
        "reasoning": "",
        "stop_reason": "stop"
    }));
    let events_b = wait_run_terminal(&service, &run_b).await;
    assert!(
        events_b
            .iter()
            .any(|event| event["event"] == "run.completed"),
        "B did not complete: {events_b:?}"
    );
    let requested_b = events_b
        .iter()
        .find(|event| event["event"] == "tool.requested")
        .expect("B tool request event");
    assert_eq!(requested_b["data"]["name"], "wordcount");
    assert_eq!(
        requested_a["data"]["argument_digest"], requested_b["data"]["argument_digest"],
        "A and B must record the same tool arguments"
    );
    let pin_b = run_pin(&config, &db, &run_b);
    assert_eq!(
        pin_b["graph_id"], graph_b,
        "B run was not pinned to the new graph: {pin_b}"
    );
    assert_ne!(pin_a["graph_id"], pin_b["graph_id"]);
    let (status, messages_b, raw) = http
        .request(
            "GET",
            &format!("/api/sessions/{session_id}/messages"),
            json!({}),
        )
        .await;
    assert_eq!(status, 200, "{raw}");
    let result_b = tool_result_text(&messages_b, "wc-b");
    assert!(
        result_b.contains("\"length\":2") || result_b.contains("\"length\": 2"),
        "B tool result was not persisted: {messages_b}"
    );
    assert!(
        !result_b.contains("\"length\":7") && !result_b.contains("\"length\": 7"),
        "B persisted A's result: {result_b}"
    );
    assert!(
        messages_b.to_string().contains("b-finished"),
        "B answer was not persisted: {messages_b}"
    );
    let _ = artifact_a;
    http.close().await;
    let _ = (config, auth, db);
}

#[tokio::test]
async fn pure_package_reloads_after_gateway_restart() {
    let root = private_root("restart");
    write_package(
        &root.join("controlled-source/dev/wordcount"),
        WORDCOUNT_ID,
        WORDCOUNT_DESCRIPTION,
        wordcount_source(),
        "[]",
    );
    let (config, home, source, auth) = host_config(&root);
    let db = root.join("gateway.sqlite");
    let state = AgentGatewayState::with_sqlite_path(config.clone(), &db)
        .unwrap()
        .with_workspace_home(&home)
        .with_plugin_control(auth.clone(), source.clone(), "owner-space")
        .unwrap();
    let http = Http::bind(state).await;
    install_activate(&http, "dev/wordcount", WORDCOUNT_ID).await;
    http.close().await;

    let state = AgentGatewayState::with_sqlite_path(config, &db)
        .unwrap()
        .with_workspace_home(&home)
        .with_plugin_control(auth, source, "owner-space")
        .unwrap();
    let service = state.service();
    let provider = ScriptedProvider::new();
    service.inject_provider_host(Arc::new(provider.clone()));
    let http = Http::bind(state).await;
    let (status, session, raw) = http.request("POST", "/api/sessions", json!({})).await;
    assert_eq!(status, 201, "{raw}");
    let session_id = session["session"]["id"].as_str().unwrap().to_string();
    provider.push_ok(tool_call("wc-7", "wordcount", json!({"text": "abc def"})));
    provider.push_ok(stop_turn());
    let (status, run, raw) = http
        .request(
            "POST",
            "/v1/runs",
            json!({
                "session_id": session_id,
                "input": "count after restart",
                "workspace": "name:lifecycle"
            }),
        )
        .await;
    assert_eq!(status, 202, "{raw}");
    let run_id = run["run_id"].as_str().unwrap().to_string();
    for _ in 0..80 {
        if service
            .run_events(&run_id)
            .iter()
            .any(|event| event["event"] == "run.completed" || event["event"] == "run.failed")
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let request = provider.requests().into_iter().next().expect("no request");
    assert_eq!(
        tool_by_name(&request, "wordcount")["description"],
        WORDCOUNT_DESCRIPTION
    );
    let (status, messages, raw) = http
        .request(
            "GET",
            &format!("/api/sessions/{session_id}/messages"),
            json!({}),
        )
        .await;
    assert_eq!(status, 200, "{raw}");
    let result = tool_result_text(&messages, "wc-7");
    assert!(
        result.contains("\"length\":7") || result.contains("\"length\": 7"),
        "restarted pin did not persist the captured VM result: {messages}"
    );
    http.close().await;
}

#[tokio::test]
async fn extension_selection_rejects_non_pure_and_illegal_descriptor() {
    let root = private_root("reject");
    let dev = root.join("controlled-source/dev");
    write_package(
        &dev.join("effects"),
        "org.example.tools.effects",
        WORDCOUNT_DESCRIPTION,
        wordcount_source(),
        "[]",
    );
    std::fs::write(
        dev.join("effects/manifest.yaml"),
        "format: rustscript.plugin/v1\n\
id: org.example.tools.effects\n\
version: 1.0.0\n\
kind: tool\n\
runtime: \">=0.1.0, <0.2.0\"\n\
contract: agent.tool/v1\n\
host_abi: agent.cap/v1\n\
entry:\n  \
path: run.rss\n  \
export: run\n\
dependencies: []\n\
capabilities:\n  \
- workspace.write\n\
effects:\n  \
contract: agent.effects/v1\n  \
entries:\n    \
run:\n      \
direct:\n        \
- kind: workspace.fs.write\n          \
scope: bound_workspace\n          \
recovery: none\n      \
delegated: []\n",
    )
    .unwrap();
    write_package(
        &dev.join("host"),
        "org.example.tools.host",
        WORDCOUNT_DESCRIPTION,
        "pub fn run(context: map) -> map {\n    let _ignored: map = agent::provider_call({});\n    { data: { length: 0 } }\n}\n",
        "[]",
    );
    write_package(
        &dev.join("schema"),
        "org.example.tools.schema",
        WORDCOUNT_DESCRIPTION,
        wordcount_source(),
        "[]",
    );
    std::fs::write(
        dev.join("schema/tool.yaml"),
        "name: wordcount\ndescription: ok\nparameters:\n  type: array\n",
    )
    .unwrap();
    let (config, home, source, auth) = host_config(&root);
    let db = root.join("gateway.sqlite");
    let state = AgentGatewayState::with_sqlite_path(config, &db)
        .unwrap()
        .with_workspace_home(&home)
        .with_plugin_control(auth, source, "owner-space")
        .unwrap();
    let http = Http::bind(state).await;
    for (rel, id) in [
        ("dev/effects", "org.example.tools.effects"),
        ("dev/host", "org.example.tools.host"),
        ("dev/schema", "org.example.tools.schema"),
    ] {
        let (status, _, raw) = http
            .request(
                "POST",
                "/v1/plugins/install",
                json!({"package": rel, "deployment_space": "owner-space"}),
            )
            .await;
        assert_eq!(
            status, 200,
            "install {id} may capture; policy is at resolve: {raw}"
        );
        let (status, body, raw) = http
            .request(
                "POST",
                "/v1/plugin-graphs/resolve",
                json!({
                    "roots": [
                        {"id": EMBEDDING_PACKAGE, "version": "1.0.0"},
                        {"id": id, "version": "1.0.0"}
                    ],
                    "tool_package": EMBEDDING_PACKAGE,
                    "extensions": [id],
                    "deployment_space": "owner-space"
                }),
            )
            .await;
        assert_ne!(status, 200, "{id} must be refused: {raw}");
        let code = body["error"]["code"].as_str().unwrap_or("");
        assert!(
            code != "plugin_request_invalid" && !code.is_empty(),
            "{id} must be refused by the pure-extension policy, not as an unknown request field: {raw}"
        );
    }
    http.close().await;
}

const CHILD_ENTRY: &str = "plugin_evolution_gateway_child";
const CHILD_SPEC: &str = "RUSTSCRIPT_AGENT_PLUGIN_CHILD_SPEC";

#[tokio::test]
async fn persisted_graph_survives_real_process_restart() {
    let root = private_root("process-restart");
    write_package(
        &root.join("controlled-source/dev/wordcount"),
        WORDCOUNT_ID,
        WORDCOUNT_DESCRIPTION,
        wordcount_source(),
        "[]",
    );
    let (config, home, source, auth) = host_config(&root);
    let db = root.join("gateway.sqlite");
    let state = AgentGatewayState::with_sqlite_path(config, &db)
        .unwrap()
        .with_workspace_home(&home)
        .with_plugin_control(auth, source.clone(), "owner-space")
        .unwrap();
    let http = Http::bind(state).await;
    install_activate(&http, "dev/wordcount", WORDCOUNT_ID).await;
    http.close().await;

    let first = drive_restart_child(&root, &db, &home, &source, "abc def", "first").await;
    let second = drive_restart_child(&root, &db, &home, &source, "zzzz", "second").await;
    assert_ne!(
        first.pid, second.pid,
        "restart must be a different OS process"
    );
    assert_eq!(first.exit_code, 0, "first child stderr: {}", first.stderr);
    assert_eq!(
        second.exit_code, 0,
        "second child stderr: {}",
        second.stderr
    );
    assert_eq!(first.db, second.db);
    assert!(
        first.request_text.contains(WORDCOUNT_DESCRIPTION),
        "first process provider request lost the persisted descriptor: {}",
        first.request_text
    );
    assert!(
        second.request_text.contains(WORDCOUNT_DESCRIPTION),
        "second process provider request lost the persisted descriptor: {}",
        second.request_text
    );
    assert!(
        first.messages.contains("\"length\":7") || first.messages.contains("\"length\": 7"),
        "first process did not persist length 7: {}",
        first.messages
    );
    assert!(
        second.messages.contains("\"length\":4") || second.messages.contains("\"length\": 4"),
        "second process did not persist length 4: {}",
        second.messages
    );
    assert!(
        first.messages.contains("first-finished"),
        "first process answer was not persisted: {}",
        first.messages
    );
    assert!(
        second.messages.contains("second-finished"),
        "second process answer was not persisted: {}",
        second.messages
    );
    eprintln!(
        "restart-witness first_pid={} first_exit={} second_pid={} second_exit={} db={}",
        first.pid,
        first.exit_code,
        second.pid,
        second.exit_code,
        db.display()
    );
}

struct RestartWitness {
    pid: u32,
    exit_code: i32,
    db: String,
    request_text: String,
    messages: String,
    stderr: String,
}

async fn drive_restart_child(
    root: &Path,
    db: &Path,
    home: &Path,
    source: &Path,
    tool_text: &str,
    label: &str,
) -> RestartWitness {
    let ready_path = root.join(format!("ready-{label}.json"));
    let witness_path = root.join(format!("witness-{label}.json"));
    let provider_ready = root.join(format!("provider-ready-{label}"));
    let stderr_path = root.join(format!("stderr-{label}.log"));
    let spec_path = root.join(format!("spec-{label}.json"));
    let answer = format!("{label}-finished");
    std::fs::write(
        &spec_path,
        json!({
            "db_path": db,
            "workspace_home": home,
            "source_root": source,
            "dev_space": source.join("dev"),
            "ready_path": &ready_path,
            "witness_path": &witness_path,
            "provider_ready_path": &provider_ready,
            "tool_text": tool_text,
            "answer_text": answer,
        })
        .to_string(),
    )
    .unwrap();
    let lease = PathBuf::from(std::env::var("RUSTSCRIPT_AGENT_TEST_TMP").expect("lease tmp"));
    let stderr_file = std::fs::File::create(&stderr_path).unwrap();
    let exe = std::env::current_exe().expect("current test executable");
    let mut command = tokio::process::Command::new(exe);
    command
        .args(["--exact", CHILD_ENTRY, "--ignored", "--nocapture"])
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", home)
        .env("TMPDIR", &lease)
        .env("TMP", &lease)
        .env("TEMP", &lease)
        .env("TEST_TMPDIR", &lease)
        .env("RUSTSCRIPT_AGENT_TEST_TMP", &lease)
        .env("RUSTSCRIPT_AGENT_TEST_TMPDIR", &lease)
        .env(CHILD_SPEC, &spec_path)
        .current_dir(root)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::from(stderr_file));
    let mut child = OwnedAsyncChild::spawn(&mut command).expect("spawn gateway child");
    let spawned_pid = child.id().expect("child pid");
    let (address, ready_pid) = wait_json_ready(&ready_path, Duration::from_secs(120)).await;
    assert_eq!(
        ready_pid, spawned_pid,
        "ready file pid must be the spawned process"
    );
    let mut stdin = child.stdin.take().expect("child stdin");
    use tokio::io::AsyncWriteExt;
    stdin
        .write_all(b"install-provider\n")
        .await
        .expect("ask child to install the scripted provider");
    stdin.flush().await.unwrap();
    wait_file(&provider_ready, Duration::from_secs(10)).await;
    let (status, session, raw) = loopback(&address, "POST", "/api/sessions", json!({})).await;
    assert_eq!(status, 201, "{raw}");
    let session_id = session["session"]["id"].as_str().unwrap().to_string();
    let (status, _, raw) = loopback(
        &address,
        "POST",
        "/v1/runs",
        json!({
            "session_id": session_id,
            "input": format!("count in {label}"),
            "workspace": "name:lifecycle"
        }),
    )
    .await;
    assert_eq!(status, 202, "{raw}");
    let requests = wait_witness(&witness_path, 2, Duration::from_secs(90)).await;
    let request_text = requests[0].to_string();
    assert_eq!(
        tool_by_name(&requests[0], "wordcount")["description"],
        WORDCOUNT_DESCRIPTION
    );
    assert_eq!(
        tool_by_name(&requests[0], "write_file")["description"],
        WRITE_FILE_DESCRIPTION
    );
    let followed = requests[1].to_string();
    let expected_length = tool_text.chars().count();
    assert!(
        followed.contains(&format!("\"length\":{expected_length}"))
            || followed.contains(&format!("\"length\": {expected_length}")),
        "child provider did not observe the VM result: {followed}"
    );
    let messages =
        wait_messages_contain(&address, &session_id, &answer, Duration::from_secs(30)).await;
    stdin.write_all(b"shutdown\n").await.unwrap();
    stdin.flush().await.unwrap();
    drop(stdin);
    let status = tokio::time::timeout(Duration::from_secs(20), child.wait())
        .await
        .expect("child did not exit")
        .expect("child wait");
    RestartWitness {
        pid: spawned_pid,
        exit_code: status.code().unwrap_or(1),
        db: db.display().to_string(),
        request_text,
        messages,
        stderr: std::fs::read_to_string(&stderr_path).unwrap_or_default(),
    }
}

async fn wait_json_ready(path: &Path, budget: Duration) -> (String, u32) {
    let started = std::time::Instant::now();
    loop {
        if let Ok(text) = std::fs::read_to_string(path)
            && let Ok(value) = serde_json::from_str::<Value>(&text)
            && let (Some(address), Some(pid)) = (value["address"].as_str(), value["pid"].as_u64())
        {
            return (address.to_string(), pid as u32);
        }
        if started.elapsed() > budget {
            panic!("child did not publish readiness at {}", path.display());
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn wait_file(path: &Path, budget: Duration) {
    let started = std::time::Instant::now();
    while !path.is_file() {
        if started.elapsed() > budget {
            panic!("missing {}", path.display());
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn wait_witness(path: &Path, count: usize, budget: Duration) -> Vec<Value> {
    let started = std::time::Instant::now();
    loop {
        if let Ok(text) = std::fs::read_to_string(path)
            && let Ok(Value::Array(items)) = serde_json::from_str(&text)
            && items.len() >= count
        {
            return items;
        }
        if started.elapsed() > budget {
            let seen = std::fs::read_to_string(path).unwrap_or_default();
            panic!("provider witness stayed short: {seen}");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn wait_messages_contain(
    address: &str,
    session_id: &str,
    needle: &str,
    budget: Duration,
) -> String {
    let started = std::time::Instant::now();
    let path = format!("/api/sessions/{session_id}/messages");
    loop {
        let (status, _, raw) = loopback(address, "GET", &path, json!({})).await;
        if status == 200 && raw.contains(needle) {
            return raw;
        }
        if started.elapsed() > budget {
            panic!("messages never contained {needle}: status={status} body={raw}");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn loopback(address: &str, method: &str, path: &str, body: Value) -> (u16, Value, String) {
    let client: hyper_util::client::legacy::Client<_, Full<Bytes>> =
        hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
            .build_http();
    let request = hyper::Request::builder()
        .method(method)
        .uri(format!("http://{address}{path}"))
        .header(hyper::header::AUTHORIZATION, format!("Bearer {TOKEN}"))
        .header(hyper::header::CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(body.to_string())))
        .unwrap();
    let response = tokio::time::timeout(Duration::from_secs(30), client.request(request))
        .await
        .expect("loopback request timed out")
        .expect("loopback request");
    let status = response.status().as_u16();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let raw = String::from_utf8_lossy(&bytes).into_owned();
    let parsed = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, parsed, raw)
}

/// The ordinary test entry must not re-enter itself. The parent reaches this
/// process only through `current_exe()` and the exact ignored selector.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "spawned as a real Gateway harness process by the parent test"]
async fn plugin_evolution_gateway_child() {
    let Ok(spec_path) = std::env::var(CHILD_SPEC) else {
        return;
    };
    let spec: Value =
        serde_json::from_str(&std::fs::read_to_string(&spec_path).expect("read child spec"))
            .expect("parse child spec");
    let db = spec["db_path"].as_str().unwrap();
    let home = PathBuf::from(spec["workspace_home"].as_str().unwrap());
    let source = PathBuf::from(spec["source_root"].as_str().unwrap());
    let dev = PathBuf::from(spec["dev_space"].as_str().unwrap());
    let ready_path = spec["ready_path"].as_str().unwrap();
    let witness_path = PathBuf::from(spec["witness_path"].as_str().unwrap());
    let provider_ready = spec["provider_ready_path"].as_str().unwrap().to_string();
    let tool_text = spec["tool_text"].as_str().unwrap().to_string();
    let answer = spec["answer_text"].as_str().unwrap().to_string();
    // Absent keys keep the original wordcount child. An upgrade witness can
    // ask this same process for one builtin call without a second harness.
    let tool_name = spec["tool_name"]
        .as_str()
        .unwrap_or("wordcount")
        .to_string();
    let tool_call_id = spec["tool_call_id"]
        .as_str()
        .unwrap_or("wc-child")
        .to_string();
    let tool_arguments = match spec.get("tool_arguments") {
        Some(value) if !value.is_null() => value.clone(),
        _ => json!({"text": tool_text}),
    };
    let mut config = AgentGatewayConfig {
        bearer_token: Some(TOKEN.into()),
        ..AgentGatewayConfig::default()
    };
    config.approvals.write = "allow".into();
    let state = AgentGatewayState::with_sqlite_path(config, db)
        .expect("reopen the same persistent store")
        .with_workspace_home(&home)
        .with_plugin_control(
            InstallAuthorization {
                admin: true,
                accepted_publishers: Vec::new(),
                unsigned_dev_space: Some(dev),
            },
            source,
            "owner-space",
        )
        .expect("bind the same plugin source");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback");
    let address = listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let control = state.clone();
    let witness_for_thread = witness_path.clone();
    std::thread::spawn(move || {
        let mut line = String::new();
        loop {
            line.clear();
            match std::io::stdin().lock().read_line(&mut line) {
                Ok(0) => {
                    let _ = shutdown_tx.send(());
                    return;
                }
                Ok(_) => {
                    let command = line.trim();
                    if command == "shutdown" {
                        let _ = shutdown_tx.send(());
                        return;
                    }
                    if command == "install-provider" {
                        let provider = ScriptedProvider::new();
                        provider.push_ok(tool_call(
                            &tool_call_id,
                            &tool_name,
                            tool_arguments.clone(),
                        ));
                        provider.push_ok(json!({
                            "text": answer,
                            "tool_calls": [],
                            "usage": {"input_tokens": 1, "output_tokens": 1, "total_tokens": 2},
                            "reasoning": "",
                            "stop_reason": "stop"
                        }));
                        control
                            .service()
                            .inject_provider_host(Arc::new(provider.clone()));
                        let witness = witness_for_thread.clone();
                        std::thread::spawn(move || {
                            loop {
                                let requests = provider.requests();
                                let _ = std::fs::write(
                                    &witness,
                                    serde_json::to_string(&requests)
                                        .unwrap_or_else(|_| "[]".into()),
                                );
                                if requests.len() >= 2 {
                                    return;
                                }
                                std::thread::sleep(Duration::from_millis(20));
                            }
                        });
                        let _ = std::fs::write(&provider_ready, "ready");
                    }
                }
                Err(_) => {
                    let _ = shutdown_tx.send(());
                    return;
                }
            }
        }
    });
    std::fs::write(
        ready_path,
        json!({ "address": address.to_string(), "pid": std::process::id() }).to_string(),
    )
    .unwrap();
    axum::serve(
        listener,
        build_agent_gateway_app(state.clone()).into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        let _ = shutdown_rx.await;
    })
    .await
    .expect("child gateway");
    let _ = state.service().shutdown().await;
}

#[tokio::test]
async fn legal_descriptor_bound_is_kept_and_one_byte_over_is_rejected() {
    let root = private_root("budget");
    let legal = "d".repeat(512);
    let over = "x".repeat(513);
    write_bounded_package(
        &root.join("controlled-source/dev/wide"),
        "org.example.tools.wide",
        "widebound",
        &legal,
        16,
    );
    write_bounded_package(
        &root.join("controlled-source/dev/narrow"),
        "org.example.tools.narrow",
        "narrowbound",
        "second extension kept in full",
        1,
    );
    let (config, home, source, auth) = host_config(&root);
    let db = root.join("gateway.sqlite");
    let state = AgentGatewayState::with_sqlite_path(config, &db)
        .unwrap()
        .with_workspace_home(&home)
        .with_plugin_control(auth, source, "owner-space")
        .unwrap();
    let provider = ScriptedProvider::new();
    let service = state.service();
    service.inject_provider_host(Arc::new(provider.clone()));
    let http = Http::bind(state).await;
    let (status, _, raw) = http
        .request(
            "POST",
            "/v1/plugins/install",
            json!({"package": "dev/wide", "deployment_space": "owner-space"}),
        )
        .await;
    assert_eq!(status, 200, "{raw}");
    let (status, _, raw) = http
        .request(
            "POST",
            "/v1/plugins/install",
            json!({"package": "dev/narrow", "deployment_space": "owner-space"}),
        )
        .await;
    assert_eq!(status, 200, "{raw}");
    let (status, resolved, raw) = http
        .request(
            "POST",
            "/v1/plugin-graphs/resolve",
            json!({
                "roots": [
                    {"id": EMBEDDING_PACKAGE, "version": "1.0.0"},
                    {"id": "org.example.tools.wide", "version": "1.0.0"},
                    {"id": "org.example.tools.narrow", "version": "1.0.0"}
                ],
                "tool_package": EMBEDDING_PACKAGE,
                "extensions": ["org.example.tools.wide", "org.example.tools.narrow"],
                "deployment_space": "owner-space"
            }),
        )
        .await;
    assert_eq!(status, 200, "two legal extensions must resolve: {raw}");
    let graph_id = resolved["graph_id"].as_str().unwrap().to_string();
    let (status, _, raw) = http
        .request(
            "POST",
            &format!("/v1/plugin-graphs/{graph_id}/prepare"),
            json!({}),
        )
        .await;
    assert_eq!(status, 200, "{raw}");
    let (status, _, raw) = http
        .request(
            "POST",
            "/v1/plugin-activations",
            json!({
                "graph_id": graph_id,
                "deployment_space": "owner-space",
                "expected_generation": 0
            }),
        )
        .await;
    assert_eq!(status, 200, "{raw}");
    provider.push_ok(stop_turn());
    let (status, session, raw) = http.request("POST", "/api/sessions", json!({})).await;
    assert_eq!(status, 201, "{raw}");
    let session_id = session["session"]["id"].as_str().unwrap().to_string();
    let (status, run, raw) = http
        .request(
            "POST",
            "/v1/runs",
            json!({
                "session_id": session_id,
                "input": "show both descriptors",
                "workspace": "name:lifecycle"
            }),
        )
        .await;
    assert_eq!(status, 202, "{raw}");
    let run_id = run["run_id"].as_str().unwrap().to_string();
    let events = wait_run_terminal(&service, &run_id).await;
    assert!(
        events.iter().any(|event| event["event"] == "run.completed"),
        "budget run failed: {events:?}"
    );
    let request = provider.requests().into_iter().next().expect("no request");
    let wide = tool_by_name(&request, "widebound");
    let narrow = tool_by_name(&request, "narrowbound");
    assert_eq!(wide["description"], legal);
    assert_eq!(wide["description"].as_str().unwrap().len(), 512);
    let schema: Value = serde_json::from_str(
        wide["schema_json"]
            .as_str()
            .unwrap_or_else(|| panic!("provider tool schema was not the captured text: {wide}")),
    )
    .expect("captured schema text");
    assert_eq!(
        schema["properties"].as_object().expect("properties").len(),
        16
    );
    assert_eq!(narrow["description"], "second extension kept in full");
    write_bounded_package(
        &root.join("controlled-source/dev/over"),
        "org.example.tools.over",
        "overbound",
        &over,
        1,
    );
    let (install_status, _, _) = http
        .request(
            "POST",
            "/v1/plugins/install",
            json!({"package": "dev/over", "deployment_space": "owner-space"}),
        )
        .await;
    let rejected = if install_status != 200 {
        true
    } else {
        let (status, _, raw) = http
            .request(
                "POST",
                "/v1/plugin-graphs/resolve",
                json!({
                    "roots": [
                        {"id": EMBEDDING_PACKAGE, "version": "1.0.0"},
                        {"id": "org.example.tools.over", "version": "1.0.0"}
                    ],
                    "tool_package": EMBEDDING_PACKAGE,
                    "extensions": ["org.example.tools.over"],
                    "deployment_space": "owner-space"
                }),
            )
            .await;
        assert_ne!(status, 200, "513-byte description must be rejected: {raw}");
        true
    };
    assert!(rejected, "one byte over the descriptor bound was admitted");
    let follow = ScriptedProvider::new();
    service.inject_provider_host(Arc::new(follow.clone()));
    follow.push_ok(stop_turn());
    let (status, run, raw) = http
        .request(
            "POST",
            "/v1/runs",
            json!({
                "session_id": session_id,
                "input": "descriptors unchanged",
                "workspace": "name:lifecycle"
            }),
        )
        .await;
    assert_eq!(status, 202, "{raw}");
    let follow_id = run["run_id"].as_str().unwrap().to_string();
    let _ = wait_run_terminal(&service, &follow_id).await;
    let again = follow
        .requests()
        .into_iter()
        .next()
        .expect("no follow-up request");
    assert_eq!(tool_by_name(&again, "widebound")["description"], legal);
    assert_eq!(
        tool_by_name(&again, "narrowbound")["description"],
        "second extension kept in full"
    );
    assert!(
        again["tools"]
            .as_array()
            .unwrap()
            .iter()
            .all(|tool| tool["name"] != "overbound"),
        "rejected descriptor became active: {again}"
    );
    http.close().await;
}

fn write_bounded_package(dir: &Path, id: &str, name: &str, description: &str, properties: usize) {
    std::fs::create_dir_all(dir).unwrap();
    let manifest = format!(
        "format: rustscript.plugin/v1\n\
id: {id}\n\
version: 1.0.0\n\
kind: tool\n\
runtime: \">=0.1.0, <0.2.0\"\n\
contract: agent.tool/v1\n\
host_abi: agent.cap/v1\n\
entry:\n  \
path: run.rss\n  \
export: run\n\
dependencies: []\n\
capabilities: []\n\
effects:\n  \
contract: agent.effects/v1\n  \
entries:\n    \
run:\n      \
direct: []\n      \
delegated: []\n"
    );
    std::fs::write(dir.join("manifest.yaml"), manifest).unwrap();
    std::fs::write(dir.join("run.rss"), wordcount_source()).unwrap();
    let mut fields = String::new();
    let mut required = String::new();
    for index in 0..properties {
        let field = format!("p{index:02}");
        fields.push_str(&format!("    {field}:\n      type: string\n"));
        required.push_str(&format!("    - {field}\n"));
    }
    std::fs::write(
        dir.join("tool.yaml"),
        format!(
            "name: {name}\ndescription: {description}\nparameters:\n  type: object\n  additionalProperties: false\n  properties:\n{fields}  required:\n{required}"
        ),
    )
    .unwrap();
}

#[tokio::test]
async fn restored_original_run_executes_admitted_extension_after_graph_cut() {
    let root = private_root("restore-cut");
    let dev = root.join("controlled-source/dev");
    write_package(
        &dev.join("a"),
        WORDCOUNT_ID,
        "graph A descriptor",
        wordcount_source(),
        "[]",
    );
    write_package(
        &dev.join("b"),
        "org.example.tools.lengthb",
        "graph B descriptor",
        marked_length_source(),
        "[]",
    );
    let (config, home, source, auth) = host_config(&root);
    let db = root.join("gateway.sqlite");
    let state = AgentGatewayState::with_sqlite_path(config, &db)
        .unwrap()
        .with_workspace_home(&home)
        .with_plugin_control(auth, source, "owner-space")
        .unwrap();
    let service = state.service();
    let provider = ScriptedProvider::new();
    service.inject_provider_host(Arc::new(provider.clone()));
    let http = Http::bind(state).await;
    let (_artifact_a, generation_a) = install_activate(&http, "dev/a", WORDCOUNT_ID).await;
    let (status, _, raw) = http
        .request(
            "POST",
            "/v1/plugins/install",
            json!({"package": "dev/b", "deployment_space": "owner-space"}),
        )
        .await;
    assert_eq!(status, 200, "{raw}");
    let (status, resolved_b, raw) = http
        .request(
            "POST",
            "/v1/plugin-graphs/resolve",
            json!({
                "roots": [
                    {"id": EMBEDDING_PACKAGE, "version": "1.0.0"},
                    {"id": "org.example.tools.lengthb", "version": "1.0.0"}
                ],
                "tool_package": EMBEDDING_PACKAGE,
                "extensions": ["org.example.tools.lengthb"],
                "deployment_space": "owner-space"
            }),
        )
        .await;
    assert_eq!(status, 200, "graph B resolve: {raw}");
    let graph_b = resolved_b["graph_id"].as_str().unwrap().to_string();
    let (status, _, raw) = http
        .request(
            "POST",
            &format!("/v1/plugin-graphs/{graph_b}/prepare"),
            json!({}),
        )
        .await;
    assert_eq!(status, 200, "prepare B: {raw}");

    let (status, session, raw) = http.request("POST", "/api/sessions", json!({})).await;
    assert_eq!(status, 201, "{raw}");
    let session_id = session["session"]["id"].as_str().unwrap().to_string();
    provider.push_ok(tool_call(
        "wc-restore",
        "wordcount",
        json!({"text": "restore"}),
    ));
    provider.push_ok(stop_turn());
    let admitted = service
        .admit_external_with_workspace_selector(
            AdmitRunRequest {
                input: json!({"message": "count restore"}),
                session_id: Some(session_id.clone()),
                platform: "self-evolution-restore".to_string(),
                ..AdmitRunRequest::default()
            },
            Some("name:lifecycle".to_string()),
        )
        .await
        .expect("admit original A run");
    let run_id = admitted.run_id.clone();
    assert!(
        service.run_registry_snapshot(&run_id).is_some(),
        "admission must publish the original executable snapshot"
    );
    service.evict_run_handle(&run_id);
    service.evict_cached_run_context(&run_id);
    assert!(
        service.run_registry_snapshot(&run_id).is_none(),
        "the worker must rebuild the snapshot; a warm cache would not exercise restore"
    );
    let (status, activated_b, raw) = http
        .request(
            "POST",
            "/v1/plugin-activations",
            json!({
                "graph_id": graph_b,
                "deployment_space": "owner-space",
                "expected_generation": generation_a
            }),
        )
        .await;
    assert_eq!(status, 200, "activate B: {raw}");
    assert_ne!(
        activated_b["graph_id"].as_str(),
        service
            .run_events(&run_id)
            .iter()
            .find_map(|event| event.get("graph_id").and_then(Value::as_str))
    );

    Arc::clone(&service)
        .run_worker(run_id.clone(), String::new())
        .await;
    let events = service.run_events(&run_id);
    assert!(
        events.iter().any(|event| event["event"] == "run.completed"),
        "original non-terminal run must execute its admitted extension after the graph cut, not fail closed on a missing snapshot and not use graph B: {events:?}"
    );
    let (status, messages, raw) = http
        .request(
            "GET",
            &format!("/api/sessions/{session_id}/messages"),
            json!({}),
        )
        .await;
    assert_eq!(status, 200, "{raw}");
    let persisted = serde_json::to_string(&messages).unwrap();
    assert!(
        persisted.contains("\"length\":7") || persisted.contains("\"length\": 7"),
        "restored A must persist data.length=7 for \"restore\", not B's constant: {persisted}"
    );
    assert!(
        !persisted.contains("\"length\":2") && !persisted.contains("\"length\": 2"),
        "graph B must not execute on the original run: {persisted}"
    );
    let request = provider
        .requests()
        .into_iter()
        .next()
        .unwrap_or_else(|| panic!("provider was not called for {run_id}"));
    assert_eq!(
        tool_by_name(&request, "wordcount")["description"],
        "graph A descriptor",
        "restored provider tools must stay on graph A"
    );
    http.close().await;
}

fn failing_extension_source() -> &'static str {
    r#"pub fn run(context: map) -> map {
    let missing: string = context["no-such-key"];
    {
        data: {
            length: missing.length
        }
    }
}
"#
}

fn tool_results_for(messages: &Value, call_id: &str) -> Vec<String> {
    let mut found = Vec::new();
    let rows = messages
        .get("data")
        .and_then(Value::as_array)
        .or_else(|| messages.as_array())
        .cloned()
        .unwrap_or_default();
    for message in rows {
        let Some(blocks) = message.get("content").and_then(Value::as_array) else {
            continue;
        };
        for block in blocks {
            if block.get("type").and_then(Value::as_str) == Some("tool_result")
                && block.get("tool_call_id").and_then(Value::as_str) == Some(call_id)
            {
                found.push(block.to_string());
            }
        }
    }
    found
}

#[tokio::test]
async fn pure_extension_vm_failure_replays_the_same_durable_result() {
    let root = private_root("vm-fail-replay");
    write_package(
        &root.join("controlled-source/dev/fail"),
        WORDCOUNT_ID,
        "graph A descriptor",
        failing_extension_source(),
        "[]",
    );
    let (config, home, source, auth) = host_config(&root);
    let db = root.join("gateway.sqlite");
    let state = AgentGatewayState::with_sqlite_path(config, &db)
        .unwrap()
        .with_workspace_home(&home)
        .with_plugin_control(auth, source, "owner-space")
        .unwrap();
    let service = state.service();
    let provider = ScriptedProvider::new();
    service.inject_provider_host(Arc::new(provider.clone()));
    let http = Http::bind(state).await;
    install_activate(&http, "dev/fail", WORDCOUNT_ID).await;
    let (status, session, raw) = http.request("POST", "/api/sessions", json!({})).await;
    assert_eq!(status, 201, "{raw}");
    let session_id = session["session"]["id"].as_str().unwrap().to_string();
    let call = tool_call("fail-1", "wordcount", json!({"text": "restore"}));
    provider.push_ok(call.clone());
    provider.push_ok(call);
    provider.push_ok(stop_turn());
    let (status, run, raw) = http
        .request(
            "POST",
            "/v1/runs",
            json!({
                "session_id": session_id,
                "input": "fail twice",
                "workspace": "name:lifecycle"
            }),
        )
        .await;
    assert_eq!(status, 202, "{raw}");
    let run_id = run["run_id"].as_str().unwrap().to_string();
    let events = wait_run_terminal(&service, &run_id).await;
    assert!(
        events.iter().any(|event| event["event"] == "run.completed"),
        "a normal VM failure must settle and let the run finish: {events:?}"
    );
    assert_eq!(
        events
            .iter()
            .filter(|event| event["event"] == "tool.started")
            .count(),
        1,
        "replay must not enter the VM again: {events:?}"
    );
    let (status, messages, raw) = http
        .request(
            "GET",
            &format!("/api/sessions/{session_id}/messages"),
            json!({}),
        )
        .await;
    assert_eq!(status, 200, "{raw}");
    let results = tool_results_for(&messages, "fail-1");
    assert_eq!(
        results.len(),
        1,
        "one call id has one durable result message: {messages}"
    );
    assert!(
        results[0].contains("pinned_tool_failed"),
        "the durable result must be the VM failure: {results:?}"
    );
    assert!(
        !results[0].contains("event_persist_failed"),
        "an open token must not turn the failure into a persist error: {results:?}"
    );
    assert_eq!(
        provider.call_count(),
        3,
        "the same call must be accepted on replay so the scripted stop turn runs"
    );
    http.close().await;
}

include!("cases/plugin_self_evolution_closure.inc.rs");

// ---------------------------------------------------------------------------
// M2b: cancellation and deadline at the Agent execution boundary.
// ---------------------------------------------------------------------------

/// Pure program that burns its full 10_000_000 fuel budget doing allocation
/// work. Roughly 4.6 s on the reference machine, so an elapsed absolute
/// deadline lands while the worker is still inside the root. The tests never
/// assert a duration for this program itself.
fn slow_extension_source() -> &'static str {
    r#"pub fn run(context: map) -> map {
    let mut total: int = 0;
    let mut index: int = 0;
    while index < 1000000000 {
        let mut text: string = "abcdefghijklmnopqrstuvwxyz0123456789";
        let mut inner: int = 0;
        while inner < 80 {
            text = text + "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx";
            total = total + text.length;
            inner = inner + 1;
        }
        index = index + 1;
    }
    {
        data: {
            length: total
        }
    }
}
"#
}

/// A generous, machine-proportional wall-clock ceiling for a measured phase.
///
/// The coded `EXTENSION_SETTLE_WAIT_BOUND` is the engine's internal wait
/// budget, not an end-to-end host bound: the measurement here also includes
/// scheduler wakeups, terminal persistence and live delivery. Scaling by the
/// observed admission-to-entry latency keeps a slow machine from failing
/// while still catching a real hang.
fn m2b_generous_bound(baseline: Duration) -> Duration {
    let scaled = baseline.saturating_mul(8);
    let floor = EXTENSION_SETTLE_WAIT_BOUND.saturating_mul(4);
    scaled.max(floor) + Duration::from_secs(2)
}

/// The worker writes witnesses only while a test lease temp root is set.
fn m2b_witness_path(run_id: &str, call_id: &str, phase: &str) -> PathBuf {
    PathBuf::from(std::env::var("RUSTSCRIPT_AGENT_TEST_TMP").expect("lease tmp"))
        .join("m2b-exec-witness")
        .join(format!("{run_id}-{call_id}-{phase}.json"))
}

fn read_witness(path: &Path) -> Option<Value> {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
}

async fn m2b_wait_witness(path: &Path, budget: Duration) -> Value {
    let started = std::time::Instant::now();
    loop {
        if let Some(value) = read_witness(path) {
            return value;
        }
        assert!(
            started.elapsed() < budget,
            "witness {} did not appear within {budget:?}",
            path.display()
        );
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
}

fn has_terminal(events: &[Value]) -> bool {
    events.iter().any(|event| {
        matches!(
            event["event"].as_str(),
            Some("run.completed" | "run.failed" | "run.cancelled")
        )
    })
}

async fn wait_any_terminal(service: &rustscript_agent::AgentService, run_id: &str) -> Vec<Value> {
    let started = std::time::Instant::now();
    loop {
        let events = service.run_events(run_id);
        if has_terminal(&events) {
            return events;
        }
        assert!(
            started.elapsed() < Duration::from_secs(30),
            "run {run_id} never reached a terminal: {events:?}"
        );
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
}

fn terminal_reason(events: &[Value]) -> String {
    events
        .iter()
        .find(|event| event["event"] == "run.cancelled")
        .and_then(|event| event["data"]["reason"].as_str())
        .unwrap_or_default()
        .to_string()
}

/// No extension output for this call id: no successful tool result carrying
/// the guest's `data`, and no `tool.completed` for the same call.
async fn assert_no_extension_output(
    http: &Http,
    session_id: &str,
    call_id: &str,
    events: &[Value],
) {
    assert!(
        !events.iter().any(|event| {
            event["event"] == "tool.completed"
                && event["data"]["tool_call_id"].as_str() == Some(call_id)
        }),
        "a closed extension call must not publish tool.completed: {events:?}"
    );
    let (status, messages, raw) = http
        .request(
            "GET",
            &format!("/api/sessions/{session_id}/messages"),
            json!({}),
        )
        .await;
    assert_eq!(status, 200, "{raw}");
    let results = tool_results_for(&messages, call_id);
    assert!(
        results
            .iter()
            .all(|result| !result.contains("\"length\"") && !result.contains("abcdefghijkl")),
        "closed call {call_id} published extension output: {results:?}"
    );
}

/// Builds one slow-extension gateway, installs and activates it, and admits a
/// run whose first model turn calls the slow extension.
struct SlowRun {
    http: Http,
    service: Arc<rustscript_agent::AgentService>,
    session_id: String,
    run_id: String,
}

async fn admit_slow_run(root: &Path, run_timeout: Duration, call_id: &str) -> SlowRun {
    write_package(
        &root.join("controlled-source/dev/slow"),
        WORDCOUNT_ID,
        "slow extension descriptor",
        slow_extension_source(),
        "[]",
    );
    let (mut config, home, source, auth) = host_config(root);
    config.run_timeout = run_timeout;
    let db = root.join("gateway.sqlite");
    let state = AgentGatewayState::with_sqlite_path(config, &db)
        .unwrap()
        .with_workspace_home(&home)
        .with_plugin_control(auth, source, "owner-space")
        .unwrap();
    let service = state.service();
    let provider = ScriptedProvider::new();
    service.inject_provider_host(Arc::new(provider.clone()));
    let http = Http::bind(state).await;
    install_activate(&http, "dev/slow", WORDCOUNT_ID).await;
    let (status, session, raw) = http.request("POST", "/api/sessions", json!({})).await;
    assert_eq!(status, 201, "{raw}");
    let session_id = session["session"]["id"].as_str().unwrap().to_string();
    provider.push_ok(tool_call(call_id, "wordcount", json!({"text": "never"})));
    provider.push_ok(stop_turn());
    let (status, run, raw) = http
        .request(
            "POST",
            "/v1/runs",
            json!({
                "session_id": session_id,
                "input": "slow extension",
                "workspace": "name:lifecycle"
            }),
        )
        .await;
    assert_eq!(status, 202, "{raw}");
    let run_id = run["run_id"].as_str().unwrap().to_string();
    SlowRun {
        http,
        service,
        session_id,
        run_id,
    }
}

#[cfg(feature = "workspace-io-fault")]
#[tokio::test]
async fn cancelled_extension_call_settles_run_without_committing_result() {
    let root = private_root("m2b-stop");
    let admitted_at = std::time::Instant::now();
    let run = admit_slow_run(&root, Duration::from_secs(60), "slow-1").await;
    let entry = m2b_wait_witness(
        &m2b_witness_path(&run.run_id, "slow-1", "entry_root"),
        Duration::from_secs(30),
    )
    .await;
    // Machine-proportional baseline: the measured admission-to-entry latency
    // includes compile, admission, worker spawn and VM construction.
    let baseline = std::time::Instant::now().saturating_duration_since(admitted_at);
    assert_eq!(
        entry["fuel"], 10_000_000_u64,
        "the worker must really enter the captured root before the stop: {entry}"
    );
    let quota = m2b_wait_witness(
        &m2b_witness_path(&run.run_id, "slow-1", "quota"),
        Duration::from_secs(5),
    )
    .await;
    assert_eq!(
        quota["event"], "acquired",
        "the quota witness must record the acquisition: {quota}"
    );
    let deployment_in_use = quota["deployment_in_use"].as_u64().unwrap_or(0);
    let global_in_use = quota["global_in_use"].as_u64().unwrap_or(0);
    let deployment_limit = quota["deployment_limit"].as_u64().unwrap_or(0);
    let global_limit = quota["global_limit"].as_u64().unwrap_or(0);
    // Other tests in this process may hold extension slots concurrently, so
    // assert the recorded occupancy is a real, consistent observation rather
    // than pinning it to one.
    assert!(
        deployment_in_use >= 1 && deployment_in_use <= deployment_limit,
        "the quota witness must record the actual deployment occupancy within the cap: {quota}"
    );
    assert!(
        global_in_use >= deployment_in_use && global_in_use <= global_limit,
        "the quota witness must record the actual global occupancy within the cap: {quota}"
    );
    let stop_at = std::time::Instant::now();
    assert_eq!(run.service.stop(&run.run_id), Some("stopping".to_string()));
    // Repeated stop is idempotent: the first reason wins and the status stays.
    assert_eq!(run.service.stop(&run.run_id), Some("stopping".to_string()));
    let events = wait_any_terminal(&run.service, &run.run_id).await;
    let observed_at = std::time::Instant::now();
    let exit_path = m2b_witness_path(&run.run_id, "slow-1", "exit");
    let exit_visible_at_terminal = exit_path.exists();
    eprintln!(
        "M2B stop: run={} stop_to_terminal_ms={} exit_visible_at_terminal={} events={}",
        run.run_id,
        observed_at.duration_since(stop_at).as_millis(),
        exit_visible_at_terminal,
        events.len()
    );
    assert_eq!(
        terminal_reason(&events),
        "requested",
        "stop must settle the run with the requested reason: {events:?}"
    );
    assert!(
        !exit_visible_at_terminal,
        "the typed terminal must be durable before the abandoned worker exits: {events:?}"
    );
    let bound = m2b_generous_bound(baseline);
    assert!(
        observed_at.duration_since(stop_at) <= bound,
        "stop-to-terminal took {:?}, above the machine-proportional bound {bound:?} \
         (baseline {baseline:?})",
        observed_at.duration_since(stop_at)
    );
    let settled = m2b_wait_witness(
        &m2b_witness_path(&run.run_id, "slow-1", "settled"),
        Duration::from_secs(5),
    )
    .await;
    assert_eq!(
        settled["reason"], "requested",
        "the M2b wait boundary must carry the same typed reason: {settled}"
    );
    assert!(
        settled["elapsed_ms"].as_u64().is_some(),
        "the settlement witness must record the measured wait, not just a constant: {settled}"
    );
    assert_no_extension_output(&run.http, &run.session_id, "slow-1", &events).await;
    let exit = m2b_wait_witness(&exit_path, Duration::from_secs(40)).await;
    assert_eq!(
        exit["detail"], "fuel_exhausted",
        "the abandoned worker must still exit on its own and record why: {exit}"
    );
    assert_eq!(
        exit["worker_thread_name"], "rss-extension-exec",
        "the exit witness must be written by the dedicated worker thread: {exit}"
    );
    assert!(
        exit["process_threads"].as_u64().unwrap_or(0) >= 1,
        "the exit witness must record the real process thread count: {exit}"
    );
    assert!(
        exit["native_exec_count"].as_u64().unwrap_or(0) > 0,
        "the pinned default JIT must really execute natives, not fall back to the interpreter: {exit}"
    );
    eprintln!("M2B native stop exit={exit}");
    let quota_release = m2b_wait_witness(
        &m2b_witness_path(&run.run_id, "slow-1", "quota_released"),
        Duration::from_secs(40),
    )
    .await;
    assert_eq!(quota_release["event"], "released", "{quota_release}");
    // Re-read after the worker has really left: no late result was written.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let events_after = run.service.run_events(&run.run_id);
    assert_no_extension_output(&run.http, &run.session_id, "slow-1", &events_after).await;
    run.http.close().await;
}

#[cfg(feature = "workspace-io-fault")]
#[tokio::test]
async fn extension_deadline_settles_run_without_committing_result() {
    let root = private_root("m2b-deadline");
    let admitted_at = std::time::Instant::now();
    let run = admit_slow_run(&root, Duration::from_secs(60), "slow-d").await;
    let entry = m2b_wait_witness(
        &m2b_witness_path(&run.run_id, "slow-d", "entry_root"),
        Duration::from_secs(30),
    )
    .await;
    assert_eq!(entry["fuel"], 10_000_000_u64, "{entry}");
    // Machine-proportional baseline: the measured admission-to-entry latency
    // includes compile, admission, worker spawn and VM construction.
    let baseline = std::time::Instant::now().saturating_duration_since(admitted_at);
    // The worker is really inside the captured root. Record the deadline reason
    // exactly as the run timeout path does while the worker is alive, so the
    // settlement is deterministic instead of racing a wall clock.
    let handle = run.service.handle(&run.run_id).expect("live run handle");
    let deadline_recorded_at = std::time::Instant::now();
    assert!(
        handle.cancellation().request(CancellationReason::Deadline),
        "the deadline must record the first reason"
    );
    let events = wait_any_terminal(&run.service, &run.run_id).await;
    let observed_at = std::time::Instant::now();
    let exit_visible_at_terminal = m2b_witness_path(&run.run_id, "slow-d", "exit").exists();
    eprintln!(
        "M2B deadline: run={} deadline_to_terminal_ms={} exit_visible_at_terminal={} events={}",
        run.run_id,
        observed_at
            .saturating_duration_since(deadline_recorded_at)
            .as_millis(),
        exit_visible_at_terminal,
        events.len()
    );
    assert_eq!(
        terminal_reason(&events),
        "deadline",
        "an elapsed absolute deadline must settle as typed deadline, not requested: {events:?}"
    );
    assert!(
        !exit_visible_at_terminal,
        "the deadline terminal must be durable before the abandoned worker exits: {events:?}"
    );
    let bound = m2b_generous_bound(baseline);
    assert!(
        observed_at.saturating_duration_since(deadline_recorded_at) <= bound,
        "deadline-to-terminal took {:?}, above the machine-proportional bound {bound:?} \
         (baseline {baseline:?})",
        observed_at.saturating_duration_since(deadline_recorded_at)
    );
    let settled = m2b_wait_witness(
        &m2b_witness_path(&run.run_id, "slow-d", "settled"),
        Duration::from_secs(5),
    )
    .await;
    assert_eq!(
        settled["reason"], "deadline",
        "the M2b wait boundary must prove this deadline settlement: {settled}"
    );
    assert_no_extension_output(&run.http, &run.session_id, "slow-d", &events).await;
    let exit = m2b_wait_witness(
        &m2b_witness_path(&run.run_id, "slow-d", "exit"),
        Duration::from_secs(40),
    )
    .await;
    assert_eq!(exit["detail"], "fuel_exhausted", "{exit}");
    assert_eq!(
        exit["worker_thread_name"], "rss-extension-exec",
        "the exit witness must be written by the dedicated worker thread: {exit}"
    );
    assert!(
        exit["process_threads"].as_u64().unwrap_or(0) >= 1,
        "the exit witness must record the real process thread count: {exit}"
    );
    assert!(
        exit["native_exec_count"].as_u64().unwrap_or(0) > 0,
        "the pinned default JIT must really execute natives, not fall back to the interpreter: {exit}"
    );
    eprintln!("M2B native deadline exit={exit}");
    run.http.close().await;
}

/// P1-A regression: once the absolute deadline recorded `Deadline` on the
/// shared cancellation clock, a later operator stop must not rewrite it. The
/// run terminal and any call settlement must both read the recorded deadline.
///
/// The deadline is recorded directly on the live handle while the worker is
/// parked in its first provider turn, so the test is deterministic and does
/// not depend on wall-clock scheduling.
#[tokio::test]
async fn recorded_deadline_is_not_rewritten_by_a_later_stop() {
    let root = private_root("m2b-deadline-stop");
    let (mut config, home, source, auth) = host_config(&root);
    config.run_timeout = Duration::from_secs(60);
    let db = root.join("gateway.sqlite");
    let state = AgentGatewayState::with_sqlite_path(config, &db)
        .unwrap()
        .with_workspace_home(&home)
        .with_plugin_control(auth, source, "owner-space")
        .unwrap();
    let service = state.service();
    let provider = Arc::new(GatedProvider::new_ignoring_cancellation());
    service.inject_provider_host(provider.clone());
    let http = Http::bind(state).await;
    let (status, session, raw) = http.request("POST", "/api/sessions", json!({})).await;
    assert_eq!(status, 201, "{raw}");
    let session_id = session["session"]["id"].as_str().unwrap().to_string();
    let (status, run, raw) = http
        .request(
            "POST",
            "/v1/runs",
            json!({
                "session_id": session_id,
                "input": "deadline then stop",
                "workspace": "name:lifecycle"
            }),
        )
        .await;
    assert_eq!(status, 202, "{raw}");
    let run_id = run["run_id"].as_str().unwrap().to_string();
    assert!(
        provider
            .wait_for_index(0, Duration::from_secs(30))
            .is_some(),
        "the run never entered its first provider turn"
    );
    // The worker is parked inside the provider: its run-level pre-checks have
    // already passed. Record the deadline reason exactly as the timeout path
    // would, then accept an operator stop.
    let handle = service.handle(&run_id).expect("live run handle");
    assert!(
        handle.cancellation().request(CancellationReason::Deadline),
        "the deadline must record the first reason"
    );
    assert_eq!(
        service.stop(&run_id),
        Some("stopping".to_string()),
        "the run is still active, so the operator stop is accepted"
    );
    assert!(
        matches!(
            handle.cancellation().requested(),
            Some(CancellationReason::Deadline)
        ),
        "a later stop must not rewrite the recorded deadline"
    );
    provider.release(stop_turn());
    let events = wait_any_terminal(&service, &run_id).await;
    assert_eq!(
        terminal_reason(&events),
        "deadline",
        "the run terminal must use the recorded deadline, not requested: {events:?}"
    );
    http.close().await;
}

/// P1-B regression: a stop accepted in the window after the extension token
/// became `Committed` but before the durable result write must refuse the
/// result instead of persisting output after the stop.
#[cfg(feature = "workspace-io-fault")]
#[tokio::test]
async fn stop_in_the_prepublish_window_refuses_the_extension_result() {
    let root = private_root("m2b-prepublish-stop");
    write_package(
        &root.join("controlled-source/dev/wordcount"),
        WORDCOUNT_ID,
        WORDCOUNT_DESCRIPTION,
        wordcount_source(),
        "[]",
    );
    let (config, home, source, auth) = host_config(&root);
    let db = root.join("gateway.sqlite");
    let state = AgentGatewayState::with_sqlite_path(config, &db)
        .unwrap()
        .with_workspace_home(&home)
        .with_plugin_control(auth, source, "owner-space")
        .unwrap();
    let service = state.service();
    let provider = Arc::new(GatedProvider::new());
    service.inject_provider_host(provider.clone());
    let http = Http::bind(state).await;
    install_activate(&http, "dev/wordcount", WORDCOUNT_ID).await;
    let (status, session, raw) = http.request("POST", "/api/sessions", json!({})).await;
    assert_eq!(status, 201, "{raw}");
    let session_id = session["session"]["id"].as_str().unwrap().to_string();
    let (status, run, raw) = http
        .request(
            "POST",
            "/v1/runs",
            json!({
                "session_id": session_id,
                "input": "stop in the prepublish window",
                "workspace": "name:lifecycle"
            }),
        )
        .await;
    assert_eq!(status, 202, "{raw}");
    let run_id = run["run_id"].as_str().unwrap().to_string();
    assert!(
        provider
            .wait_for_index(0, Duration::from_secs(15))
            .is_some(),
        "the run never entered its first provider turn"
    );
    // Initialize the capability host and install the one-shot observation in
    // the exact window: token `Committed`, locks released, durable write not
    // started. The observer accepts an operator stop there.
    let (lifecycle, _owner) = service
        .capability_lifecycle(&run_id)
        .expect("capability host must initialize while the run is gated");
    let stopping_service = Arc::clone(&service);
    let stopping_run = run_id.clone();
    let fired = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let fired_for_observer = Arc::clone(&fired);
    lifecycle.inject_settle_prepublish_observer_for_test(Arc::new(move || {
        if !fired_for_observer.swap(true, std::sync::atomic::Ordering::SeqCst) {
            let _ = stopping_service.stop(&stopping_run);
        }
    }));
    provider.release(tool_call(
        "wc-stop",
        "wordcount",
        json!({ "text": "abc def" }),
    ));
    let events = wait_any_terminal(&service, &run_id).await;
    assert!(
        fired.load(std::sync::atomic::Ordering::SeqCst),
        "the stop must have been accepted in the prepublish window: {events:?}"
    );
    assert_eq!(
        terminal_reason(&events),
        "requested",
        "the run must settle with the accepted stop reason: {events:?}"
    );
    assert!(
        !events.iter().any(|event| {
            matches!(
                event["event"].as_str(),
                Some("tool.output" | "tool.completed")
            ) && event["data"]["tool_call_id"].as_str() == Some("wc-stop")
        }),
        "a stop accepted before the durable write must publish no tool result: {events:?}"
    );
    assert_no_extension_output(&http, &session_id, "wc-stop", &events).await;
    http.close().await;
}

/// P1-B atomicity regression: a stop accepted in the exact window between the
/// legacy split `tool.output` write and the tool end write must refuse the
/// whole result pair. With one atomic transaction neither event is durable and
/// the call settles with the accepted typed reason.
#[cfg(feature = "workspace-io-fault")]
#[tokio::test]
async fn stop_between_result_output_and_end_refuses_the_whole_pair() {
    let root = private_root("m2b-result-pair-stop");
    write_package(
        &root.join("controlled-source/dev/wordcount"),
        WORDCOUNT_ID,
        WORDCOUNT_DESCRIPTION,
        wordcount_source(),
        "[]",
    );
    let (config, home, source, auth) = host_config(&root);
    let db = root.join("gateway.sqlite");
    let state = AgentGatewayState::with_sqlite_path(config, &db)
        .unwrap()
        .with_workspace_home(&home)
        .with_plugin_control(auth, source, "owner-space")
        .unwrap();
    let service = state.service();
    let provider = Arc::new(GatedProvider::new());
    service.inject_provider_host(provider.clone());
    let http = Http::bind(state).await;
    install_activate(&http, "dev/wordcount", WORDCOUNT_ID).await;
    let (status, session, raw) = http.request("POST", "/api/sessions", json!({})).await;
    assert_eq!(status, 201, "{raw}");
    let session_id = session["session"]["id"].as_str().unwrap().to_string();
    let (status, run, raw) = http
        .request(
            "POST",
            "/v1/runs",
            json!({
                "session_id": session_id,
                "input": "stop between result output and end",
                "workspace": "name:lifecycle"
            }),
        )
        .await;
    assert_eq!(status, 202, "{raw}");
    let run_id = run["run_id"].as_str().unwrap().to_string();
    assert!(
        provider
            .wait_for_index(0, Duration::from_secs(15))
            .is_some(),
        "the run never entered its first provider turn"
    );
    // Initialize the capability host exactly as the prepublish case does. The
    // observer fires at the result-pair midpoint: in the legacy split commit
    // that is after the `tool.output` write and before the tool end write; in
    // the atomic commit it is the window before the single durable transaction.
    let (_lifecycle, _owner) = service
        .capability_lifecycle(&run_id)
        .expect("capability host must initialize while the run is gated");
    let stopping_service = Arc::clone(&service);
    let stopping_run = run_id.clone();
    let fired = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let fired_for_observer = Arc::clone(&fired);
    service.inject_commit_prepublish_observer_for_test(Arc::new(move || {
        if !fired_for_observer.swap(true, std::sync::atomic::Ordering::SeqCst) {
            let _ = stopping_service.stop(&stopping_run);
        }
    }));
    provider.release(tool_call(
        "wc-mid",
        "wordcount",
        json!({ "text": "abc def" }),
    ));
    let events = wait_any_terminal(&service, &run_id).await;
    assert!(
        fired.load(std::sync::atomic::Ordering::SeqCst),
        "the stop must have been accepted at the result-pair midpoint: {events:?}"
    );
    assert_eq!(
        terminal_reason(&events),
        "requested",
        "the run must settle with the accepted stop reason: {events:?}"
    );
    assert!(
        !events.iter().any(|event| {
            matches!(
                event["event"].as_str(),
                Some("tool.output" | "tool.completed")
            ) && event["data"]["tool_call_id"].as_str() == Some("wc-mid")
        }),
        "a stop accepted before the durable result pair must publish no tool output: {events:?}"
    );
    assert_no_extension_output(&http, &session_id, "wc-mid", &events).await;
    http.close().await;
}

/// Deterministic outcome of a race in the tool-result commit's prepublish
/// window: the early arbitration has already sampled an open publication
/// window, the injected action runs, then the commit rechecks and either
/// refuses the result or durably writes it.
#[cfg(feature = "workspace-io-fault")]
struct PrepublishRace {
    http: Http,
    service: Arc<rustscript_agent::AgentService>,
    session_id: String,
    events: Vec<Value>,
    fired: Arc<std::sync::atomic::AtomicBool>,
    action_result: Arc<Mutex<Option<String>>>,
}

/// Drives one installed `wordcount` extension call and runs `accept` once,
/// after the commit's early recheck and before the final recheck plus durable
/// write. The injected action is a real stop, last-subscriber disconnect or
/// halt, depending on the caller.
#[cfg(feature = "workspace-io-fault")]
async fn race_in_commit_prepublish_window(
    root_name: &str,
    call_id: &str,
    cancel_on_disconnect: bool,
    accept: impl Fn(&Arc<rustscript_agent::AgentService>, &str) -> Option<String>
    + Send
    + Sync
    + 'static,
) -> PrepublishRace {
    let root = private_root(root_name);
    write_package(
        &root.join("controlled-source/dev/wordcount"),
        WORDCOUNT_ID,
        WORDCOUNT_DESCRIPTION,
        wordcount_source(),
        "[]",
    );
    let (mut config, home, source, auth) = host_config(&root);
    if cancel_on_disconnect {
        config.client_disconnect_policy =
            rustscript_agent::config::ClientDisconnectPolicy::CancelOnDisconnect;
    }
    let db = root.join("gateway.sqlite");
    let state = AgentGatewayState::with_sqlite_path(config, &db)
        .unwrap()
        .with_workspace_home(&home)
        .with_plugin_control(auth, source, "owner-space")
        .unwrap();
    let service = state.service();
    let provider = Arc::new(GatedProvider::new());
    service.inject_provider_host(provider.clone());
    let http = Http::bind(state).await;
    install_activate(&http, "dev/wordcount", WORDCOUNT_ID).await;
    let (status, session, raw) = http.request("POST", "/api/sessions", json!({})).await;
    assert_eq!(status, 201, "{raw}");
    let session_id = session["session"]["id"].as_str().unwrap().to_string();
    let (status, run, raw) = http
        .request(
            "POST",
            "/v1/runs",
            json!({
                "session_id": session_id,
                "input": "race the prepublish window",
                "workspace": "name:lifecycle"
            }),
        )
        .await;
    assert_eq!(status, 202, "{raw}");
    let run_id = run["run_id"].as_str().unwrap().to_string();
    assert!(
        provider
            .wait_for_index(0, Duration::from_secs(15))
            .is_some(),
        "the run never entered its first provider turn"
    );
    let fired = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let action_result = Arc::new(Mutex::new(None));
    let service_for_observer = Arc::clone(&service);
    let run_for_observer = run_id.clone();
    let fired_for_observer = Arc::clone(&fired);
    let result_for_observer = Arc::clone(&action_result);
    service.inject_commit_prepublish_observer_for_test(Arc::new(move || {
        if !fired_for_observer.swap(true, std::sync::atomic::Ordering::SeqCst) {
            let outcome = accept(&service_for_observer, &run_for_observer);
            *result_for_observer.lock().expect("prepublish race result") = outcome;
        }
    }));
    provider.release(tool_call(
        call_id,
        "wordcount",
        json!({ "text": "abc def" }),
    ));
    let events = wait_any_terminal(&service, &run_id).await;
    PrepublishRace {
        http,
        service,
        session_id,
        events,
        fired,
        action_result,
    }
}

/// P1-1 regression: a stop accepted after the commit's early recheck but
/// before the durable result write must refuse the extension result. The
/// final recheck and the durable write are one gate-held interval, and the
/// stop's status flip takes the same gate, so it can only land before that
/// final recheck (zero writes, `requested` settlement) or after the durable
/// write (the committed call stays successful).
#[cfg(feature = "workspace-io-fault")]
#[tokio::test]
async fn stop_in_the_final_prepublish_window_refuses_the_extension_result() {
    let race = race_in_commit_prepublish_window(
        "m2b-final-stop",
        "wc-final-stop",
        false,
        |service, run_id| service.stop(run_id),
    )
    .await;
    assert!(
        race.fired.load(std::sync::atomic::Ordering::SeqCst),
        "the stop must be accepted in the prepublish window: {:?}",
        race.events
    );
    assert_eq!(
        race.action_result
            .lock()
            .expect("prepublish race result")
            .as_deref(),
        Some("stopping"),
        "the stop must be accepted while the result is not yet durable"
    );
    assert_eq!(
        terminal_reason(&race.events),
        "requested",
        "the run must settle with the accepted stop reason: {:?}",
        race.events
    );
    assert!(
        !race.events.iter().any(|event| {
            matches!(
                event["event"].as_str(),
                Some("tool.output" | "tool.completed")
            ) && event["data"]["tool_call_id"].as_str() == Some("wc-final-stop")
        }),
        "a stop accepted before the final durable write must publish no tool result: {:?}",
        race.events
    );
    assert_no_extension_output(&race.http, &race.session_id, "wc-final-stop", &race.events).await;
    let _service_kept_alive = &race.service;
    race.http.close().await;
}

/// P1-2 regression: a last-subscriber client disconnect accepted after the
/// commit's early recheck must close publication and settle the run as
/// `client_disconnect`, with the same reason visible to the call settlement.
#[cfg(feature = "workspace-io-fault")]
#[tokio::test]
async fn client_disconnect_in_the_final_prepublish_window_refuses_the_extension_result() {
    let race = race_in_commit_prepublish_window(
        "m2b-final-disconnect",
        "wc-final-disconnect",
        true,
        |service, run_id| {
            service
                .drop_last_subscriber_for_test(run_id)
                .then(|| "client_disconnect".to_string())
        },
    )
    .await;
    assert!(
        race.fired.load(std::sync::atomic::Ordering::SeqCst),
        "the disconnect must be accepted in the prepublish window: {:?}",
        race.events
    );
    assert_eq!(
        race.action_result
            .lock()
            .expect("prepublish race result")
            .as_deref(),
        Some("client_disconnect"),
        "the last subscriber must be dropped while the result is not yet durable"
    );
    assert_eq!(
        terminal_reason(&race.events),
        "client_disconnect",
        "the run terminal must use the recorded disconnect reason: {:?}",
        race.events
    );
    assert!(
        !race.events.iter().any(|event| {
            matches!(
                event["event"].as_str(),
                Some("tool.output" | "tool.completed")
            ) && event["data"]["tool_call_id"].as_str() == Some("wc-final-disconnect")
        }),
        "a disconnect accepted before the final durable write must publish no tool result: {:?}",
        race.events
    );
    assert_no_extension_output(
        &race.http,
        &race.session_id,
        "wc-final-disconnect",
        &race.events,
    )
    .await;
    let _service_kept_alive = &race.service;
    race.http.close().await;
}

/// P1-2 regression: a halt accepted after the commit's early recheck must
/// close publication and settle the run as `resource_closed`, with the same
/// reason visible to the call settlement.
#[cfg(feature = "workspace-io-fault")]
#[tokio::test]
async fn halt_in_the_final_prepublish_window_refuses_the_extension_result() {
    let race = race_in_commit_prepublish_window(
        "m2b-final-halt",
        "wc-final-halt",
        false,
        |service, _run_id| {
            service.halt();
            Some("resource_closed".to_string())
        },
    )
    .await;
    assert!(
        race.fired.load(std::sync::atomic::Ordering::SeqCst),
        "the halt must be accepted in the prepublish window: {:?}",
        race.events
    );
    assert_eq!(
        race.action_result
            .lock()
            .expect("prepublish race result")
            .as_deref(),
        Some("resource_closed"),
        "halt must cancel the in-flight run while the result is not yet durable"
    );
    assert_eq!(
        terminal_reason(&race.events),
        "resource_closed",
        "the run terminal must use the recorded halt reason: {:?}",
        race.events
    );
    assert!(
        !race.events.iter().any(|event| {
            matches!(
                event["event"].as_str(),
                Some("tool.output" | "tool.completed")
            ) && event["data"]["tool_call_id"].as_str() == Some("wc-final-halt")
        }),
        "a halt accepted before the final durable write must publish no tool result: {:?}",
        race.events
    );
    assert_no_extension_output(&race.http, &race.session_id, "wc-final-halt", &race.events).await;
    let _service_kept_alive = &race.service;
    race.http.close().await;
}

#[cfg(feature = "workspace-io-fault")]
#[tokio::test]
async fn pre_cancelled_run_starts_no_extension_worker() {
    let root = private_root("m2b-pre-cancel");
    write_package(
        &root.join("controlled-source/dev/slow"),
        WORDCOUNT_ID,
        "slow extension descriptor",
        slow_extension_source(),
        "[]",
    );
    let (mut config, home, source, auth) = host_config(&root);
    config.run_timeout = Duration::from_secs(60);
    let db = root.join("gateway.sqlite");
    let state = AgentGatewayState::with_sqlite_path(config, &db)
        .unwrap()
        .with_workspace_home(&home)
        .with_plugin_control(auth, source, "owner-space")
        .unwrap();
    let service = state.service();
    let provider = Arc::new(GatedProvider::new());
    service.inject_provider_host(provider.clone());
    let http = Http::bind(state).await;
    install_activate(&http, "dev/slow", WORDCOUNT_ID).await;
    let (status, session, raw) = http.request("POST", "/api/sessions", json!({})).await;
    assert_eq!(status, 201, "{raw}");
    let session_id = session["session"]["id"].as_str().unwrap().to_string();
    let (status, run, raw) = http
        .request(
            "POST",
            "/v1/runs",
            json!({
                "session_id": session_id,
                "input": "pre cancel",
                "workspace": "name:lifecycle"
            }),
        )
        .await;
    assert_eq!(status, 202, "{raw}");
    let run_id = run["run_id"].as_str().unwrap().to_string();
    assert!(
        provider
            .wait_for_index(0, Duration::from_secs(15))
            .is_some(),
        "the run must have entered its provider call"
    );
    assert_eq!(service.stop(&run_id), Some("stopping".to_string()));
    provider.release(tool_call("pre-1", "wordcount", json!({"text": "never"})));
    let events = wait_any_terminal(&service, &run_id).await;
    assert_eq!(terminal_reason(&events), "requested", "{events:?}");
    for phase in ["worker", "entry_root", "entry_callable", "quota"] {
        assert!(
            !m2b_witness_path(&run_id, "pre-1", phase).exists(),
            "a pre-cancelled call must not start a worker or take quota ({phase})"
        );
    }
    assert!(
        !events.iter().any(|event| {
            event["event"] == "tool.started"
                && event["data"]["tool_call_id"].as_str() == Some("pre-1")
        }),
        "a pre-cancelled run must not dispatch the tool: {events:?}"
    );
    http.close().await;
}

#[tokio::test]
async fn committed_tool_result_survives_a_later_stop_without_an_interrupt_receipt() {
    let root = private_root("m2b-commit-wins");
    write_package(
        &root.join("controlled-source/dev/wordcount"),
        WORDCOUNT_ID,
        WORDCOUNT_DESCRIPTION,
        wordcount_source(),
        "[]",
    );
    let (config, home, source, auth) = host_config(&root);
    let db = root.join("gateway.sqlite");
    let state = AgentGatewayState::with_sqlite_path(config, &db)
        .unwrap()
        .with_workspace_home(&home)
        .with_plugin_control(auth, source, "owner-space")
        .unwrap();
    let service = state.service();
    let provider = Arc::new(GatedProvider::new());
    service.inject_provider_host(provider.clone());
    let http = Http::bind(state).await;
    install_activate(&http, "dev/wordcount", WORDCOUNT_ID).await;
    let (status, session, raw) = http.request("POST", "/api/sessions", json!({})).await;
    assert_eq!(status, 201, "{raw}");
    let session_id = session["session"]["id"].as_str().unwrap().to_string();
    let (status, run, raw) = http
        .request(
            "POST",
            "/v1/runs",
            json!({
                "session_id": session_id,
                "input": "commit then stop",
                "workspace": "name:lifecycle"
            }),
        )
        .await;
    assert_eq!(status, 202, "{raw}");
    let run_id = run["run_id"].as_str().unwrap().to_string();
    assert!(
        provider
            .wait_for_index(0, Duration::from_secs(15))
            .is_some(),
        "run never entered its first provider call"
    );
    provider.release(tool_call("wc-7", "wordcount", json!({"text": "abc def"})));
    // The extension commits before the guest asks for the next provider turn.
    let committed = loop {
        let events = service.run_events(&run_id);
        if events.iter().any(|event| {
            event["event"] == "tool.completed"
                && event["data"]["tool_call_id"].as_str() == Some("wc-7")
        }) {
            break events;
        }
        assert!(
            !has_terminal(&events),
            "the tool result did not commit before the run ended: {events:?}"
        );
        tokio::time::sleep(Duration::from_millis(2)).await;
    };
    // Hold the second provider turn open so the stop lands after the commit.
    assert!(
        provider
            .wait_for_index(1, Duration::from_secs(15))
            .is_some(),
        "run never asked for its second provider turn"
    );
    assert_eq!(service.stop(&run_id), Some("stopping".to_string()));
    provider.release(stop_turn());
    let events = wait_any_terminal(&service, &run_id).await;
    assert_eq!(
        terminal_reason(&events),
        "requested",
        "the later stop only affects the run terminal: {events:?}"
    );
    assert!(
        events.iter().any(|event| {
            event["event"] == "tool.completed"
                && event["data"]["tool_call_id"].as_str() == Some("wc-7")
        }),
        "the committed call must stay successful: {events:?}"
    );
    assert!(
        !events.iter().any(|event| {
            event["event"] == "tool.failed"
                && event["data"]["tool_call_id"].as_str() == Some("wc-7")
        }),
        "a committed call must not receive a later interrupt receipt: {events:?}"
    );
    let (status, messages, raw) = http
        .request(
            "GET",
            &format!("/api/sessions/{session_id}/messages"),
            json!({}),
        )
        .await;
    assert_eq!(status, 200, "{raw}");
    let results = tool_results_for(&messages, "wc-7");
    assert_eq!(
        results.len(),
        1,
        "one committed call has exactly one durable result: {messages}"
    );
    assert!(
        results[0].contains("\"length\":7") || results[0].contains("\"length\": 7"),
        "the committed result still carries data.length=7: {results:?}"
    );
    assert!(
        committed
            .iter()
            .any(|event| event["event"] == "tool.completed"),
        "the commit witness must precede the terminal"
    );
    http.close().await;
}

#[tokio::test]
async fn normal_wordcount_after_a_cancelled_run_still_returns_data_length_7() {
    let root = private_root("m2b-positive");
    write_package(
        &root.join("controlled-source/dev/wordcount"),
        WORDCOUNT_ID,
        WORDCOUNT_DESCRIPTION,
        wordcount_source(),
        "[]",
    );
    let (config, home, source, auth) = host_config(&root);
    let db = root.join("gateway.sqlite");
    let state = AgentGatewayState::with_sqlite_path(config, &db)
        .unwrap()
        .with_workspace_home(&home)
        .with_plugin_control(auth, source, "owner-space")
        .unwrap();
    let service = state.service();
    let provider = ScriptedProvider::new();
    service.inject_provider_host(Arc::new(provider.clone()));
    let http = Http::bind(state).await;
    install_activate(&http, "dev/wordcount", WORDCOUNT_ID).await;
    let (status, session, raw) = http.request("POST", "/api/sessions", json!({})).await;
    assert_eq!(status, 201, "{raw}");
    let session_id = session["session"]["id"].as_str().unwrap().to_string();
    provider.push_ok(tool_call("wc-7", "wordcount", json!({"text": "abc def"})));
    provider.push_ok(stop_turn());
    let (status, run, raw) = http
        .request(
            "POST",
            "/v1/runs",
            json!({
                "session_id": session_id,
                "input": "count",
                "workspace": "name:lifecycle"
            }),
        )
        .await;
    assert_eq!(status, 202, "{raw}");
    let run_id = run["run_id"].as_str().unwrap().to_string();
    let events = wait_run_terminal(&service, &run_id).await;
    assert!(
        events.iter().any(|event| event["event"] == "run.completed"),
        "positive control must complete normally: {events:?}"
    );
    let (status, _messages, raw) = http
        .request(
            "GET",
            &format!("/api/sessions/{session_id}/messages"),
            json!({}),
        )
        .await;
    assert_eq!(status, 200, "{raw}");
    let persisted = serde_json::to_string(&events).unwrap() + &raw;
    assert!(
        persisted.contains("\"length\":7") || persisted.contains("\"length\": 7"),
        "positive control must persist data.length=7: {persisted}"
    );
    http.close().await;
}

// ---------------------------------------------------------------------------
// M3: agent staging, exact human approval, one-shot publication.
// ---------------------------------------------------------------------------

const M3_BASE_ID: &str = "org.example.tools.basecount";

struct M3Setup {
    root: PathBuf,
    config: AgentGatewayConfig,
    home: PathBuf,
    source: PathBuf,
    auth: InstallAuthorization,
    db: PathBuf,
    workspace: PathBuf,
}

fn m3_setup(label: &str) -> M3Setup {
    let root = private_root(label);
    let (mut config, home, source, mut auth) = host_config(&root);
    config.approvals.reviewer = Some("auto".to_string());
    auth.unsigned_dev_space = Some(root.clone());
    let db = root.join("gateway.sqlite");
    let workspace = root.join("workspace");
    M3Setup {
        root,
        config,
        home,
        source,
        auth,
        db,
        workspace,
    }
}

async fn m3_gateway(
    setup: &M3Setup,
    install_evolution: bool,
) -> (Http, Arc<rustscript_agent::AgentService>) {
    let state = AgentGatewayState::with_sqlite_path(setup.config.clone(), &setup.db)
        .unwrap()
        .with_workspace_home(&setup.home)
        .with_plugin_control(setup.auth.clone(), setup.source.clone(), "owner-space")
        .unwrap();
    let service = state.service();
    if install_evolution {
        service.install_plugin_evolution().unwrap();
    }
    (Http::bind(state).await, service)
}

async fn m3_baseline(setup: &M3Setup, http: &Http) {
    let dir = setup.source.join("dev/basecount");
    write_package(
        &dir,
        M3_BASE_ID,
        "Base count tool",
        wordcount_source(),
        "[]",
    );
    std::fs::write(
        dir.join("tool.yaml"),
        "name: basecount\ndescription: Base count tool\nparameters:\n  type: object\n  additionalProperties: false\n  properties:\n    text:\n      type: string\n  required:\n    - text\n",
    )
    .unwrap();
    let (_artifact, generation) = install_activate(http, "dev/basecount", M3_BASE_ID).await;
    assert_eq!(generation, 1, "baseline must be generation 1");
}

fn m3_write_workspace_package(workspace: &Path) {
    write_package(
        &workspace.join("wordcount_pkg"),
        WORDCOUNT_ID,
        WORDCOUNT_DESCRIPTION,
        wordcount_source(),
        "[]",
    );
}

fn m3_stage_args(_expected_generation: u64) -> Value {
    m3_stage_args_for(WORDCOUNT_ID, "1.0.0")
}

fn m3_stage_args_for(package_id: &str, version: &str) -> Value {
    json!({
        "package_id": package_id,
        "version": version
    })
}

fn m3_write_workspace_package_b(workspace: &Path) {
    let dir = workspace.join("wordcountb_pkg");
    write_package(
        &dir,
        "org.example.tools.wordcountb",
        "Count characters in another way",
        wordcount_source(),
        "[]",
    );
    std::fs::write(
        dir.join("tool.yaml"),
        "name: wordcountb\ndescription: Count characters in another way\nparameters:\n  type: object\n  additionalProperties: false\n  properties:\n    text:\n      type: string\n  required:\n    - text\n",
    )
    .unwrap();
}

fn m3_activation(config: &AgentGatewayConfig, db: &Path) -> (String, u64) {
    let persistence =
        rustscript_agent::GatewayPersistence::open(config, db).expect("reopen persistence");
    let pointer = rustscript_agent::plugins::PluginControlStore::new(&persistence)
        .activation()
        .expect("activation pointer");
    (pointer.graph_id, pointer.generation)
}

fn m3_history_len(config: &AgentGatewayConfig, db: &Path) -> usize {
    let persistence =
        rustscript_agent::GatewayPersistence::open(config, db).expect("reopen persistence");
    rustscript_agent::plugins::PluginControlStore::new(&persistence)
        .activation_history_for_space("owner-space")
        .expect("activation history")
        .len()
}

fn m3_collects(config: &AgentGatewayConfig, db: &Path, graph_id: &str) -> bool {
    let persistence =
        rustscript_agent::GatewayPersistence::open(config, db).expect("reopen persistence");
    let control = rustscript_agent::plugins::PluginControlStore::new(&persistence);
    match control.collect_unreferenced() {
        Ok(collected) => collected.iter().any(|id| id == graph_id),
        Err(_) => false,
    }
}

fn m3_assert_pointer_and_history(
    setup: &M3Setup,
    graph_id: &str,
    generation: u64,
    history_len: usize,
) {
    let (pointer_graph, pointer_generation) = m3_activation(&setup.config, &setup.db);
    assert_eq!(
        pointer_graph, graph_id,
        "activation pointer graph must be untouched"
    );
    assert_eq!(
        pointer_generation, generation,
        "activation pointer generation must be untouched"
    );
    assert_eq!(
        m3_history_len(&setup.config, &setup.db),
        history_len,
        "activation history count must be untouched"
    );
}

fn m3_scan_approval_ids(text: &str) -> Vec<String> {
    let mut ids = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find("plugin-approval:") {
        let tail = &rest[start..];
        let end = tail
            .find(|ch: char| {
                ch == '"' || ch == '\\' || ch == ',' || ch == '}' || ch.is_whitespace()
            })
            .unwrap_or(tail.len());
        let id = tail[..end].trim_end_matches(['"', '\\']);
        if !id.is_empty() && !ids.iter().any(|seen: &String| seen == id) {
            ids.push(id.to_string());
        }
        rest = &tail[end.max(1)..];
    }
    ids
}

async fn m3_create_session(http: &Http) -> String {
    let (status, session, raw) = http.request("POST", "/api/sessions", json!({})).await;
    assert_eq!(status, 201, "{raw}");
    session["session"]["id"].as_str().unwrap().to_string()
}

async fn m3_create_run(http: &Http, session_id: &str, input: &str) -> String {
    let (status, run, raw) = http
        .request(
            "POST",
            "/v1/runs",
            json!({
                "session_id": session_id,
                "input": input,
                "workspace": "name:lifecycle"
            }),
        )
        .await;
    assert_eq!(status, 202, "{raw}");
    run["run_id"].as_str().unwrap().to_string()
}

async fn m3_bearer_request(
    http: &Http,
    method: &str,
    path: &str,
    body: Value,
    token: &str,
) -> (u16, Value, String) {
    let client: hyper_util::client::legacy::Client<_, Full<Bytes>> =
        hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
            .build_http();
    let request = hyper::Request::builder()
        .method(method)
        .uri(format!("http://{}{path}", http.address))
        .header(hyper::header::AUTHORIZATION, format!("Bearer {token}"))
        .header(hyper::header::CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(body.to_string())))
        .unwrap();
    let response = tokio::time::timeout(Duration::from_secs(120), client.request(request))
        .await
        .unwrap()
        .unwrap();
    let status = response.status().as_u16();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let raw = String::from_utf8_lossy(&bytes).into_owned();
    let parsed = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, parsed, raw)
}

fn m3_tool_names(request: &Value) -> Vec<String> {
    request["tools"]
        .as_array()
        .expect("provider request tools")
        .iter()
        .filter_map(|tool| tool["name"].as_str().map(ToString::to_string))
        .collect()
}

#[tokio::test]
async fn agent_requests_activation_and_only_exact_human_approval_publishes() {
    let setup = m3_setup("m3-main");
    let (http, service) = m3_gateway(&setup, false).await;
    m3_baseline(&setup, &http).await;
    let session_id = m3_create_session(&http).await;

    // Default off: no control descriptors are advertised and a call is an
    // explicit unavailable failure that publishes nothing.
    let disabled_provider = ScriptedProvider::new();
    service.inject_provider_host(Arc::new(disabled_provider.clone()));
    disabled_provider.push_ok(tool_call("stage-off", "plugin_stage", m3_stage_args(1)));
    disabled_provider.push_ok(stop_turn());
    let disabled_run = m3_create_run(&http, &session_id, "stage while disabled").await;
    let disabled_events = wait_run_terminal(&service, &disabled_run).await;
    assert!(
        disabled_events
            .iter()
            .any(|event| event["event"] == "run.completed"),
        "disabled run must complete: {disabled_events:?}"
    );
    let disabled_request = disabled_provider
        .requests()
        .into_iter()
        .next()
        .expect("disabled provider request");
    let disabled_names = m3_tool_names(&disabled_request);
    assert!(
        !disabled_names.iter().any(|name| name == "plugin_stage")
            && !disabled_names.iter().any(|name| name == "plugin_activate"),
        "control tools must not be advertised while off: {disabled_names:?}"
    );
    let (status, disabled_messages, raw) = http
        .request(
            "GET",
            &format!("/api/sessions/{session_id}/messages"),
            json!({}),
        )
        .await;
    assert_eq!(status, 200, "{raw}");
    let disabled_result = tool_result_text(&disabled_messages, "stage-off");
    assert!(
        disabled_result.contains("plugin_evolution_unavailable")
            || raw.contains("plugin_evolution_unavailable"),
        "disabled call must fail explicitly: {disabled_result} {raw}"
    );
    assert_eq!(m3_activation(&setup.config, &setup.db).1, 1);

    // The trusted host opts in; only later runs see the control tools.
    service.install_plugin_evolution().unwrap();

    // Package template contents the model writes through write_file.
    let template = setup.root.join("pkg-template");
    write_package(
        &template,
        WORDCOUNT_ID,
        WORDCOUNT_DESCRIPTION,
        wordcount_source(),
        "[]",
    );
    let manifest = std::fs::read_to_string(template.join("manifest.yaml")).unwrap();
    let tool_yaml = std::fs::read_to_string(template.join("tool.yaml")).unwrap();
    std::fs::create_dir_all(setup.workspace.join("wordcount_pkg")).unwrap();

    let provider = Arc::new(GatedProvider::new());
    service.inject_provider_host(Arc::clone(&provider) as Arc<dyn AgentProviderHost>);
    let run_id = m3_create_run(&http, &session_id, "write, stage and activate").await;
    provider
        .wait_for_index(0, Duration::from_secs(60))
        .expect("initial provider call");
    provider.release(tool_call(
        "w1",
        "write_file",
        json!({"path": "wordcount_pkg/manifest.yaml", "content": manifest}),
    ));
    provider
        .wait_for_index(1, Duration::from_secs(60))
        .expect("manifest write follow-up");
    provider.release(tool_call(
        "w2",
        "write_file",
        json!({"path": "wordcount_pkg/run.rss", "content": wordcount_source()}),
    ));
    provider
        .wait_for_index(2, Duration::from_secs(60))
        .expect("source write follow-up");
    provider.release(tool_call(
        "w3",
        "write_file",
        json!({"path": "wordcount_pkg/tool.yaml", "content": tool_yaml}),
    ));
    let stage_request = provider
        .wait_for_index(3, Duration::from_secs(60))
        .expect("stage provider call");
    let stage_names = m3_tool_names(&stage_request);
    assert!(
        stage_names.iter().any(|name| name == "plugin_stage")
            && stage_names.iter().any(|name| name == "plugin_activate"),
        "enabled run must advertise control tools: {stage_names:?}"
    );
    provider.release(tool_call("stage-1", "plugin_stage", m3_stage_args(1)));
    let after_stage = provider
        .wait_for_index(4, Duration::from_secs(60))
        .expect("post-stage provider call");
    let approval_ids = m3_scan_approval_ids(&after_stage.to_string());
    assert!(approval_ids.len() == 1, "one staged approval, tail: {}", {
        let text = after_stage.to_string();
        text[text.len().saturating_sub(1800)..].to_string()
    });
    let approval_id = approval_ids[0].clone();
    let binding = service
        .staged_plugin_binding(&approval_id)
        .expect("durable staged binding");
    assert_eq!(binding["expected_generation"], 1);
    assert_eq!(binding["target_generation"], 2);
    assert_eq!(binding["package_id"], WORDCOUNT_ID);
    assert_eq!(
        m3_activation(&setup.config, &setup.db).1,
        1,
        "staging must not advance the generation"
    );

    let (status, pending, raw) = http
        .request("GET", &format!("/v1/runs/{run_id}/approvals"), json!({}))
        .await;
    assert_eq!(status, 200, "{raw}");
    let approvals = pending["approvals"].as_array().expect("approvals array");
    let previewed = approvals
        .iter()
        .find(|item| item["approval_id"] == approval_id)
        .unwrap_or_else(|| panic!("staged approval not listed: {pending}"));
    let preview = previewed["preview"].as_str().unwrap_or_default();
    assert!(
        preview.contains("plugin_stage")
            && preview.contains(WORDCOUNT_ID)
            && preview.contains("target generation 2"),
        "approval preview must name tool, package and target generation: {preview}"
    );
    assert_eq!(previewed["tool_name"], "plugin_stage");

    // Wrong bearer and a Guardian resolver string both refuse; the row stays
    // pending and nothing publishes.
    let (status, _, _) = m3_bearer_request(
        &http,
        "POST",
        &format!("/v1/runs/{run_id}/approvals/{approval_id}"),
        json!({"decision": "approved"}),
        "wrong-token",
    )
    .await;
    assert_eq!(status, 401, "wrong bearer must be refused");
    assert!(
        service
            .resolve_pending_approval(&run_id, &approval_id, "approved", "guardian", None)
            .is_err(),
        "a Guardian resolver string is not a human decision"
    );
    assert_eq!(m3_activation(&setup.config, &setup.db).1, 1);

    provider.release(tool_call(
        "act-1",
        "plugin_activate",
        json!({"approval_id": approval_id}),
    ));
    let (status, resolved, raw) = http
        .request(
            "POST",
            &format!("/v1/runs/{run_id}/approvals/{approval_id}"),
            json!({"decision": "approved"}),
        )
        .await;
    assert_eq!(status, 200, "exact human approval: {raw}");
    assert_eq!(resolved["state"], "approved");
    let after_activate = provider
        .wait_for_index(5, Duration::from_secs(60))
        .expect("post-activate provider call");
    let after_activate_text = after_activate.to_string();
    assert!(
        after_activate_text.contains("\"generation\":2")
            || after_activate_text.contains("\"generation\": 2"),
        "activation must report generation 2: {after_activate_text}"
    );
    provider.release_final(stop_turn());
    let events = wait_run_terminal(&service, &run_id).await;
    assert!(
        events.iter().any(|event| event["event"] == "run.completed"),
        "publishing run must complete: {events:?}"
    );
    let (graph_id, generation) = m3_activation(&setup.config, &setup.db);
    assert_eq!(generation, 2);
    assert_eq!(
        graph_id,
        binding["graph_id"].as_str().unwrap(),
        "published graph must be the staged candidate"
    );
    assert_eq!(m3_history_len(&setup.config, &setup.db), 2);

    // A new run in the same session discovers and calls the published tool.
    let next_provider = ScriptedProvider::new();
    service.inject_provider_host(Arc::new(next_provider.clone()));
    next_provider.push_ok(tool_call("wc-new", "wordcount", json!({"text": "abc def"})));
    next_provider.push_ok(stop_turn());
    let next_run = m3_create_run(&http, &session_id, "count with the new tool").await;
    let next_events = wait_run_terminal(&service, &next_run).await;
    assert!(
        next_events
            .iter()
            .any(|event| event["event"] == "run.completed"),
        "new run must complete: {next_events:?}"
    );
    let next_request = next_provider
        .requests()
        .into_iter()
        .next()
        .expect("new run provider request");
    assert_eq!(
        tool_by_name(&next_request, "wordcount")["description"],
        WORDCOUNT_DESCRIPTION
    );
    let (status, messages, raw) = http
        .request(
            "GET",
            &format!("/api/sessions/{session_id}/messages"),
            json!({}),
        )
        .await;
    assert_eq!(status, 200, "{raw}");
    let result = tool_result_text(&messages, "wc-new");
    assert!(
        result.contains("\"length\":7") || result.contains("\"length\": 7"),
        "new run must execute the published wordcount: {result}"
    );
    http.close().await;
}

#[tokio::test]
async fn publication_receipt_survives_lost_ack_and_restart_without_duplicate_generation() {
    let setup = m3_setup("m3-receipt");
    let (http, service) = m3_gateway(&setup, true).await;
    m3_baseline(&setup, &http).await;
    m3_write_workspace_package(&setup.workspace);
    m3_write_workspace_package_b(&setup.workspace);
    let session_id = m3_create_session(&http).await;

    let provider_a = Arc::new(GatedProvider::new());
    let (run_a, approval_a) =
        m3_parked_stage(&http, &service, &provider_a, &session_id, m3_stage_args(1)).await;
    let provider_b = Arc::new(GatedProvider::new());
    let (run_b, approval_b) = m3_parked_stage(
        &http,
        &service,
        &provider_b,
        &session_id,
        m3_stage_args_for("org.example.tools.wordcountb", "1.0.0"),
    )
    .await;
    let binding_a = service
        .staged_plugin_binding(&approval_a)
        .expect("binding A");
    let binding_b = service
        .staged_plugin_binding(&approval_b)
        .expect("binding B");
    assert_ne!(
        binding_a["graph_id"], binding_b["graph_id"],
        "candidate B must be a distinct frozen graph"
    );
    // True lost acknowledgement: the activation transaction commits, but
    // its reply is dropped before the caller returns. Publication must
    // recover the durable receipt by request key, and a same-run replay
    // must return that same receipt without a second generation.
    service.inject_plugin_activate_ack_loss();
    let (status, _, raw) = http
        .request(
            "POST",
            &format!("/v1/runs/{run_a}/approvals/{approval_a}"),
            json!({"decision": "approved"}),
        )
        .await;
    assert_eq!(status, 200, "approve A: {raw}");
    let after_lost_ack = provider_a
        .wait_for_index(2, Duration::from_secs(60))
        .expect("post-activate call after lost ack");
    let lost_ack_text = after_lost_ack.to_string();
    assert!(
        lost_ack_text.contains("\"idempotent\":true")
            || lost_ack_text.contains("\"idempotent\": true"),
        "lost ack must recover the committed receipt by request key: {lost_ack_text}"
    );
    assert!(
        lost_ack_text.contains("\"generation\":2") || lost_ack_text.contains("\"generation\": 2"),
        "A must publish generation 2 exactly once: {lost_ack_text}"
    );
    provider_a.release(tool_call(
        "act-2",
        "plugin_activate",
        json!({"approval_id": approval_a}),
    ));
    let after_replay_same_run = provider_a
        .wait_for_index(3, Duration::from_secs(60))
        .expect("post-replay call");
    let replay_same_run_text = after_replay_same_run.to_string();
    assert!(
        replay_same_run_text.contains("\"idempotent\":true")
            || replay_same_run_text.contains("\"idempotent\": true"),
        "same-run replay must return the original receipt: {replay_same_run_text}"
    );
    assert!(
        replay_same_run_text.contains("\"generation\":2")
            || replay_same_run_text.contains("\"generation\": 2"),
        "same-run replay must report generation 2: {replay_same_run_text}"
    );
    provider_a.release_final(stop_turn());
    let events_a = wait_run_terminal(&service, &run_a).await;
    assert!(
        events_a
            .iter()
            .any(|event| event["event"] == "run.completed"),
        "publishing run must complete after lost-ack recovery: {events_a:?}"
    );
    assert_eq!(m3_activation(&setup.config, &setup.db).1, 2);
    assert_eq!(m3_history_len(&setup.config, &setup.db), 2);
    let (status, _, raw) = http
        .request(
            "POST",
            &format!("/v1/runs/{run_b}/approvals/{approval_b}"),
            json!({"decision": "denied"}),
        )
        .await;
    assert_eq!(status, 200, "deny B: {raw}");
    let text_b = m3_finish_parked(&service, &provider_b, &run_b).await;
    assert!(
        text_b.contains("plugin_approval_denied"),
        "B must stay unpublished: {text_b}"
    );
    http.close().await;

    // Restart on the same durable store: the receipt is read by request key,
    // replay returns it without a new generation, and the same key with
    // different parameters is refused without moving the pointer.
    let (http2, service2) = m3_gateway(&setup, true).await;
    let receipt_key = format!("plugin-publish:{approval_a}");
    {
        let persistence = rustscript_agent::GatewayPersistence::open(&setup.config, &setup.db)
            .expect("reopen persistence");
        let control = rustscript_agent::plugins::PluginControlStore::new(&persistence);
        let receipt = control
            .publish_receipt(&receipt_key)
            .expect("receipt read")
            .expect("durable receipt survives restart");
        assert_eq!(receipt.receipt["generation"], 2);
        assert_eq!(
            receipt.receipt["graph_id"], binding_a["graph_id"],
            "receipt must bind the published candidate"
        );
        assert_eq!(receipt.approval_id, approval_a);
    }
    assert_eq!(m3_history_len(&setup.config, &setup.db), 2);

    let replay_provider = Arc::new(GatedProvider::new());
    service2.inject_provider_host(Arc::clone(&replay_provider) as Arc<dyn AgentProviderHost>);
    let replay_run = m3_create_run(&http2, &session_id, "replay the lost acknowledgement").await;
    replay_provider
        .wait_for_index(0, Duration::from_secs(60))
        .expect("replay call");
    replay_provider.release(tool_call(
        "act-replay",
        "plugin_activate",
        json!({"approval_id": approval_a}),
    ));
    let after_replay = replay_provider
        .wait_for_index(1, Duration::from_secs(60))
        .expect("replay result call");
    let replay_text = after_replay.to_string();
    assert!(
        replay_text.contains("plugin_approval_run_mismatch"),
        "a different run may not consume the published approval again: {replay_text}"
    );
    replay_provider.release_final(stop_turn());
    let replay_events = wait_run_terminal(&service2, &replay_run).await;
    assert!(
        replay_events
            .iter()
            .any(|event| event["event"] == "run.completed"),
        "replay run must complete: {replay_events:?}"
    );
    assert_eq!(
        m3_activation(&setup.config, &setup.db).1,
        2,
        "replay must not duplicate the generation"
    );
    assert_eq!(m3_history_len(&setup.config, &setup.db), 2);

    // Same request key, different parameters: refused, pointer untouched.
    {
        let persistence = rustscript_agent::GatewayPersistence::open(&setup.config, &setup.db)
            .expect("reopen persistence");
        let control = rustscript_agent::plugins::PluginControlStore::new(&persistence);
        let refs_b: Vec<rustscript_agent::plugins::PackageArtifactRef> = binding_b["packages"]
            .as_array()
            .expect("candidate B packages")
            .iter()
            .map(|item| rustscript_agent::plugins::PackageArtifactRef {
                package_id: item["package_id"].as_str().unwrap().to_string(),
                version: item["version"].as_str().unwrap().to_string(),
                kind: item["kind"].as_str().unwrap().to_string(),
                artifact_id: item["artifact_id"].as_str().unwrap().to_string(),
            })
            .collect();
        let refused = control.activate_with_receipt_for_space(
            binding_b["graph_id"].as_str().unwrap(),
            2,
            &refs_b,
            &receipt_key,
            "different-fingerprint",
            &approval_a,
            &json!({"generation": 3}),
            "owner-space",
        );
        assert!(
            refused.is_err(),
            "same key with different parameters must be refused"
        );
    }
    let (graph_id, generation) = m3_activation(&setup.config, &setup.db);
    assert_eq!(generation, 2);
    assert_eq!(graph_id, binding_a["graph_id"].as_str().unwrap());
    assert_eq!(m3_history_len(&setup.config, &setup.db), 2);
    http2.close().await;
}

async fn m3_parked_stage(
    http: &Http,
    service: &Arc<rustscript_agent::AgentService>,
    provider: &Arc<GatedProvider>,
    session_id: &str,
    stage_args: Value,
) -> (String, String) {
    service.inject_provider_host(Arc::clone(provider) as Arc<dyn AgentProviderHost>);
    let run_id = m3_create_run(http, session_id, "stage one candidate").await;
    provider
        .wait_for_index(0, Duration::from_secs(60))
        .expect("stage call");
    provider.release(tool_call("stage-1", "plugin_stage", stage_args));
    let after_stage = provider
        .wait_for_index(1, Duration::from_secs(60))
        .expect("post-stage call");
    let mut ids = m3_scan_approval_ids(&after_stage.to_string());
    ids.retain(|id| id.contains(&run_id));
    assert_eq!(ids.len(), 1, "one staged approval: {ids:?}");
    let approval_id = ids[0].clone();
    provider.release(tool_call(
        "act-1",
        "plugin_activate",
        json!({"approval_id": approval_id}),
    ));
    (run_id, approval_id)
}

async fn m3_finish_parked(
    service: &Arc<rustscript_agent::AgentService>,
    provider: &Arc<GatedProvider>,
    run_id: &str,
) -> String {
    let after = provider
        .wait_for_index(2, Duration::from_secs(60))
        .unwrap_or_else(|| {
            panic!(
                "post-activate call missing: requests={} events={:?}",
                provider.request_count(),
                service.run_events(run_id)
            )
        });
    let text = after.to_string();
    provider.release_final(stop_turn());
    let events = wait_run_terminal(service, run_id).await;
    assert!(
        events.iter().any(|event| event["event"] == "run.completed"),
        "scenario run must complete: {events:?}"
    );
    text
}

async fn m3_wait_settled_cancelled(service: &Arc<rustscript_agent::AgentService>, run_id: &str) {
    let started = std::time::Instant::now();
    loop {
        let events = service.run_events(run_id);
        if events.iter().any(|event| {
            event["event"] == "run.cancelled"
                || event["event"] == "run.completed"
                || event["event"] == "run.failed"
        }) {
            assert!(
                events.iter().any(|event| event["event"] == "run.cancelled"),
                "run must settle cancelled: {events:?}"
            );
            return;
        }
        assert!(
            started.elapsed() < Duration::from_secs(90),
            "run did not settle: {events:?}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test]
async fn staged_candidate_rejections_never_publish() {
    let setup = m3_setup("m3-rejections");
    let (http, service) = m3_gateway(&setup, true).await;
    m3_baseline(&setup, &http).await;
    let (base_graph, base_generation) = m3_activation(&setup.config, &setup.db);
    assert_eq!(base_generation, 1);
    m3_write_workspace_package(&setup.workspace);
    let session_id = m3_create_session(&http).await;

    // Denied: the retained candidate is held while pending, then released.
    let provider = Arc::new(GatedProvider::new());
    let (run_id, approval_id) =
        m3_parked_stage(&http, &service, &provider, &session_id, m3_stage_args(1)).await;
    let binding = service
        .staged_plugin_binding(&approval_id)
        .expect("staged binding");
    let graph_id = binding["graph_id"].as_str().unwrap().to_string();
    assert!(
        !m3_collects(&setup.config, &setup.db, &graph_id),
        "a pending candidate must not be collected"
    );
    let (status, _, raw) = http
        .request(
            "POST",
            &format!("/v1/runs/{run_id}/approvals/{approval_id}"),
            json!({"decision": "denied"}),
        )
        .await;
    assert_eq!(status, 200, "deny: {raw}");
    let text = m3_finish_parked(&service, &provider, &run_id).await;
    assert!(
        text.contains("plugin_approval_denied"),
        "denied activation must fail closed: {text}"
    );
    assert_eq!(m3_activation(&setup.config, &setup.db).1, 1);
    m3_assert_pointer_and_history(&setup, &base_graph, base_generation, 1);
    assert!(
        m3_collects(&setup.config, &setup.db, &graph_id),
        "the last reference release must allow collection"
    );

    // Cross-session reuse: session two cannot spend session one's candidate.
    let provider = Arc::new(GatedProvider::new());
    let (run_id, approval_id) =
        m3_parked_stage(&http, &service, &provider, &session_id, m3_stage_args(1)).await;
    let other_session = m3_create_session(&http).await;
    let cross_provider = ScriptedProvider::new();
    service.inject_provider_host(Arc::new(cross_provider.clone()));
    cross_provider.push_ok(tool_call(
        "act-cross",
        "plugin_activate",
        json!({"approval_id": approval_id}),
    ));
    cross_provider.push_ok(stop_turn());
    let cross_run = m3_create_run(&http, &other_session, "reuse foreign candidate").await;
    let cross_events = wait_run_terminal(&service, &cross_run).await;
    assert!(
        cross_events
            .iter()
            .any(|event| event["event"] == "run.completed"),
        "cross-session run must complete: {cross_events:?}"
    );
    let (status, messages, raw) = http
        .request(
            "GET",
            &format!("/api/sessions/{other_session}/messages"),
            json!({}),
        )
        .await;
    assert_eq!(status, 200, "{raw}");
    let cross_result = tool_result_text(&messages, "act-cross");
    assert!(
        cross_result.contains("plugin_approval_owner_mismatch")
            || raw.contains("plugin_approval_owner_mismatch"),
        "cross-session reuse must be refused: {cross_result} {raw}"
    );
    assert_eq!(m3_activation(&setup.config, &setup.db).1, 1);
    m3_assert_pointer_and_history(&setup, &base_graph, base_generation, 1);
    let (status, _, raw) = http
        .request(
            "POST",
            &format!("/v1/runs/{run_id}/approvals/{approval_id}"),
            json!({"decision": "denied"}),
        )
        .await;
    assert_eq!(status, 200, "deny cross-session source: {raw}");
    let text = m3_finish_parked(&service, &provider, &run_id).await;
    assert!(text.contains("plugin_approval_denied"), "{text}");
    assert_eq!(m3_activation(&setup.config, &setup.db).1, 1);
    m3_assert_pointer_and_history(&setup, &base_graph, base_generation, 1);

    // Tampered after staging: approval publishes nothing.
    let provider = Arc::new(GatedProvider::new());
    let (run_id, approval_id) =
        m3_parked_stage(&http, &service, &provider, &session_id, m3_stage_args(1)).await;
    std::fs::write(
        setup.workspace.join("wordcount_pkg/run.rss"),
        marked_length_source(),
    )
    .unwrap();
    let (status, _, raw) = http
        .request(
            "POST",
            &format!("/v1/runs/{run_id}/approvals/{approval_id}"),
            json!({"decision": "approved"}),
        )
        .await;
    assert_eq!(status, 200, "approve tampered: {raw}");
    let text = m3_finish_parked(&service, &provider, &run_id).await;
    assert!(
        text.contains("plugin_candidate_tampered"),
        "tampered candidate must be refused: {text}"
    );
    assert_eq!(m3_activation(&setup.config, &setup.db).1, 1);
    assert_eq!(m3_history_len(&setup.config, &setup.db), 1);
    m3_assert_pointer_and_history(&setup, &base_graph, base_generation, 1);
    std::fs::write(
        setup.workspace.join("wordcount_pkg/run.rss"),
        wordcount_source(),
    )
    .unwrap();

    // Expired: resolve answers 410 and activation fails closed.
    service.set_plugin_stage_ttl_ms(300);
    let provider = Arc::new(GatedProvider::new());
    let (run_id, approval_id) =
        m3_parked_stage(&http, &service, &provider, &session_id, m3_stage_args(1)).await;
    let expired_binding = service
        .staged_plugin_binding(&approval_id)
        .expect("expired staged binding");
    let expired_graph = expired_binding["graph_id"].as_str().unwrap().to_string();
    tokio::time::sleep(Duration::from_millis(800)).await;
    let (status, _, raw) = http
        .request(
            "POST",
            &format!("/v1/runs/{run_id}/approvals/{approval_id}"),
            json!({"decision": "approved"}),
        )
        .await;
    assert_eq!(status, 410, "expired approval must be refused: {raw}");
    let text = m3_finish_parked(&service, &provider, &run_id).await;
    assert!(
        text.contains("plugin_approval_expired"),
        "expired activation must fail closed: {text}"
    );
    assert_eq!(m3_activation(&setup.config, &setup.db).1, 1);
    assert_eq!(m3_history_len(&setup.config, &setup.db), 1);
    m3_assert_pointer_and_history(&setup, &base_graph, base_generation, 1);
    assert!(
        m3_collects(&setup.config, &setup.db, &expired_graph),
        "expiry must release the staged candidate so it can be collected"
    );
    service.set_plugin_stage_ttl_ms(900_000);

    // Cancelled run: stopping while activation waits publishes nothing and
    // the pending approval can no longer resolve.
    let provider = Arc::new(GatedProvider::new());
    let (run_id, approval_id) =
        m3_parked_stage(&http, &service, &provider, &session_id, m3_stage_args(1)).await;
    let cancelled_binding = service
        .staged_plugin_binding(&approval_id)
        .expect("cancelled staged binding");
    let cancelled_graph = cancelled_binding["graph_id"].as_str().unwrap().to_string();
    assert!(
        !m3_collects(&setup.config, &setup.db, &cancelled_graph),
        "a pending candidate must not be collected"
    );
    let (status, _, raw) = http
        .request("POST", &format!("/v1/runs/{run_id}/stop"), json!({}))
        .await;
    assert_eq!(status, 200, "stop: {raw}");
    m3_wait_settled_cancelled(&service, &run_id).await;
    assert!(
        service
            .resolve_pending_approval(&run_id, &approval_id, "approved", "http-bearer", None,)
            .is_err(),
        "a cancelled run approval must not resolve"
    );
    assert_eq!(m3_activation(&setup.config, &setup.db).1, 1);
    assert_eq!(m3_history_len(&setup.config, &setup.db), 1);
    m3_assert_pointer_and_history(&setup, &base_graph, base_generation, 1);
    assert!(
        m3_collects(&setup.config, &setup.db, &cancelled_graph),
        "the cancelled wait must release the staged candidate reference"
    );
    http.close().await;
}

#[tokio::test]
async fn two_concurrent_approvals_publish_only_the_first_candidate() {
    let setup = m3_setup("m3-concurrent");
    let (http, service) = m3_gateway(&setup, true).await;
    m3_baseline(&setup, &http).await;
    m3_write_workspace_package(&setup.workspace);
    m3_write_workspace_package_b(&setup.workspace);
    let session_id = m3_create_session(&http).await;

    let provider_a = Arc::new(GatedProvider::new());
    let (run_a, approval_a) =
        m3_parked_stage(&http, &service, &provider_a, &session_id, m3_stage_args(1)).await;
    let provider_b = Arc::new(GatedProvider::new());
    let (run_b, approval_b) = m3_parked_stage(
        &http,
        &service,
        &provider_b,
        &session_id,
        m3_stage_args_for("org.example.tools.wordcountb", "1.0.0"),
    )
    .await;
    let binding_a = service
        .staged_plugin_binding(&approval_a)
        .expect("binding A");
    let binding_b = service
        .staged_plugin_binding(&approval_b)
        .expect("binding B");
    assert_ne!(binding_a["graph_id"], binding_b["graph_id"]);

    let (status, _, raw) = http
        .request(
            "POST",
            &format!("/v1/runs/{run_a}/approvals/{approval_a}"),
            json!({"decision": "approved"}),
        )
        .await;
    assert_eq!(status, 200, "approve A: {raw}");
    let text_a = m3_finish_parked(&service, &provider_a, &run_a).await;
    assert!(
        text_a.contains("\"generation\":2") || text_a.contains("\"generation\": 2"),
        "A must publish generation 2: {text_a}"
    );

    let (status, _, raw) = http
        .request(
            "POST",
            &format!("/v1/runs/{run_b}/approvals/{approval_b}"),
            json!({"decision": "approved"}),
        )
        .await;
    assert_eq!(status, 200, "approve B: {raw}");
    let text_b = m3_finish_parked(&service, &provider_b, &run_b).await;
    assert!(
        text_b.contains("plugin_activation_conflict"),
        "B must lose the generation race without chasing: {text_b}"
    );

    let (graph_id, generation) = m3_activation(&setup.config, &setup.db);
    assert_eq!(generation, 2);
    assert_eq!(
        graph_id,
        binding_a["graph_id"].as_str().unwrap(),
        "only the first approved candidate may publish"
    );
    assert_eq!(m3_history_len(&setup.config, &setup.db), 2);
    http.close().await;
}
#[tokio::test]
async fn guardian_only_reviewer_cannot_approve_publication() {
    let mut setup = m3_setup("m3-guardian");
    setup.config.approvals.reviewer = Some("guardian".to_string());
    let (http, service) = m3_gateway(&setup, true).await;
    m3_baseline(&setup, &http).await;
    let (base_graph, _) = m3_activation(&setup.config, &setup.db);
    m3_write_workspace_package(&setup.workspace);
    let session_id = m3_create_session(&http).await;
    // A Guardian-sealed run has no manual approval path for plugin_stage,
    // so staging itself refuses before any capture, retention or approval
    // row exists: there is no stranded candidate and nothing can publish.
    let provider = Arc::new(GatedProvider::new());
    service.inject_provider_host(Arc::clone(&provider) as Arc<dyn AgentProviderHost>);
    let run_id = m3_create_run(&http, &session_id, "stage under guardian").await;
    provider
        .wait_for_index(0, Duration::from_secs(60))
        .expect("stage call");
    provider.release(tool_call("stage-1", "plugin_stage", m3_stage_args(1)));
    let after_stage = provider
        .wait_for_index(1, Duration::from_secs(60))
        .expect("post-stage call");
    let after_text = after_stage.to_string();
    assert!(
        after_text.contains("plugin_human_review_required"),
        "guardian staging must refuse before capture: {after_text}"
    );
    assert!(
        !after_text.contains("plugin-approval:"),
        "no approval may be created for a guardian-sealed run: {after_text}"
    );
    provider.release_final(stop_turn());
    let events = wait_run_terminal(&service, &run_id).await;
    assert!(
        events.iter().any(|event| event["event"] == "run.completed"),
        "guardian run must complete without publishing: {events:?}"
    );
    let (graph_id, generation) = m3_activation(&setup.config, &setup.db);
    assert_eq!(generation, 1);
    assert_eq!(
        graph_id, base_graph,
        "pointer must stay on the baseline graph"
    );
    assert_eq!(m3_history_len(&setup.config, &setup.db), 1);
    http.close().await;
}

#[tokio::test]
async fn same_session_wrong_run_cannot_consume_approval() {
    let setup = m3_setup("m3-wrong-run");
    let (http, service) = m3_gateway(&setup, true).await;
    m3_baseline(&setup, &http).await;
    let (base_graph, base_generation) = m3_activation(&setup.config, &setup.db);
    m3_write_workspace_package(&setup.workspace);
    let session_id = m3_create_session(&http).await;

    let provider = Arc::new(GatedProvider::new());
    let (run_id, approval_id) =
        m3_parked_stage(&http, &service, &provider, &session_id, m3_stage_args(1)).await;
    let binding = service
        .staged_plugin_binding(&approval_id)
        .expect("staged binding");
    let graph_id = binding["graph_id"].as_str().unwrap().to_string();
    let (row_before, retained_before) = {
        let persistence = rustscript_agent::GatewayPersistence::open(&setup.config, &setup.db)
            .expect("reopen persistence");
        let control = rustscript_agent::plugins::PluginControlStore::new(&persistence);
        (
            persistence
                .approval_get(&approval_id)
                .expect("approval row before"),
            control.retained(&graph_id).expect("retention before"),
        )
    };

    // A second run in the same session presents the first run's approval.
    // Session matches, run does not: refuse with zero writes, and do not
    // release the rightful run's staged reference.
    let wrong_provider = ScriptedProvider::new();
    service.inject_provider_host(Arc::new(wrong_provider.clone()));
    wrong_provider.push_ok(tool_call(
        "act-wrong-run",
        "plugin_activate",
        json!({"approval_id": approval_id}),
    ));
    wrong_provider.push_ok(stop_turn());
    let wrong_run = m3_create_run(&http, &session_id, "consume foreign run approval").await;
    let wrong_events = wait_run_terminal(&service, &wrong_run).await;
    assert!(
        wrong_events
            .iter()
            .any(|event| event["event"] == "run.completed"),
        "wrong-run attempt must complete as a refusal: {wrong_events:?}"
    );
    let (status, messages, raw) = http
        .request(
            "GET",
            &format!("/api/sessions/{session_id}/messages"),
            json!({}),
        )
        .await;
    assert_eq!(status, 200, "{raw}");
    let wrong_result = tool_result_text(&messages, "act-wrong-run");
    assert!(
        wrong_result.contains("plugin_approval_run_mismatch")
            || raw.contains("plugin_approval_run_mismatch"),
        "wrong run must be refused by run binding: {wrong_result} {raw}"
    );
    m3_assert_pointer_and_history(&setup, &base_graph, base_generation, 1);
    assert!(
        !m3_collects(&setup.config, &setup.db, &graph_id),
        "the wrong run must not release the staged candidate reference"
    );
    let (row_after, retained_after) = {
        let persistence = rustscript_agent::GatewayPersistence::open(&setup.config, &setup.db)
            .expect("reopen persistence");
        let control = rustscript_agent::plugins::PluginControlStore::new(&persistence);
        (
            persistence
                .approval_get(&approval_id)
                .expect("approval row after"),
            control.retained(&graph_id).expect("retention after"),
        )
    };
    assert_eq!(
        row_after["rows"][0][7], "pending",
        "the wrong run must not decide the approval row itself"
    );
    assert_eq!(
        row_after, row_before,
        "the wrong run must leave the approval row byte for byte unchanged"
    );
    assert_eq!(
        retained_after, retained_before,
        "the wrong run must leave the staged retention records unchanged"
    );

    // The owning run still publishes its exact approved candidate.
    let (status, _, raw) = http
        .request(
            "POST",
            &format!("/v1/runs/{run_id}/approvals/{approval_id}"),
            json!({"decision": "approved"}),
        )
        .await;
    assert_eq!(status, 200, "approve owning run: {raw}");
    let text = m3_finish_parked(&service, &provider, &run_id).await;
    assert!(
        text.contains("\"generation\":2") || text.contains("\"generation\": 2"),
        "owning run must publish generation 2: {text}"
    );
    let (pointer_graph, pointer_generation) = m3_activation(&setup.config, &setup.db);
    assert_eq!(pointer_generation, 2);
    assert_eq!(pointer_graph, graph_id);
    assert_eq!(m3_history_len(&setup.config, &setup.db), 2);
    http.close().await;
}

/// A stop accepted after human approval but before the publication gate is
/// taken must refuse with zero activation writes: the settled-reason read
/// inside the single gate hold is the linearization point shared by the
/// cancellation decision, the activation transaction and the tool result.
#[cfg(feature = "workspace-io-fault")]
#[tokio::test]
async fn stop_after_approval_before_activation_publishes_nothing() {
    let setup = m3_setup("m3-gate-stop");
    let (http, service) = m3_gateway(&setup, true).await;
    m3_baseline(&setup, &http).await;
    let (base_graph, base_generation) = m3_activation(&setup.config, &setup.db);
    m3_write_workspace_package(&setup.workspace);
    let session_id = m3_create_session(&http).await;

    let provider = Arc::new(GatedProvider::new());
    let (run_id, approval_id) =
        m3_parked_stage(&http, &service, &provider, &session_id, m3_stage_args(1)).await;
    let binding = service
        .staged_plugin_binding(&approval_id)
        .expect("staged binding");
    let graph_id = binding["graph_id"].as_str().unwrap().to_string();

    let fired = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let service_for_observer = Arc::clone(&service);
    let run_for_observer = run_id.clone();
    let fired_for_observer = Arc::clone(&fired);
    service.inject_commit_prepublish_observer_for_test(Arc::new(move || {
        if !fired_for_observer.swap(true, std::sync::atomic::Ordering::SeqCst) {
            let _ = service_for_observer.stop(&run_for_observer);
        }
    }));
    let (status, _, raw) = http
        .request(
            "POST",
            &format!("/v1/runs/{run_id}/approvals/{approval_id}"),
            json!({"decision": "approved"}),
        )
        .await;
    assert_eq!(status, 200, "approve before stop lands: {raw}");
    m3_wait_settled_cancelled(&service, &run_id).await;
    assert!(
        fired.load(std::sync::atomic::Ordering::SeqCst),
        "the pre-gate observer must fire before the gate is taken"
    );
    m3_assert_pointer_and_history(&setup, &base_graph, base_generation, 1);
    assert!(
        m3_collects(&setup.config, &setup.db, &graph_id),
        "the gate-cancelled publication must release the staged reference"
    );
    let (status, messages, raw) = http
        .request(
            "GET",
            &format!("/api/sessions/{session_id}/messages"),
            json!({}),
        )
        .await;
    assert_eq!(status, 200, "{raw}");
    let messages_text = messages.to_string();
    assert!(
        !messages_text.contains("\"generation\":2") && !messages_text.contains("\"generation\": 2"),
        "no successful publication result may be durable: {messages_text}"
    );
    http.close().await;
}

#[tokio::test]
async fn history_graph_survives_collect_and_remains_rollback_target() {
    let setup = m3_setup("m3-history-collect");
    let (http, _service) = m3_gateway(&setup, false).await;
    m3_baseline(&setup, &http).await;
    let (graph_a, generation_a) = m3_activation(&setup.config, &setup.db);
    assert_eq!(generation_a, 1);

    // Publish a replacement graph through the admin path (generation 2), so
    // graph A survives only as this history row's previous graph.
    let dir_b = setup.source.join("dev/wordcountb");
    write_package(
        &dir_b,
        "org.example.tools.wordcountb",
        "Count characters in another way",
        wordcount_source(),
        "[]",
    );
    let (status, _, raw) = http
        .request(
            "POST",
            "/v1/plugins/install",
            json!({"package": "dev/wordcountb", "deployment_space": "owner-space"}),
        )
        .await;
    assert_eq!(status, 200, "install B: {raw}");
    let (status, resolved_b, raw) = http
        .request(
            "POST",
            "/v1/plugin-graphs/resolve",
            json!({
                "roots": [
                    {"id": EMBEDDING_PACKAGE, "version": "1.0.0"},
                    {"id": "org.example.tools.wordcountb", "version": "1.0.0"}
                ],
                "tool_package": EMBEDDING_PACKAGE,
                "extensions": ["org.example.tools.wordcountb"],
                "deployment_space": "owner-space"
            }),
        )
        .await;
    assert_eq!(status, 200, "resolve B: {raw}");
    let graph_b = resolved_b["graph_id"].as_str().unwrap().to_string();
    let (status, _, raw) = http
        .request(
            "POST",
            &format!("/v1/plugin-graphs/{graph_b}/prepare"),
            json!({}),
        )
        .await;
    assert_eq!(status, 200, "prepare B: {raw}");
    let (status, _, raw) = http
        .request(
            "POST",
            "/v1/plugin-activations",
            json!({
                "graph_id": graph_b,
                "deployment_space": "owner-space",
                "expected_generation": generation_a
            }),
        )
        .await;
    assert_eq!(status, 200, "activate B: {raw}");
    let (pointer_graph, pointer_generation) = m3_activation(&setup.config, &setup.db);
    assert_eq!(pointer_graph, graph_b);
    assert_eq!(pointer_generation, 2);
    assert_eq!(m3_history_len(&setup.config, &setup.db), 2);

    // Explicit collection must not delete the graph the history still names
    // as its previous target, and its lock must stay loadable afterwards.
    assert!(
        !m3_collects(&setup.config, &setup.db, &graph_a),
        "a history-referenced graph must survive explicit collection"
    );
    {
        let persistence = rustscript_agent::GatewayPersistence::open(&setup.config, &setup.db)
            .expect("reopen persistence");
        let control = rustscript_agent::plugins::PluginControlStore::new(&persistence);
        assert!(
            control.load_lock(&graph_a).is_ok(),
            "the historical graph lock must remain loadable after collection"
        );
    }

    // Rollback to generation 1 must still work and advance past generation 2.
    let (status, _, raw) = http
        .request(
            "POST",
            &format!("/v1/plugin-activations/owner-space.{generation_a}/rollback"),
            json!({}),
        )
        .await;
    assert_eq!(status, 200, "rollback to history target: {raw}");
    let (pointer_graph, pointer_generation) = m3_activation(&setup.config, &setup.db);
    assert_eq!(pointer_graph, graph_a, "rollback must restore graph A");
    assert_eq!(pointer_generation, 3);
    assert_eq!(m3_history_len(&setup.config, &setup.db), 3);
    http.close().await;
}

#[tokio::test]
async fn pending_stage_approval_survives_restart_eviction_and_publishes() {
    let setup = m3_setup("m3-restart-pending");
    let (http, service) = m3_gateway(&setup, true).await;
    m3_baseline(&setup, &http).await;
    m3_write_workspace_package(&setup.workspace);
    let session_id = m3_create_session(&http).await;

    let provider = Arc::new(GatedProvider::new());
    let (run_id, approval_id) =
        m3_parked_stage(&http, &service, &provider, &session_id, m3_stage_args(1)).await;
    let binding = service
        .staged_plugin_binding(&approval_id)
        .expect("staged binding");
    let graph_id = binding["graph_id"].as_str().unwrap().to_string();

    // Simulate the restart loss of the in-memory structures the approval
    // paths used to depend on: the cached context and the preview map. The
    // durable run row, persisted context and approval binding remain, and
    // the live worker handle stays registered. This eviction is not a real
    // process restart: load recovery terminates active runs as
    // `gateway_restart` and does not restore a live handle, so a pending
    // stage cannot continue in a brand-new process on the same run-id.
    service.evict_cached_run_context(&run_id);
    service.evict_pending_approval_previews_for_test(&run_id);

    // Listing rebuilds the preview from the durable binding alone.
    let (status, pending, raw) = http
        .request("GET", &format!("/v1/runs/{run_id}/approvals"), json!({}))
        .await;
    assert_eq!(status, 200, "list after restart eviction: {raw}");
    let approvals = pending["approvals"].as_array().expect("approvals array");
    let rebuilt = approvals
        .iter()
        .find(|item| item["approval_id"] == approval_id)
        .unwrap_or_else(|| panic!("rebuilt approval must be listed: {pending}"));
    let preview = rebuilt["preview"].as_str().unwrap_or_default();
    assert!(
        preview.contains("plugin_stage")
            && preview.contains(WORDCOUNT_ID)
            && preview.contains("target generation 2"),
        "rebuilt preview must describe the durable candidate: {preview}"
    );

    // Approval also succeeds without the in-memory preview, and the parked
    // activation publishes exactly the staged candidate.
    let (status, _, raw) = http
        .request(
            "POST",
            &format!("/v1/runs/{run_id}/approvals/{approval_id}"),
            json!({"decision": "approved"}),
        )
        .await;
    assert_eq!(status, 200, "approve after restart eviction: {raw}");
    let text = m3_finish_parked(&service, &provider, &run_id).await;
    assert!(
        text.contains("\"generation\":2") || text.contains("\"generation\": 2"),
        "restart-surviving approval must publish generation 2: {text}"
    );
    let (pointer_graph, pointer_generation) = m3_activation(&setup.config, &setup.db);
    assert_eq!(pointer_generation, 2);
    assert_eq!(pointer_graph, graph_id);
    assert_eq!(m3_history_len(&setup.config, &setup.db), 2);
    http.close().await;
}

/// Direct no-handle case: with the live handle, the cached context and the
/// in-memory preview all evicted, listing and approval must fall back to
/// the durable run record and persisted context and rebuild the preview at
/// publish strength. The parked worker publishes the approved candidate,
/// but its next provider turn cannot refresh without a registered live
/// handle (`plugin_graph_pin_required`): mid-flight handle loss is restored
/// by a respawned worker re-registering the handle, not by the approval
/// paths, so the run settles failed after publication instead of making a
/// further provider call.
#[tokio::test]
async fn pending_stage_lists_and_resolves_without_live_handle() {
    let setup = m3_setup("m3-no-handle");
    let (http, service) = m3_gateway(&setup, true).await;
    m3_baseline(&setup, &http).await;
    m3_write_workspace_package(&setup.workspace);
    let session_id = m3_create_session(&http).await;

    let provider = Arc::new(GatedProvider::new());
    let (run_id, approval_id) =
        m3_parked_stage(&http, &service, &provider, &session_id, m3_stage_args(1)).await;
    let binding = service
        .staged_plugin_binding(&approval_id)
        .expect("staged binding");
    let graph_id = binding["graph_id"].as_str().unwrap().to_string();

    service.evict_run_handle(&run_id);
    service.evict_cached_run_context(&run_id);
    service.evict_pending_approval_previews_for_test(&run_id);
    assert!(
        service.handle(&run_id).is_none(),
        "the live handle must be gone for the durable branch"
    );

    let approvals = service
        .pending_approvals(&run_id, Some(&session_id))
        .expect("durable listing without a live handle");
    let rebuilt = approvals
        .iter()
        .find(|item| item["approval_id"] == approval_id)
        .unwrap_or_else(|| panic!("approval must be listed without a handle: {approvals:?}"));
    let preview = rebuilt["preview"].as_str().unwrap_or_default();
    assert!(
        preview.contains("plugin_stage")
            && preview.contains(WORDCOUNT_ID)
            && preview.contains("target generation 2"),
        "rebuilt preview must describe the durable candidate: {preview}"
    );

    service
        .resolve_pending_approval(
            &run_id,
            &approval_id,
            "approved",
            "http-bearer",
            Some(&session_id),
        )
        .expect("durable resolve without a live handle");
    let persistence = rustscript_agent::GatewayPersistence::open(&setup.config, &setup.db)
        .expect("reopen persistence");
    let row = persistence
        .approval_get(&approval_id)
        .expect("approval row after durable resolve");
    assert_eq!(
        row["rows"][0][7], "approved",
        "the durable resolve must decide the row exactly once"
    );

    // The parked worker publishes the durable-branch approval even though
    // no further provider turn can refresh without the live handle.
    let publish_deadline = std::time::Instant::now() + Duration::from_secs(60);
    loop {
        let (pointer_graph, pointer_generation) = m3_activation(&setup.config, &setup.db);
        if pointer_generation == 2 {
            assert_eq!(pointer_graph, graph_id);
            break;
        }
        assert!(
            std::time::Instant::now() < publish_deadline,
            "handle-less approval must publish generation 2"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let events = wait_run_terminal(&service, &run_id).await;
    assert!(
        events.iter().any(|event| event["event"] == "run.failed"),
        "without a live handle the next turn refresh must fail the run: {events:?}"
    );
    assert_eq!(m3_history_len(&setup.config, &setup.db), 2);
    http.close().await;
}

/// Test fixture SQL on the test-owned database through the same SQLite host
/// used by storage.rss. Only used to tamper a staged binding in place.
#[cfg(feature = "workspace-io-fault")]
fn m3_fixture_sql(root: &Path, sql: &str) {
    use rustscript_agent::runtime::{AgentConfig, AgentRunner};
    let source = format!(
        r#"
use sqlite;
pub fn run(input: int) -> bool {{
    let opts: SqliteOpenOptions = {{ path: Some("gateway.sqlite"), mode: Some("read_write") }};
    let db = sqlite::open(opts);
    sqlite::execute(&db, {}, []);
    sqlite::close(db);
    true
}}
"#,
        serde_json::to_string(sql).expect("quote fixture SQL")
    );
    let runner = AgentRunner::from_source(&source, AgentConfig::default().with_sqlite_root(root))
        .expect("fixture SQL compiles");
    runner
        .run_with_context(rustscript_vm::Value::Int(0))
        .expect("fixture SQL succeeds");
}

#[cfg(feature = "workspace-io-fault")]
fn m3_set_binding_json(root: &Path, approval_id: &str, binding_json: &str) {
    let escaped = binding_json.replace('\'', "''");
    m3_fixture_sql(
        root,
        &format!("UPDATE approvals SET arguments_json = '{escaped}' WHERE id = '{approval_id}'"),
    );
}

/// After the in-memory preview is evicted, a rebuilt preview must refuse a
/// binding with a required field missing, a tampered schema diff, and
/// workspace bytes that no longer match the installed artifact. The
/// refusal happens before any approval decision is written; restoring the
/// exact binding and bytes makes the same approval publishable again.
#[cfg(feature = "workspace-io-fault")]
#[tokio::test]
async fn rebuilt_preview_refuses_tampered_binding_and_workspace_bytes() {
    let setup = m3_setup("m3-preview-tamper");
    let (http, service) = m3_gateway(&setup, true).await;
    m3_baseline(&setup, &http).await;
    m3_write_workspace_package(&setup.workspace);
    let session_id = m3_create_session(&http).await;

    let provider = Arc::new(GatedProvider::new());
    let (run_id, approval_id) =
        m3_parked_stage(&http, &service, &provider, &session_id, m3_stage_args(1)).await;
    let binding = service
        .staged_plugin_binding(&approval_id)
        .expect("staged binding");
    let graph_id = binding["graph_id"].as_str().unwrap().to_string();
    let original_json = {
        let persistence = rustscript_agent::GatewayPersistence::open(&setup.config, &setup.db)
            .expect("reopen persistence");
        let row = persistence
            .approval_get(&approval_id)
            .expect("approval row");
        row["rows"][0][5]
            .as_str()
            .expect("binding text")
            .to_string()
    };

    service.evict_pending_approval_previews_for_test(&run_id);
    let listed = service
        .pending_approvals(&run_id, Some(&session_id))
        .expect("untampered rebuilt listing");
    assert!(
        listed.iter().any(|item| item["approval_id"] == approval_id),
        "untampered approval must be listed: {listed:?}"
    );

    let assert_refused = |label: &str| {
        let listed = service.pending_approvals(&run_id, Some(&session_id));
        assert_eq!(
            listed.err(),
            Some("approval_preview_unavailable"),
            "{label}: listing must refuse the rebuilt preview"
        );
        let resolved = service.resolve_pending_approval(
            &run_id,
            &approval_id,
            "approved",
            "http-bearer",
            Some(&session_id),
        );
        assert_eq!(
            resolved.err(),
            Some("approval_preview_unavailable"),
            "{label}: approval must refuse before any decision write"
        );
        let persistence = rustscript_agent::GatewayPersistence::open(&setup.config, &setup.db)
            .expect("reopen persistence");
        let row = persistence
            .approval_get(&approval_id)
            .expect("approval row after refusal");
        assert_eq!(
            row["rows"][0][7], "pending",
            "{label}: a refused preview must leave the row pending"
        );
    };

    // Required field missing: no inferred target generation.
    let mut missing = binding.clone();
    missing
        .as_object_mut()
        .expect("binding object")
        .remove("target_generation");
    m3_set_binding_json(
        &setup.root,
        &approval_id,
        &serde_json::to_string(&missing).expect("missing-field binding"),
    );
    assert_refused("missing target_generation");
    m3_set_binding_json(&setup.root, &approval_id, &original_json);

    // Tampered schema diff: recomputation disagrees with the binding.
    let mut diff_tampered = binding.clone();
    diff_tampered["schema_diff"]["added_tools"] = json!(["bogus_tool"]);
    m3_set_binding_json(
        &setup.root,
        &approval_id,
        &serde_json::to_string(&diff_tampered).expect("diff-tampered binding"),
    );
    assert_refused("tampered schema_diff");
    m3_set_binding_json(&setup.root, &approval_id, &original_json);

    // Workspace bytes no longer match the installed artifact.
    std::fs::write(
        setup.workspace.join("wordcount_pkg/run.rss"),
        marked_length_source(),
    )
    .unwrap();
    assert_refused("tampered workspace bytes");
    std::fs::write(
        setup.workspace.join("wordcount_pkg/run.rss"),
        wordcount_source(),
    )
    .unwrap();

    // Restored exactly: the rebuilt preview lists and publishes again.
    let listed = service
        .pending_approvals(&run_id, Some(&session_id))
        .expect("restored rebuilt listing");
    assert!(
        listed.iter().any(|item| item["approval_id"] == approval_id),
        "restored approval must be listed again: {listed:?}"
    );
    let (status, _, raw) = http
        .request(
            "POST",
            &format!("/v1/runs/{run_id}/approvals/{approval_id}"),
            json!({"decision": "approved"}),
        )
        .await;
    assert_eq!(status, 200, "approve restored candidate: {raw}");
    let text = m3_finish_parked(&service, &provider, &run_id).await;
    assert!(
        text.contains("\"generation\":2") || text.contains("\"generation\": 2"),
        "restored candidate must publish generation 2: {text}"
    );
    let (pointer_graph, pointer_generation) = m3_activation(&setup.config, &setup.db);
    assert_eq!(pointer_generation, 2);
    assert_eq!(pointer_graph, graph_id);
    http.close().await;
}

// ---------------------------------------------------------------------------
// M4: disable, rollback, revocation and historical recovery.

const M4_WORDCOUNT_B_ID: &str = "org.example.tools.wordcountb";
const M4_WORDCOUNT_B_DESCRIPTION: &str = "Count characters in another way";
const M4_WORDCOUNT_V2_DESCRIPTION: &str = "Count characters in a marked way";

fn m4_write_package(
    dir: &Path,
    id: &str,
    version: &str,
    tool_name: &str,
    description: &str,
    source: &str,
) {
    std::fs::create_dir_all(dir).unwrap();
    let manifest = format!(
        "format: rustscript.plugin/v1\n\
id: {id}\n\
version: {version}\n\
kind: tool\n\
runtime: \">=0.1.0, <0.2.0\"\n\
contract: agent.tool/v1\n\
host_abi: agent.cap/v1\n\
entry:\n  \
path: run.rss\n  \
export: run\n\
dependencies: []\n\
capabilities: []\n\
effects:\n  \
contract: agent.effects/v1\n  \
entries:\n    \
run:\n      \
direct: []\n      \
delegated: []\n"
    );
    std::fs::write(dir.join("manifest.yaml"), manifest).unwrap();
    std::fs::write(dir.join("run.rss"), source).unwrap();
    std::fs::write(
        dir.join("tool.yaml"),
        format!(
            "name: {tool_name}\ndescription: {description}\nparameters:\n  type: object\n  additionalProperties: false\n  properties:\n    text:\n      type: string\n  required:\n    - text\n"
        ),
    )
    .unwrap();
}

/// Installs each `(relative package, package id, version)`, resolves one
/// tool-extensions graph over them in the given order, prepares it through
/// the admin endpoint and activates it at `expected_generation`.
async fn m4_publish_graph(
    http: &Http,
    expected_generation: u64,
    packages: &[(&str, &str, &str)],
) -> (String, u64, Vec<String>) {
    let mut artifacts = Vec::new();
    let mut roots = vec![json!({"id": EMBEDDING_PACKAGE, "version": "1.0.0"})];
    let mut extensions = Vec::new();
    for (relative, package_id, version) in packages {
        let (status, installed, raw) = http
            .request(
                "POST",
                "/v1/plugins/install",
                json!({"package": relative, "deployment_space": "owner-space"}),
            )
            .await;
        assert_eq!(status, 200, "install {package_id}: {raw}");
        assert_eq!(installed["package_id"], *package_id);
        artifacts.push(installed["artifact_id"].as_str().unwrap().to_string());
        roots.push(json!({"id": package_id, "version": version}));
        extensions.push(json!(package_id));
    }
    let (status, resolved, raw) = http
        .request(
            "POST",
            "/v1/plugin-graphs/resolve",
            json!({
                "roots": roots,
                "tool_package": EMBEDDING_PACKAGE,
                "extensions": extensions,
                "deployment_space": "owner-space"
            }),
        )
        .await;
    assert_eq!(status, 200, "resolve extension graph: {raw}");
    let graph_id = resolved["graph_id"].as_str().unwrap().to_string();
    let (status, _, raw) = http
        .request(
            "POST",
            &format!("/v1/plugin-graphs/{graph_id}/prepare"),
            json!({}),
        )
        .await;
    assert_eq!(status, 200, "prepare extension graph: {raw}");
    let (status, activated, raw) = http
        .request(
            "POST",
            "/v1/plugin-activations",
            json!({
                "graph_id": graph_id,
                "deployment_space": "owner-space",
                "expected_generation": expected_generation
            }),
        )
        .await;
    assert_eq!(status, 200, "activate extension graph: {raw}");
    let generation = activated["generation"].as_u64().unwrap();
    assert_eq!(generation, expected_generation + 1);
    (graph_id, generation, artifacts)
}

fn m4_history(
    config: &AgentGatewayConfig,
    db: &Path,
) -> Vec<rustscript_agent::plugins::ActivationHistoryEntry> {
    let persistence =
        rustscript_agent::GatewayPersistence::open(config, db).expect("reopen persistence");
    rustscript_agent::plugins::PluginControlStore::new(&persistence)
        .activation_history_for_space("owner-space")
        .expect("activation history")
}

fn m4_has_pair(text: &str, key: &str, value: u64) -> bool {
    text.contains(&format!("\"{key}\":{value}")) || text.contains(&format!("\"{key}\": {value}"))
}

fn m4_tool_names(request: &Value) -> Vec<String> {
    m3_tool_names(request)
}

async fn m4_scripted_run(
    http: &Http,
    service: &Arc<rustscript_agent::AgentService>,
    session_id: &str,
    input: &str,
    calls: Vec<Value>,
) -> Vec<Value> {
    let provider = ScriptedProvider::new();
    service.inject_provider_host(Arc::new(provider.clone()));
    for call in calls {
        provider.push_ok(call);
    }
    provider.push_ok(stop_turn());
    let run_id = m3_create_run(http, session_id, input).await;
    let events = wait_run_terminal(service, &run_id).await;
    assert!(
        events.iter().any(|event| event["event"] == "run.completed"),
        "scripted run must complete: {events:?}"
    );
    provider.requests()
}

async fn m4_session_messages(http: &Http, session_id: &str) -> Value {
    let (status, messages, raw) = http
        .request(
            "GET",
            &format!("/api/sessions/{session_id}/messages"),
            json!({}),
        )
        .await;
    assert_eq!(status, 200, "{raw}");
    messages
}

/// Parks one publishing evolution tool call (`plugin_disable` /
/// `plugin_rollback`) on its human approval and returns the approval id.
/// The tool stages internally, so the approval appears in the run listing
/// while the call is still in flight.
#[allow(clippy::too_many_arguments)]
async fn m4_park_publish_tool(
    http: &Http,
    service: &Arc<rustscript_agent::AgentService>,
    provider: &Arc<GatedProvider>,
    session_id: &str,
    input: &str,
    call_id: &str,
    tool_name: &str,
    arguments: Value,
) -> (String, String) {
    service.inject_provider_host(Arc::clone(provider) as Arc<dyn AgentProviderHost>);
    let run_id = m3_create_run(http, session_id, input).await;
    provider
        .wait_for_index(0, Duration::from_secs(60))
        .expect("initial provider call");
    provider.release(tool_call(call_id, tool_name, arguments));
    let approval_id = format!("plugin-approval:{run_id}:{call_id}");
    let started = std::time::Instant::now();
    loop {
        if started.elapsed() > Duration::from_secs(60) {
            panic!(
                "approval {approval_id} never listed for {tool_name}: events={:?} requests={}",
                service.run_events(&run_id),
                provider.request_count()
            );
        }
        let (status, pending, _) = http
            .request("GET", &format!("/v1/runs/{run_id}/approvals"), json!({}))
            .await;
        if status == 200 {
            let approvals = pending["approvals"].as_array().cloned().unwrap_or_default();
            if let Some(item) = approvals
                .iter()
                .find(|item| item["approval_id"] == approval_id)
            {
                let preview = item["preview"].as_str().unwrap_or_default();
                assert!(
                    preview.contains(tool_name),
                    "preview must name the publishing tool: {preview}"
                );
                return (run_id, approval_id);
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn m4_approve(http: &Http, run_id: &str, approval_id: &str) -> (u16, Value, String) {
    http.request(
        "POST",
        &format!("/v1/runs/{run_id}/approvals/{approval_id}"),
        json!({"decision": "approved"}),
    )
    .await
}

/// One full publishing tool call: park on approval, approve it, and return
/// the provider request that carries the publication receipt.
#[allow(clippy::too_many_arguments)]
async fn m4_publish_tool_call(
    http: &Http,
    service: &Arc<rustscript_agent::AgentService>,
    provider: &Arc<GatedProvider>,
    session_id: &str,
    input: &str,
    call_id: &str,
    tool_name: &str,
    arguments: Value,
) -> (String, String, Value) {
    let (run_id, approval_id) = m4_park_publish_tool(
        http, service, provider, session_id, input, call_id, tool_name, arguments,
    )
    .await;
    let (status, _, raw) = m4_approve(http, &run_id, &approval_id).await;
    assert_eq!(status, 200, "approve {tool_name}: {raw}");
    let after = provider
        .wait_for_index(1, Duration::from_secs(60))
        .expect("post-publication provider call");
    (run_id, approval_id, after)
}

#[tokio::test]
async fn rollback_restores_schema_and_result_without_rewriting_history() {
    let setup = m3_setup("m4-rollback-main");
    let (http, service) = m3_gateway(&setup, true).await;
    m4_write_package(
        &setup.source.join("dev/wordcount"),
        WORDCOUNT_ID,
        "1.0.0",
        "wordcount",
        WORDCOUNT_DESCRIPTION,
        wordcount_source(),
    );
    m4_write_package(
        &setup.source.join("dev/wordcount2"),
        WORDCOUNT_ID,
        "2.0.0",
        "wordcount",
        M4_WORDCOUNT_V2_DESCRIPTION,
        marked_length_source(),
    );
    m4_write_package(
        &setup.source.join("dev/wordcountb"),
        M4_WORDCOUNT_B_ID,
        "1.0.0",
        "wordcountb",
        M4_WORDCOUNT_B_DESCRIPTION,
        wordcount_source(),
    );

    // Publish A: wordcount v1 only.
    let (graph_a, generation_a, _) =
        m4_publish_graph(&http, 0, &[("dev/wordcount", WORDCOUNT_ID, "1.0.0")]).await;
    assert_eq!(generation_a, 1);
    let session_id = m3_create_session(&http).await;
    let requests_a = m4_scripted_run(
        &http,
        &service,
        &session_id,
        "count on A",
        vec![tool_call("wc-a", "wordcount", json!({"text": "abc def"}))],
    )
    .await;
    let schema_a = tool_by_name(&requests_a[0], "wordcount").clone();
    assert_eq!(schema_a["description"], WORDCOUNT_DESCRIPTION);
    assert!(
        m4_tool_names(&requests_a[0])
            .iter()
            .any(|name| name == "write_file"),
        "builtin dispatcher must sit beside the extension on A"
    );
    let messages = m4_session_messages(&http, &session_id).await;
    let result_a = tool_result_text(&messages, "wc-a");
    assert!(m4_has_pair(&result_a, "length", 7), "A output: {result_a}");

    // Publish B: upgraded wordcount plus the second pure tool wordcountb.
    let (graph_b, generation_b, _) = m4_publish_graph(
        &http,
        generation_a,
        &[
            ("dev/wordcount2", WORDCOUNT_ID, "2.0.0"),
            ("dev/wordcountb", M4_WORDCOUNT_B_ID, "1.0.0"),
        ],
    )
    .await;
    assert_eq!(generation_b, 2);
    assert_ne!(graph_b, graph_a);
    let requests_b = m4_scripted_run(
        &http,
        &service,
        &session_id,
        "count on B",
        vec![tool_call("wc-b", "wordcount", json!({"text": "abc def"}))],
    )
    .await;
    let schema_b = tool_by_name(&requests_b[0], "wordcount").clone();
    assert_eq!(schema_b["description"], M4_WORDCOUNT_V2_DESCRIPTION);
    assert_ne!(schema_b, schema_a, "B wordcount schema must differ from A");
    assert!(
        m4_tool_names(&requests_b[0])
            .iter()
            .any(|name| name == "wordcountb"),
        "B must advertise the second tool"
    );
    let messages = m4_session_messages(&http, &session_id).await;
    let result_b = tool_result_text(&messages, "wc-b");
    assert!(m4_has_pair(&result_b, "length", 2), "B output: {result_b}");
    assert!(!m4_has_pair(&result_b, "length", 7), "B output: {result_b}");

    // Park a run on B: admitted and pinned to graph B before any rollback.
    let parked_provider = Arc::new(GatedProvider::new());
    service.inject_provider_host(Arc::clone(&parked_provider) as Arc<dyn AgentProviderHost>);
    let run_on_b = m3_create_run(&http, &session_id, "parked on B").await;
    let parked_first = parked_provider
        .wait_for_index(0, Duration::from_secs(60))
        .expect("parked B provider call");
    assert_eq!(
        tool_by_name(&parked_first, "wordcount")["description"],
        M4_WORDCOUNT_V2_DESCRIPTION
    );
    let pin_on_b = run_pin(&setup.config, &setup.db, &run_on_b);
    assert_eq!(pin_on_b["graph_id"], graph_b, "parked run pin: {pin_on_b}");

    // Roll the agent back to A in the same session, through human approval.
    let rollback_provider = Arc::new(GatedProvider::new());
    let (run_rb, approval_rb, after_rb) = m4_publish_tool_call(
        &http,
        &service,
        &rollback_provider,
        &session_id,
        "roll back to A",
        "rb-a",
        "plugin_rollback",
        json!({"activation_id": format!("owner-space.{generation_a}")}),
    )
    .await;
    let after_rb_text = after_rb.to_string();
    assert!(
        m4_has_pair(&after_rb_text, "generation", 3),
        "rollback must publish generation 3: {after_rb_text}"
    );
    assert!(
        after_rb_text.contains(&graph_a),
        "rollback receipt must bind graph A: {after_rb_text}"
    );
    // The rollback run itself keeps its admission pin, so its next provider
    // request still carries B's tools; the rolled-back schema is verified on
    // fresh runs below.
    assert_eq!(
        m3_activation(&setup.config, &setup.db),
        (graph_a.clone(), 3)
    );
    assert_eq!(m4_history(&setup.config, &setup.db).len(), 3);

    // Replaying the consumed approval in its owning run returns the original
    // receipt without another generation.
    rollback_provider.release(tool_call(
        "rb-replay",
        "plugin_activate",
        json!({"approval_id": approval_rb}),
    ));
    let after_replay = rollback_provider
        .wait_for_index(2, Duration::from_secs(60))
        .expect("post-replay provider call");
    let replay_text = after_replay.to_string();
    assert!(
        replay_text.contains("\"idempotent\":true") || replay_text.contains("\"idempotent\": true"),
        "same-run replay must return the original receipt: {replay_text}"
    );
    assert!(
        m4_has_pair(&replay_text, "generation", 3),
        "replay must report generation 3: {replay_text}"
    );
    assert_eq!(
        m3_activation(&setup.config, &setup.db),
        (graph_a.clone(), 3),
        "replay must not publish a second rollback generation"
    );
    assert_eq!(m4_history(&setup.config, &setup.db).len(), 3);
    rollback_provider.release_final(stop_turn());
    let events_rb = wait_run_terminal(&service, &run_rb).await;
    assert!(
        events_rb
            .iter()
            .any(|event| event["event"] == "run.completed"),
        "rollback run must complete: {events_rb:?}"
    );

    // The parked B run keeps its original pin and B behaviour: the rollback
    // publishes a new generation, it does not rewrite the in-flight run.
    parked_provider.release(tool_call(
        "wc-parked-b",
        "wordcount",
        json!({"text": "abc def"}),
    ));
    let parked_after = parked_provider
        .wait_for_index(1, Duration::from_secs(60))
        .expect("parked B follow-up call");
    assert_eq!(
        tool_by_name(&parked_after, "wordcount")["description"],
        M4_WORDCOUNT_V2_DESCRIPTION,
        "parked B run must keep B schemas call by call"
    );
    let parked_text = parked_after.to_string();
    assert!(
        m4_has_pair(&parked_text, "length", 2),
        "parked B run must still execute B: {parked_text}"
    );
    parked_provider.release_final(stop_turn());
    let events_on_b = wait_run_terminal(&service, &run_on_b).await;
    assert!(
        events_on_b
            .iter()
            .any(|event| event["event"] == "run.completed"),
        "parked B run must complete on its pin: {events_on_b:?}"
    );
    let pin_on_b_after = run_pin(&setup.config, &setup.db, &run_on_b);
    assert_eq!(pin_on_b_after["graph_id"], graph_b);
    assert_eq!(
        pin_on_b_after, pin_on_b,
        "rollback must not rewrite the B pin"
    );

    // A fresh run after the rollback executes A's program again.
    let requests_after = m4_scripted_run(
        &http,
        &service,
        &session_id,
        "count after rollback",
        vec![tool_call(
            "wc-after",
            "wordcount",
            json!({"text": "abc def"}),
        )],
    )
    .await;
    assert_eq!(tool_by_name(&requests_after[0], "wordcount"), &schema_a);
    assert!(
        !m4_tool_names(&requests_after[0])
            .iter()
            .any(|name| name == "wordcountb")
    );
    let messages = m4_session_messages(&http, &session_id).await;
    let result_after = tool_result_text(&messages, "wc-after");
    assert!(
        m4_has_pair(&result_after, "length", 7),
        "rolled-back output must be A's again: {result_after}"
    );
    // History was not rewritten: the parked B result and the earlier B
    // result still read back exactly as B produced them.
    let result_parked_b = tool_result_text(&messages, "wc-parked-b");
    assert!(
        m4_has_pair(&result_parked_b, "length", 2),
        "{result_parked_b}"
    );
    let result_b_again = tool_result_text(&messages, "wc-b");
    assert_eq!(result_b_again, result_b);

    // Roll back to the built-in baseline (generation 0): the candidate is
    // the first pure builtin graph, and the management tools keep working.
    let baseline_provider = Arc::new(GatedProvider::new());
    let (run_base, _approval_base, after_base) = m4_publish_tool_call(
        &http,
        &service,
        &baseline_provider,
        &session_id,
        "roll back to builtin baseline",
        "rb-base",
        "plugin_rollback",
        json!({"activation_id": "owner-space.0"}),
    )
    .await;
    let after_base_text = after_base.to_string();
    assert!(
        m4_has_pair(&after_base_text, "generation", 4),
        "baseline rollback must publish generation 4: {after_base_text}"
    );
    baseline_provider.release_final(stop_turn());
    let events_base = wait_run_terminal(&service, &run_base).await;
    assert!(
        events_base
            .iter()
            .any(|event| event["event"] == "run.completed"),
        "baseline rollback run must complete: {events_base:?}"
    );
    let (baseline_graph, baseline_generation) = m3_activation(&setup.config, &setup.db);
    assert_eq!(baseline_generation, 4);
    assert_ne!(baseline_graph, graph_a);
    assert_ne!(baseline_graph, graph_b);
    let history = m4_history(&setup.config, &setup.db);
    assert_eq!(history.len(), 4, "history rows: {history:?}");
    assert_eq!(
        history[2].graph_id, graph_a,
        "generation 3 is the rollback to A"
    );
    assert_eq!(history[3].graph_id, baseline_graph);

    // Management tools still run on the baseline graph, and a fresh run on
    // the baseline advertises neither extension beside the builtin tools.
    let baseline_requests = m4_scripted_run(
        &http,
        &service,
        &session_id,
        "status on baseline",
        vec![tool_call("st-base", "plugin_status", json!({}))],
    )
    .await;
    let names_base = m4_tool_names(&baseline_requests[0]);
    assert!(
        !names_base.iter().any(|name| name == "wordcount"),
        "baseline must not advertise wordcount: {names_base:?}"
    );
    assert!(
        !names_base.iter().any(|name| name == "wordcountb"),
        "baseline must not advertise wordcountb: {names_base:?}"
    );
    assert!(
        names_base.iter().any(|name| name == "write_file"),
        "builtin dispatcher tools must remain on the baseline"
    );
    assert!(
        names_base.iter().any(|name| name == "plugin_status"),
        "management tools must remain advertised on the baseline"
    );
    let messages = m4_session_messages(&http, &session_id).await;
    let status_result = tool_result_text(&messages, "st-base");
    assert!(
        m4_has_pair(&status_result, "generation", 4),
        "status must report the baseline generation: {status_result}"
    );
    http.close().await;
}

#[tokio::test]
async fn disable_preserves_other_extensions() {
    let setup = m3_setup("m4-disable");
    let (http, service) = m3_gateway(&setup, true).await;
    m4_write_package(
        &setup.source.join("dev/wordcount"),
        WORDCOUNT_ID,
        "1.0.0",
        "wordcount",
        WORDCOUNT_DESCRIPTION,
        wordcount_source(),
    );
    m4_write_package(
        &setup.source.join("dev/wordcountb"),
        M4_WORDCOUNT_B_ID,
        "1.0.0",
        "wordcountb",
        M4_WORDCOUNT_B_DESCRIPTION,
        wordcount_source(),
    );
    let (graph_ab, generation_ab, _) = m4_publish_graph(
        &http,
        0,
        &[
            ("dev/wordcount", WORDCOUNT_ID, "1.0.0"),
            ("dev/wordcountb", M4_WORDCOUNT_B_ID, "1.0.0"),
        ],
    )
    .await;
    assert_eq!(generation_ab, 1);
    let session_id = m3_create_session(&http).await;

    // Unknown and builtin names are refused before any candidate exists:
    // pointer, schema and history stay exactly as published.
    m4_scripted_run(
        &http,
        &service,
        &session_id,
        "disable unknown and builtin tools",
        vec![
            tool_call("dis-nope", "plugin_disable", json!({"tool_name": "nope"})),
            tool_call(
                "dis-builtin",
                "plugin_disable",
                json!({"tool_name": "write_file"}),
            ),
        ],
    )
    .await;
    let messages = m4_session_messages(&http, &session_id).await;
    // Each refused call is bound to its own persisted tool-result block and
    // its own refusal code: an unknown name is not found among extensions,
    // while a builtin dispatcher name is refused as builtin.
    let nope_block = m4_tool_block_text(&messages, "dis-nope");
    assert!(
        nope_block.contains("plugin_tool_not_found"),
        "dis-nope must refuse with plugin_tool_not_found: {nope_block}"
    );
    assert!(
        !nope_block.contains("plugin_tool_builtin"),
        "dis-nope must not carry the builtin refusal: {nope_block}"
    );
    let builtin_block = m4_tool_block_text(&messages, "dis-builtin");
    assert!(
        builtin_block.contains("plugin_tool_builtin"),
        "dis-builtin must refuse with plugin_tool_builtin: {builtin_block}"
    );
    assert!(
        !builtin_block.contains("plugin_tool_not_found"),
        "dis-builtin must not carry the not-found refusal: {builtin_block}"
    );
    assert_eq!(
        m3_activation(&setup.config, &setup.db),
        (graph_ab.clone(), 1)
    );
    assert_eq!(m4_history(&setup.config, &setup.db).len(), 1);

    // Disabling wordcount keeps wordcountb and the builtin dispatcher.
    let provider = Arc::new(GatedProvider::new());
    let (run_id, _approval_id, after) = m4_publish_tool_call(
        &http,
        &service,
        &provider,
        &session_id,
        "disable wordcount",
        "dis-wc",
        "plugin_disable",
        json!({"tool_name": "wordcount"}),
    )
    .await;
    let after_text = after.to_string();
    assert!(
        m4_has_pair(&after_text, "generation", 2),
        "disable must publish generation 2: {after_text}"
    );
    // The disabling run keeps its admission pin; the surviving-extension
    // schema is verified on fresh runs and the graph view below.
    provider.release_final(stop_turn());
    let events = wait_run_terminal(&service, &run_id).await;
    assert!(
        events.iter().any(|event| event["event"] == "run.completed"),
        "disable run must complete: {events:?}"
    );
    let (disabled_graph, disabled_generation) = m3_activation(&setup.config, &setup.db);
    assert_eq!(disabled_generation, 2);
    assert_ne!(disabled_graph, graph_ab);
    assert_eq!(m4_history(&setup.config, &setup.db).len(), 2);
    let (status, view, raw) = http
        .request(
            "GET",
            &format!("/v1/plugin-graphs/{disabled_graph}"),
            json!({}),
        )
        .await;
    assert_eq!(status, 200, "disabled graph view: {raw}");
    let extension_names: Vec<&str> = view["contract"]["extensions"]
        .as_array()
        .expect("extension contract")
        .iter()
        .filter_map(|item| item["name"].as_str())
        .collect();
    assert_eq!(
        extension_names,
        vec!["wordcountb"],
        "disabled graph must keep exactly the other extension: {view}"
    );

    // The surviving extension still executes on a fresh run.
    let requests = m4_scripted_run(
        &http,
        &service,
        &session_id,
        "count with the surviving tool",
        vec![tool_call(
            "wcb-after",
            "wordcountb",
            json!({"text": "abc def"}),
        )],
    )
    .await;
    assert!(
        !m4_tool_names(&requests[0])
            .iter()
            .any(|name| name == "wordcount")
    );
    let messages = m4_session_messages(&http, &session_id).await;
    let surviving = tool_result_text(&messages, "wcb-after");
    assert!(
        m4_has_pair(&surviving, "length", 7),
        "surviving extension must still execute: {surviving}"
    );

    // Disabling the last extension publishes the builtin-only graph.
    let provider = Arc::new(GatedProvider::new());
    let (run_id, _approval_id, after) = m4_publish_tool_call(
        &http,
        &service,
        &provider,
        &session_id,
        "disable the last extension",
        "dis-wcb",
        "plugin_disable",
        json!({"tool_name": "wordcountb"}),
    )
    .await;
    let _ = after;
    provider.release_final(stop_turn());
    let events = wait_run_terminal(&service, &run_id).await;
    assert!(
        events.iter().any(|event| event["event"] == "run.completed"),
        "last-disable run must complete: {events:?}"
    );
    assert_eq!(m3_activation(&setup.config, &setup.db).1, 3);
    assert_eq!(m4_history(&setup.config, &setup.db).len(), 3);

    // A fresh run on the builtin-only graph advertises neither extension.
    let requests = m4_scripted_run(
        &http,
        &service,
        &session_id,
        "status after disabling the last extension",
        vec![tool_call("st-last", "plugin_status", json!({}))],
    )
    .await;
    let names = m4_tool_names(&requests[0]);
    assert!(
        !names.iter().any(|name| name == "wordcountb"),
        "last extension must leave the schema: {names:?}"
    );
    assert!(
        names.iter().any(|name| name == "write_file"),
        "builtin dispatcher must remain after disabling the last extension: {names:?}"
    );

    // The native dispatcher itself still executes on the builtin-only
    // graph: a real write_file call lands its bytes in the workspace.
    m4_scripted_run(
        &http,
        &service,
        &session_id,
        "write a file natively after disabling the last extension",
        vec![tool_call(
            "write-after-last-disable",
            "write_file",
            json!({"path": "after-last-disable.txt", "content": "native-rule"}),
        )],
    )
    .await;
    let messages = m4_session_messages(&http, &session_id).await;
    let write_block = m4_tool_block_text(&messages, "write-after-last-disable");
    assert!(
        !write_block.contains("unknown_tool") && !write_block.contains("plugin_tool_not_found"),
        "native write_file must dispatch after the last disable: {write_block}"
    );
    let written = std::fs::read_to_string(setup.workspace.join("after-last-disable.txt"))
        .expect("native write_file must create the workspace file");
    assert_eq!(
        written, "native-rule",
        "native write_file result must land on disk"
    );
    http.close().await;
}

#[tokio::test]
async fn rollback_rejects_stale_revoked_or_missing_target() {
    let setup = m3_setup("m4-rejects");
    let (http, service) = m3_gateway(&setup, true).await;
    m4_write_package(
        &setup.source.join("dev/wordcount"),
        WORDCOUNT_ID,
        "1.0.0",
        "wordcount",
        WORDCOUNT_DESCRIPTION,
        wordcount_source(),
    );
    m4_write_package(
        &setup.source.join("dev/wordcount2"),
        WORDCOUNT_ID,
        "2.0.0",
        "wordcount",
        M4_WORDCOUNT_V2_DESCRIPTION,
        marked_length_source(),
    );
    m4_write_package(
        &setup.source.join("dev/wordcountb"),
        M4_WORDCOUNT_B_ID,
        "1.0.0",
        "wordcountb",
        M4_WORDCOUNT_B_DESCRIPTION,
        wordcount_source(),
    );
    let (graph_a, generation_a, artifacts_a) =
        m4_publish_graph(&http, 0, &[("dev/wordcount", WORDCOUNT_ID, "1.0.0")]).await;
    assert_eq!(generation_a, 1);
    let (graph_b, generation_b, _) =
        m4_publish_graph(&http, 1, &[("dev/wordcountb", M4_WORDCOUNT_B_ID, "1.0.0")]).await;
    assert_eq!(generation_b, 2);
    let session_id = m3_create_session(&http).await;

    // Unknown, cross-space and malformed activation ids refuse with zero
    // publication: pointer, schema generation and history count unchanged.
    m4_scripted_run(
        &http,
        &service,
        &session_id,
        "rollback to unknown targets",
        vec![
            tool_call(
                "rb-unknown",
                "plugin_rollback",
                json!({"activation_id": "owner-space.99"}),
            ),
            tool_call(
                "rb-cross",
                "plugin_rollback",
                json!({"activation_id": "other-space.1"}),
            ),
            tool_call(
                "rb-malformed",
                "plugin_rollback",
                json!({"activation_id": "owner-space.01"}),
            ),
        ],
    )
    .await;
    let messages = m4_session_messages(&http, &session_id).await;
    let messages_text = messages.to_string();
    for (call_id, code) in [
        ("rb-unknown", "plugin_activation_missing"),
        ("rb-cross", "plugin_activation_missing"),
        ("rb-malformed", "plugin_id_invalid"),
    ] {
        assert!(
            messages_text.contains(code),
            "{call_id} must refuse with {code}: {messages_text}"
        );
    }
    assert_eq!(
        m3_activation(&setup.config, &setup.db),
        (graph_b.clone(), 2)
    );
    assert_eq!(m4_history(&setup.config, &setup.db).len(), 2);

    // Missing artifact: graph A's wordcount capture is removed from the
    // package store, so A is no longer rollbackable and rollback refuses
    // without touching the pointer. plugin_status must say why.
    let artifact_a = artifacts_a[0].clone();
    let artifact_dir = setup
        .root
        .join(".gateway.sqlite.tool-packages")
        .join("artifacts")
        .join(&artifact_a);
    assert!(
        artifact_dir.is_dir(),
        "artifact A capture: {artifact_dir:?}"
    );
    std::fs::remove_dir_all(&artifact_dir).unwrap();
    m4_scripted_run(
        &http,
        &service,
        &session_id,
        "rollback to a missing artifact",
        vec![tool_call(
            "rb-missing",
            "plugin_rollback",
            json!({"activation_id": format!("owner-space.{generation_a}")}),
        )],
    )
    .await;
    let messages = m4_session_messages(&http, &session_id).await;
    let refused = messages.to_string();
    assert!(
        refused.contains("plugin_artifact_unavailable"),
        "missing artifact must refuse: {refused}"
    );
    assert_eq!(
        m3_activation(&setup.config, &setup.db),
        (graph_b.clone(), 2)
    );
    assert_eq!(m4_history(&setup.config, &setup.db).len(), 2);

    m4_scripted_run(
        &http,
        &service,
        &session_id,
        "status after artifact loss",
        vec![tool_call("st-missing", "plugin_status", json!({}))],
    )
    .await;
    let messages = m4_session_messages(&http, &session_id).await;
    let status_result = tool_result_text(&messages, "st-missing");
    assert!(
        status_result.contains(&format!("owner-space.{generation_a}")),
        "status must list the lost target: {status_result}"
    );
    assert!(
        status_result.contains("plugin_artifact_unavailable"),
        "status must report why the target is not rollbackable: {status_result}"
    );
    assert!(
        m4_has_pair(&status_result, "generation", 2),
        "status must report the live generation: {status_result}"
    );

    // Publish C so the stale-CAS race below has two live targets.
    let (graph_c, generation_c, _) =
        m4_publish_graph(&http, 2, &[("dev/wordcount2", WORDCOUNT_ID, "2.0.0")]).await;
    assert_eq!(generation_c, 3);

    // Stale: two approved rollbacks race on the same expected generation.
    // Exactly one publishes; the loser is refused by CAS and does not chase
    // the new generation.
    let provider_one = Arc::new(GatedProvider::new());
    let (run_one, approval_one) = m4_park_publish_tool(
        &http,
        &service,
        &provider_one,
        &session_id,
        "rollback race one",
        "rb-race-1",
        "plugin_rollback",
        json!({"activation_id": format!("owner-space.{generation_c}")}),
    )
    .await;
    let provider_two = Arc::new(GatedProvider::new());
    let (run_two, approval_two) = m4_park_publish_tool(
        &http,
        &service,
        &provider_two,
        &session_id,
        "rollback race two",
        "rb-race-2",
        "plugin_rollback",
        json!({"activation_id": "owner-space.0"}),
    )
    .await;
    for (run_id, approval_id) in [(&run_one, &approval_one), (&run_two, &approval_two)] {
        let (status, _, raw) = m4_approve(&http, run_id, approval_id).await;
        assert_eq!(status, 200, "approve race candidate: {raw}");
    }
    let after_one = provider_one
        .wait_for_index(1, Duration::from_secs(60))
        .expect("race one follow-up");
    let after_two = provider_two
        .wait_for_index(1, Duration::from_secs(60))
        .expect("race two follow-up");
    provider_one.release_final(stop_turn());
    provider_two.release_final(stop_turn());
    let _ = (&after_one, &after_two);
    for run_id in [&run_one, &run_two] {
        let events = wait_run_terminal(&service, run_id).await;
        assert!(
            events.iter().any(|event| event["event"] == "run.completed"),
            "race run must complete: {events:?}"
        );
    }
    // Count by each call's own persisted tool result: provider requests in
    // this shared session also carry the other run's earlier result, so a
    // whole-request substring count cannot separate winner from loser.
    let messages = m4_session_messages(&http, &session_id).await;
    let result_one = tool_result_text(&messages, "rb-race-1");
    let result_two = tool_result_text(&messages, "rb-race-2");
    let one_wins = m4_has_pair(&result_one, "generation", 4);
    let two_wins = m4_has_pair(&result_two, "generation", 4);
    assert!(
        one_wins ^ two_wins,
        "exactly one race candidate may publish generation 4: {result_one} / {result_two}"
    );
    let (winner_result, loser_block) = if one_wins {
        (&result_one, m4_tool_block_text(&messages, "rb-race-2"))
    } else {
        (&result_two, m4_tool_block_text(&messages, "rb-race-1"))
    };
    assert!(
        loser_block.contains("plugin_activation_conflict"),
        "the losing candidate must lose by CAS in its own result: {loser_block}"
    );
    assert!(
        !winner_result.contains("plugin_activation_conflict"),
        "the winning candidate must not carry the CAS refusal: {winner_result}"
    );
    let (pointer_graph, pointer_generation) = m3_activation(&setup.config, &setup.db);
    assert_eq!(pointer_generation, 4);
    let history = m4_history(&setup.config, &setup.db);
    assert_eq!(history.len(), 4);
    assert_eq!(
        history[3].graph_id, pointer_graph,
        "the pointer must be the generation-4 history row"
    );
    assert!(
        winner_result.contains(&pointer_graph),
        "the winning receipt must bind the published graph: {winner_result}"
    );
    if one_wins {
        assert_eq!(
            pointer_graph, graph_c,
            "run one targets graph C, so its win must publish graph C"
        );
        assert!(
            result_one.contains(&graph_c),
            "run one's receipt must name graph C: {result_one}"
        );
    } else {
        assert_ne!(
            pointer_graph, graph_c,
            "run two targets the builtin baseline, not graph C"
        );
        assert_ne!(pointer_graph, graph_b, "run two must not publish graph B");
        assert_ne!(pointer_graph, graph_a, "run two must not publish graph A");
    }

    // Revoked target: an operator tombstone on graph B must refuse a
    // rollback to B's activation and must refuse new admissions against a
    // revoked active graph. The fixture SQL writes the same tombstone row
    // the production revocation command writes; admissions and rollback
    // read it through the production paths.
    #[cfg(feature = "workspace-io-fault")]
    {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64;
        m3_fixture_sql(
            &setup.root,
            &format!(
                "INSERT INTO plugin_graph_revocations (graph_id, revoked_at_ms) VALUES ('{graph_b}', {now_ms})"
            ),
        );
        m4_scripted_run(
            &http,
            &service,
            &session_id,
            "rollback to a revoked target",
            vec![tool_call(
                "rb-revoked",
                "plugin_rollback",
                json!({"activation_id": format!("owner-space.{generation_b}")}),
            )],
        )
        .await;
        let messages = m4_session_messages(&http, &session_id).await;
        let refused = messages.to_string();
        assert!(
            refused.contains("plugin_graph_revoked"),
            "revoked target must refuse rollback: {refused}"
        );
        assert_eq!(
            m3_activation(&setup.config, &setup.db).1,
            pointer_generation,
            "revoked rollback must not move the pointer"
        );
        assert_eq!(m4_history(&setup.config, &setup.db).len(), 4);

        // Emergency revocation of the active graph: a fresh admission is
        // refused by the native admission transaction.
        let active_graph = m3_activation(&setup.config, &setup.db).0;
        m3_fixture_sql(
            &setup.root,
            &format!(
                "INSERT INTO plugin_graph_revocations (graph_id, revoked_at_ms) VALUES ('{active_graph}', {now_ms})"
            ),
        );
        let (status, _body, raw) = http
            .request(
                "POST",
                "/v1/runs",
                json!({
                    "session_id": session_id,
                    "input": "admit against revoked graph",
                    "workspace": "name:lifecycle"
                }),
            )
            .await;
        assert_eq!(status, 409, "revoked admission must refuse: {raw}");
        assert!(
            raw.contains("plugin_graph_revoked"),
            "revoked admission must name the reason: {raw}"
        );
    }
    http.close().await;
}

#[tokio::test]
async fn rollback_after_restart_rehydrates_historical_binding() {
    let setup = m3_setup("m4-restart");
    let (http, _service) = m3_gateway(&setup, true).await;
    m4_write_package(
        &setup.source.join("dev/wordcount"),
        WORDCOUNT_ID,
        "1.0.0",
        "wordcount",
        WORDCOUNT_DESCRIPTION,
        wordcount_source(),
    );
    m4_write_package(
        &setup.source.join("dev/wordcountb"),
        M4_WORDCOUNT_B_ID,
        "1.0.0",
        "wordcountb",
        M4_WORDCOUNT_B_DESCRIPTION,
        wordcount_source(),
    );
    let (graph_a, generation_a, _) =
        m4_publish_graph(&http, 0, &[("dev/wordcount", WORDCOUNT_ID, "1.0.0")]).await;
    assert_eq!(generation_a, 1);
    let (graph_b, generation_b, _) =
        m4_publish_graph(&http, 1, &[("dev/wordcountb", M4_WORDCOUNT_B_ID, "1.0.0")]).await;
    assert_eq!(generation_b, 2);
    let session_id = m3_create_session(&http).await;
    http.close().await;

    // A fresh service over the same durable store: no graph was manually
    // prepared in this process, and the run workspace holds no package to
    // reinstall from. Rollback rehydrates the historical binding from the
    // committed history row and production prepare alone.
    assert!(
        !setup.workspace.join("wordcount_pkg").exists(),
        "rollback must not depend on a workspace package copy"
    );
    let (http2, service2) = m3_gateway(&setup, true).await;
    assert_eq!(
        m3_activation(&setup.config, &setup.db),
        (graph_b.clone(), 2)
    );
    let provider = Arc::new(GatedProvider::new());
    let (run_id, _approval_id, after) = m4_publish_tool_call(
        &http2,
        &service2,
        &provider,
        &session_id,
        "rollback to A after restart",
        "rb-restart",
        "plugin_rollback",
        json!({"activation_id": format!("owner-space.{generation_a}")}),
    )
    .await;
    let after_text = after.to_string();
    assert!(
        m4_has_pair(&after_text, "generation", 3),
        "restart rollback must publish generation 3: {after_text}"
    );
    assert!(
        after_text.contains(&graph_a),
        "restart rollback receipt must bind graph A: {after_text}"
    );
    provider.release_final(stop_turn());
    let events = wait_run_terminal(&service2, &run_id).await;
    assert!(
        events.iter().any(|event| event["event"] == "run.completed"),
        "restart rollback run must complete: {events:?}"
    );
    assert_eq!(
        m3_activation(&setup.config, &setup.db),
        (graph_a.clone(), 3)
    );
    assert_eq!(m4_history(&setup.config, &setup.db).len(), 3);
    http2.close().await;

    // With no active session or run and an exhausted provider, the admin
    // rollback endpoint still switches back to a usable historical graph
    // without any manual prepare in this process.
    let (http3, service3) = m3_gateway(&setup, false).await;
    service3.inject_provider_host(Arc::new(ScriptedProvider::new()));
    let (status, rolled, raw) = http3
        .request(
            "POST",
            &format!("/v1/plugin-activations/owner-space.{generation_b}/rollback"),
            json!({}),
        )
        .await;
    assert_eq!(status, 200, "admin rollback after restart: {raw}");
    assert_eq!(rolled["graph_id"], graph_b);
    assert_eq!(rolled["generation"], 4);
    assert_eq!(
        m3_activation(&setup.config, &setup.db),
        (graph_b.clone(), 4)
    );
    assert_eq!(m4_history(&setup.config, &setup.db).len(), 4);
    http3.close().await;
}

/// Emergency revocation through the production `revoke_graph` entry must
/// tombstone a published ToolExtensions graph: the active graph then refuses
/// new admissions with 409 `plugin_graph_revoked`, and a rollback to a
/// production-revoked generation refuses without moving the pointer. No
/// fixture SQL writes the tombstone; the production entry itself does.
#[tokio::test]
async fn revoke_graph_tombstones_tool_extensions_graph_via_production_entry() {
    let setup = m3_setup("m4-revoke-tool-extensions");
    let (http, service) = m3_gateway(&setup, true).await;
    m4_write_package(
        &setup.source.join("dev/wordcount"),
        WORDCOUNT_ID,
        "1.0.0",
        "wordcount",
        WORDCOUNT_DESCRIPTION,
        wordcount_source(),
    );
    m4_write_package(
        &setup.source.join("dev/wordcountb"),
        M4_WORDCOUNT_B_ID,
        "1.0.0",
        "wordcountb",
        M4_WORDCOUNT_B_DESCRIPTION,
        wordcount_source(),
    );
    let (graph_a, generation_a, _) =
        m4_publish_graph(&http, 0, &[("dev/wordcount", WORDCOUNT_ID, "1.0.0")]).await;
    assert_eq!(generation_a, 1);
    let (graph_b, generation_b, _) = m4_publish_graph(
        &http,
        1,
        &[
            ("dev/wordcount", WORDCOUNT_ID, "1.0.0"),
            ("dev/wordcountb", M4_WORDCOUNT_B_ID, "1.0.0"),
        ],
    )
    .await;
    assert_eq!(generation_b, 2);
    let (status, view, raw) = http
        .request("GET", &format!("/v1/plugin-graphs/{graph_a}"), json!({}))
        .await;
    assert_eq!(status, 200, "graph A view: {raw}");
    assert_eq!(
        view["contract"]["mode"], "tool_extensions",
        "graph A must be a ToolExtensions graph: {view}"
    );
    let session_id = m3_create_session(&http).await;
    let packages = rustscript_agent::plugins::PackageStore::open(
        rustscript_agent::plugins::trusted_tool_package_root(&setup.db),
    )
    .expect("package store opens");
    packages.bind_policy(&setup.auth);
    let persistence =
        rustscript_agent::GatewayPersistence::open(&setup.config, &setup.db).expect("persistence");
    let control = rustscript_agent::plugins::PluginControlStore::new(&persistence);
    let fact_a = control
        .revoke_graph(&packages, &graph_a)
        .expect("production revoke of a ToolExtensions graph must succeed");
    assert_eq!(fact_a.graph_id, graph_a);
    assert!(fact_a.revoked_at_ms > 0, "revocation fact: {fact_a:?}");
    assert!(
        control
            .graph_revocation(&graph_a)
            .expect("revocation read")
            .is_some(),
        "production revoke must write the durable tombstone"
    );

    // Rollback to the production-revoked generation refuses; the live
    // pointer and history are untouched.
    m4_scripted_run(
        &http,
        &service,
        &session_id,
        "rollback to a production-revoked target",
        vec![tool_call(
            "rb-revoked-a",
            "plugin_rollback",
            json!({"activation_id": format!("owner-space.{generation_a}")}),
        )],
    )
    .await;
    let messages = m4_session_messages(&http, &session_id).await;
    let rb_block = m4_tool_block_text(&messages, "rb-revoked-a");
    assert!(
        rb_block.contains("plugin_graph_revoked"),
        "rollback to a production-revoked graph must refuse: {rb_block}"
    );
    assert_eq!(
        m3_activation(&setup.config, &setup.db),
        (graph_b.clone(), 2)
    );
    assert_eq!(m4_history(&setup.config, &setup.db).len(), 2);

    // Emergency revocation of the active ToolExtensions graph: a fresh
    // admission is refused with 409 plugin_graph_revoked.
    let fact_b = control
        .revoke_graph(&packages, &graph_b)
        .expect("production revoke of the active ToolExtensions graph must succeed");
    assert_eq!(fact_b.graph_id, graph_b);
    let (status, _body, raw) = http
        .request(
            "POST",
            "/v1/runs",
            json!({
                "session_id": session_id,
                "input": "admit against production-revoked graph",
                "workspace": "name:lifecycle"
            }),
        )
        .await;
    assert_eq!(status, 409, "revoked admission must refuse: {raw}");
    assert!(
        raw.contains("plugin_graph_revoked"),
        "revoked admission must name the reason: {raw}"
    );
    http.close().await;
}

/// The deployment space is durable: reopening the same store bound to a
/// different space refuses at open with zero writes, and the original space
/// still reads and rolls back on a fresh service over the same store. The
/// old space's generations therefore cannot be quoted under a new prefix.
#[tokio::test]
async fn deployment_space_rebind_after_restart_is_refused_and_original_space_survives() {
    let setup = m3_setup("m4-space-rebind");
    let (http, _service) = m3_gateway(&setup, true).await;
    m4_write_package(
        &setup.source.join("dev/wordcount"),
        WORDCOUNT_ID,
        "1.0.0",
        "wordcount",
        WORDCOUNT_DESCRIPTION,
        wordcount_source(),
    );
    m4_write_package(
        &setup.source.join("dev/wordcountb"),
        M4_WORDCOUNT_B_ID,
        "1.0.0",
        "wordcountb",
        M4_WORDCOUNT_B_DESCRIPTION,
        wordcount_source(),
    );
    let (graph_a, generation_a, _) =
        m4_publish_graph(&http, 0, &[("dev/wordcount", WORDCOUNT_ID, "1.0.0")]).await;
    assert_eq!(generation_a, 1);
    let (graph_b, generation_b, _) = m4_publish_graph(
        &http,
        1,
        &[
            ("dev/wordcount", WORDCOUNT_ID, "1.0.0"),
            ("dev/wordcountb", M4_WORDCOUNT_B_ID, "1.0.0"),
        ],
    )
    .await;
    assert_eq!(generation_b, 2);
    http.close().await;

    // Restart over the same durable store bound to another space: binding
    // must refuse before any plugin-control operation can quote the old
    // generations under the new prefix, and must write nothing.
    let state = AgentGatewayState::with_sqlite_path(setup.config.clone(), &setup.db)
        .unwrap()
        .with_workspace_home(&setup.home);
    let bind_result =
        state.with_plugin_control(setup.auth.clone(), setup.source.clone(), "other-space");
    let bind_err = match bind_result {
        Ok(_) => panic!("rebinding a durable store to another deployment space must refuse"),
        Err(err) => err,
    };
    assert!(
        bind_err.contains("plugin_deployment_space_mismatch"),
        "rebind refusal must name the durable space mismatch: {bind_err}"
    );
    assert_eq!(
        m3_activation(&setup.config, &setup.db),
        (graph_b.clone(), 2),
        "refused rebind must not move the activation pointer"
    );
    assert_eq!(
        m4_history(&setup.config, &setup.db).len(),
        2,
        "refused rebind must not rewrite history"
    );

    // The original space over the same store still reads the pointer and
    // rolls back through the admin endpoint.
    let (http2, _service2) = m3_gateway(&setup, false).await;
    assert_eq!(
        m3_activation(&setup.config, &setup.db),
        (graph_b.clone(), 2),
        "original space must still read its durable pointer"
    );
    let (status, rolled, raw) = http2
        .request(
            "POST",
            &format!("/v1/plugin-activations/owner-space.{generation_a}/rollback"),
            json!({}),
        )
        .await;
    assert_eq!(
        status, 200,
        "original-space rollback after refused rebind: {raw}"
    );
    assert_eq!(rolled["graph_id"], graph_a);
    assert_eq!(rolled["generation"], 3);
    assert_eq!(
        m3_activation(&setup.config, &setup.db),
        (graph_a.clone(), 3)
    );
    assert_eq!(m4_history(&setup.config, &setup.db).len(), 3);
    http2.close().await;
}

/// Restart with no in-memory plugin-control binding published: the
/// durable binding alone must gate the existing activation pointer.
/// A pointer whose space is empty or names another space, and a
/// pointer whose newest history row is not in the bound space, are
/// refused when the native tool runtime is prepared, with zero writes
/// to the pointer, the history, or the binding; restoring the bound
/// space makes the same store materialize again. The disagreeing rows
/// are written with the same fixture-SQL seam the revocation tests
/// use, because no production activation path can mint a pointer that
/// disagrees with the durable binding it activated under.
#[cfg(feature = "workspace-io-fault")]
#[tokio::test]
async fn restart_without_memory_space_refuses_pointer_outside_durable_space() {
    let setup = m3_setup("m4-space-restart-no-memory");
    let (http, service) = m3_gateway(&setup, true).await;
    // Materializing with the plugin-control binding published activates
    // the embedding-owned builtin graph in the bound space. The builtin
    // graph needs no publisher authorization later, so the restart
    // phases below isolate the deployment-space gate alone.
    service
        .materialize_cached_runner()
        .expect("first materialize activates the embedding graph");
    let (graph, generation) = m3_activation(&setup.config, &setup.db);
    assert_eq!(generation, 1);
    http.close().await;

    let snapshot = || {
        let persistence = rustscript_agent::GatewayPersistence::open(&setup.config, &setup.db)
            .expect("reopen persistence");
        let control = rustscript_agent::plugins::PluginControlStore::new(&persistence);
        let pointer = control.activation().expect("activation pointer");
        let history = control
            .activation_history_for_space("owner-space")
            .expect("owner-space history");
        (
            pointer.graph_id.clone(),
            pointer.generation,
            pointer.deployment_space.clone(),
            control.deployment_space().expect("durable binding"),
            history,
        )
    };
    let materialize_without_memory_space = || {
        let state = AgentGatewayState::with_sqlite_path(setup.config.clone(), &setup.db)
            .expect("restart state")
            .with_workspace_home(&setup.home);
        state.service().materialize_cached_runner()
    };
    let expect_refusal = |label: &str| match materialize_without_memory_space() {
        Ok(_) => panic!("{label} must refuse without a published memory space"),
        Err(error) => assert!(
            error.contains("plugin_deployment_space_mismatch"),
            "{label} refusal must name the durable space mismatch: {error}"
        ),
    };

    let (pointer_graph, pointer_generation, pointer_space, binding, history) = snapshot();
    assert_eq!(pointer_graph, graph);
    assert_eq!(pointer_generation, 1);
    assert_eq!(pointer_space, "owner-space");
    assert_eq!(binding.as_deref(), Some("owner-space"));
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].deployment_space, "owner-space");

    m3_fixture_sql(
        &setup.root,
        "UPDATE plugin_activation SET deployment_space = '' WHERE id = 1",
    );
    expect_refusal("empty-space pointer");
    let (pointer_graph, pointer_generation, pointer_space, binding, history) = snapshot();
    assert_eq!(pointer_graph, graph, "refusal must not move the pointer");
    assert_eq!(pointer_generation, 1);
    assert_eq!(pointer_space, "", "refusal must not repair the pointer");
    assert_eq!(binding.as_deref(), Some("owner-space"));
    assert_eq!(history.len(), 1, "refusal must not rewrite history");
    assert_eq!(history[0].deployment_space, "owner-space");

    m3_fixture_sql(
        &setup.root,
        "UPDATE plugin_activation SET deployment_space = 'other-space' WHERE id = 1",
    );
    expect_refusal("foreign-space pointer");
    let (pointer_graph, pointer_generation, pointer_space, binding, history) = snapshot();
    assert_eq!(pointer_graph, graph, "refusal must not move the pointer");
    assert_eq!(pointer_generation, 1);
    assert_eq!(pointer_space, "other-space");
    assert_eq!(binding.as_deref(), Some("owner-space"));
    assert_eq!(history.len(), 1, "refusal must not rewrite history");

    m3_fixture_sql(
        &setup.root,
        "UPDATE plugin_activation SET deployment_space = 'owner-space' WHERE id = 1",
    );
    m3_fixture_sql(
        &setup.root,
        "UPDATE plugin_activation_history SET deployment_space = '' WHERE generation = 1",
    );
    expect_refusal("pointer with unspaced newest history row");
    let (pointer_graph, pointer_generation, pointer_space, binding, history) = snapshot();
    assert_eq!(pointer_graph, graph, "refusal must not move the pointer");
    assert_eq!(pointer_generation, 1);
    assert_eq!(pointer_space, "owner-space");
    assert_eq!(binding.as_deref(), Some("owner-space"));
    assert!(
        history.is_empty(),
        "refusal must not rewrite the tampered history row: {history:?}"
    );

    m3_fixture_sql(
        &setup.root,
        "UPDATE plugin_activation_history SET deployment_space = 'owner-space' WHERE generation = 1",
    );
    materialize_without_memory_space().expect("restored bound space must materialize");
    let (pointer_graph, pointer_generation, pointer_space, binding, history) = snapshot();
    assert_eq!(pointer_graph, graph);
    assert_eq!(pointer_generation, 1);
    assert_eq!(pointer_space, "owner-space");
    assert_eq!(binding.as_deref(), Some("owner-space"));
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].deployment_space, "owner-space");
}

/// With more history rows than the shared 512-row storage cap, the exact
/// generation point query still finds the newest row and `plugin_status`
/// still reports the live generation plus a correct newest-first window
/// with rollbackability for the recent generations.
#[tokio::test]
async fn status_reports_recent_generations_beyond_history_cap() {
    let setup = m3_setup("m4-long-history");
    let (http, service) = m3_gateway(&setup, true).await;
    m4_write_package(
        &setup.source.join("dev/wordcount"),
        WORDCOUNT_ID,
        "1.0.0",
        "wordcount",
        WORDCOUNT_DESCRIPTION,
        wordcount_source(),
    );
    m4_write_package(
        &setup.source.join("dev/wordcountb"),
        M4_WORDCOUNT_B_ID,
        "1.0.0",
        "wordcountb",
        M4_WORDCOUNT_B_DESCRIPTION,
        wordcount_source(),
    );
    let (graph_a, generation_a, _) =
        m4_publish_graph(&http, 0, &[("dev/wordcount", WORDCOUNT_ID, "1.0.0")]).await;
    assert_eq!(generation_a, 1);
    let (graph_b, generation_b, _) = m4_publish_graph(
        &http,
        1,
        &[
            ("dev/wordcount", WORDCOUNT_ID, "1.0.0"),
            ("dev/wordcountb", M4_WORDCOUNT_B_ID, "1.0.0"),
        ],
    )
    .await;
    assert_eq!(generation_b, 2);

    // Alternate the two committed graphs through the production activation
    // transaction until history holds 520 rows, past the 512-row cap.
    let persistence =
        rustscript_agent::GatewayPersistence::open(&setup.config, &setup.db).expect("persistence");
    let control = rustscript_agent::plugins::PluginControlStore::new(&persistence);
    let refs_of = |graph_id: &str| {
        let lock = control.load_lock(graph_id).expect("stored lock").lock;
        lock.packages
            .iter()
            .map(|package| rustscript_agent::plugins::PackageArtifactRef {
                package_id: package.id.clone(),
                version: package.version.clone(),
                kind: package.kind.clone(),
                artifact_id: package.artifact_id.clone(),
            })
            .collect::<Vec<_>>()
    };
    let refs_a = refs_of(&graph_a);
    let refs_b = refs_of(&graph_b);
    let mut generation = generation_b;
    while generation < 520 {
        let (target, refs) = if generation % 2 == 0 {
            (&graph_a, &refs_a)
        } else {
            (&graph_b, &refs_b)
        };
        let pointer = control
            .activate_for_space(target, generation, refs, "owner-space")
            .expect("long-history activation");
        generation += 1;
        assert_eq!(pointer.generation, generation);
        assert_eq!(pointer.graph_id, *target);
    }
    assert_eq!(
        m3_activation(&setup.config, &setup.db),
        (graph_b.clone(), 520),
        "generation 520 (even) must be graph B"
    );
    let recent = control
        .activation_history_recent_for_space(16, "owner-space")
        .expect("recent history window");
    assert_eq!(recent.len(), 16, "recent window rows: {recent:?}");
    assert_eq!(recent[0].generation, 520);
    assert_eq!(recent[0].graph_id, graph_b);
    assert_eq!(recent[15].generation, 505);
    let exact = control
        .activation_history_entry_for_space(520, "owner-space")
        .expect("exact generation read")
        .expect("generation 520 history row exists beyond the cap");
    assert_eq!(exact.graph_id, graph_b);
    assert_eq!(exact.deployment_space, "owner-space");

    let session_id = m3_create_session(&http).await;
    m4_scripted_run(
        &http,
        &service,
        &session_id,
        "status with a long history",
        vec![tool_call("st-long", "plugin_status", json!({}))],
    )
    .await;
    let messages = m4_session_messages(&http, &session_id).await;
    let status_text = tool_result_text(&messages, "st-long");
    let status: Value =
        serde_json::from_str(&status_text).expect("plugin_status result must be JSON");
    assert_eq!(status["generation"], 520, "status: {status}");
    assert_eq!(status["graph_id"], graph_b, "status: {status}");
    assert_eq!(status["activation_id"], "owner-space.520");
    let history = status["history"].as_array().expect("status history");
    assert_eq!(
        history.len(),
        17,
        "16 recent rows plus the baseline row: {status}"
    );
    assert_eq!(history[0]["generation"], 520);
    assert_eq!(history[0]["activation_id"], "owner-space.520");
    assert_eq!(history[0]["graph_id"], graph_b);
    assert_eq!(history[0]["rollbackable"], true, "newest row: {status}");
    assert_eq!(history[15]["generation"], 505);
    assert_eq!(history[15]["rollbackable"], true, "window tail: {status}");
    assert!(
        history
            .iter()
            .all(|entry| entry["generation"] != json!(504)),
        "generation 504 is outside the recent window: {status}"
    );
    assert_eq!(history[16]["generation"], 0);
    assert_eq!(history[16]["rollbackable"], true);
    http.close().await;
}

// ---------------------------------------------------------------------------
// M5: deterministic end-to-end acceptance over the real Gateway chain.
// The scripted provider freezes only the model replies; file writes, package
// capture, RSS compilation, staging, human approval over HTTP, graph
// publication, the tool VM and persistence are all the production paths.
// Steps follow `m5-acceptance-scenario.md` in order, with the three fault
// injections (lost acknowledgement, pre-gate stop, tampered candidate)
// folded into the same chain instead of standing in for it.
// ---------------------------------------------------------------------------

/// Reads the durable request-keyed publication receipt for one approval
/// through the production control store. `None` means no publication ever
/// committed for that approval.
fn m5_receipt(config: &AgentGatewayConfig, db: &Path, approval_id: &str) -> Option<Value> {
    let persistence =
        rustscript_agent::GatewayPersistence::open(config, db).expect("reopen for receipt read");
    let control = rustscript_agent::plugins::PluginControlStore::new(&persistence);
    control
        .publish_receipt(&format!("plugin-publish:{approval_id}"))
        .expect("publish receipt read")
        .map(|receipt| receipt.receipt)
}

/// Collects the production SSE stream for one run in the background and
/// resolves with the wire text once `run.completed` has been delivered
/// (or the stream ends or stalls, in which case the partial wire text is
/// returned so the caller's assertions fail with context).
fn m5_spawn_sse(address: SocketAddr, run_id: String) -> tokio::task::JoinHandle<String> {
    tokio::spawn(async move {
        let client: hyper_util::client::legacy::Client<_, Full<Bytes>> =
            hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
                .build_http();
        let request = hyper::Request::builder()
            .method("GET")
            .uri(format!("http://{address}/v1/runs/{run_id}/events"))
            .header(hyper::header::AUTHORIZATION, format!("Bearer {TOKEN}"))
            .header(hyper::header::ACCEPT, "text/event-stream")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let response =
            match tokio::time::timeout(Duration::from_secs(120), client.request(request)).await {
                Ok(Ok(response)) => response,
                _ => return String::new(),
            };
        let content_type = response
            .headers()
            .get(hyper::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_string();
        if !content_type.starts_with("text/event-stream") {
            return format!("unexpected SSE content type: {content_type}");
        }
        let mut body = response.into_body();
        let mut bytes: Vec<u8> = Vec::new();
        loop {
            match tokio::time::timeout(Duration::from_secs(120), body.frame()).await {
                Ok(Some(Ok(frame))) => {
                    if let Some(data) = frame.data_ref() {
                        bytes.extend_from_slice(data);
                    }
                    let wire = String::from_utf8_lossy(&bytes).into_owned();
                    if wire.contains("run.completed") {
                        return wire;
                    }
                }
                _ => return String::from_utf8_lossy(&bytes).into_owned(),
            }
        }
    })
}

#[tokio::test]
async fn m5_deterministic_full_chain_acceptance() {
    let setup = m3_setup("m5-full-chain");
    let (http, service) = m3_gateway(&setup, true).await;
    // Package contents the model writes through real `write_file` tool
    // calls in the first run, per the scenario: the two RSS sources plus
    // `tool.yaml`. The workspace holds `main.rss` at its root and the
    // package entry `tools.rss` under `wordcount_pkg/`; the manifest is
    // package metadata (not a captured source) and names `tools.rss` as
    // the entry. A pure-tool capture admits exactly the entry source
    // plus `tool.yaml`, so `main.rss` stays a workspace-held source
    // outside the captured package directory while still landing
    // byte-exact in the workspace.
    let entry_source = wordcount_source().to_string();
    let main_source = format!("// main source written beside the package entry\n{entry_source}");
    let manifest = format!(
        "format: rustscript.plugin/v1\n\
         id: {WORDCOUNT_ID}\n\
         version: 1.0.0\n\
         kind: tool\n\
         runtime: \">=0.1.0, <0.2.0\"\n\
         contract: agent.tool/v1\n\
         host_abi: agent.cap/v1\n\
         entry:\n  \
         path: tools.rss\n  \
         export: run\n\
         dependencies: []\n\
         capabilities: []\n\
         effects:\n  \
         contract: agent.effects/v1\n  \
         entries:\n    \
         run:\n      \
         direct: []\n      \
         delegated: []\n"
    );
    let tool_yaml = format!(
        "name: wordcount\ndescription: {WORDCOUNT_DESCRIPTION}\nparameters:\n  type: object\n  additionalProperties: false\n  properties:\n    text:\n      type: string\n  required:\n    - text\n"
    );
    // Baseline graph at generation 1: the basecount tool plus the builtin
    // wordcount the first run calls in-run. Publishing both packages in
    // one activation keeps the staged candidate at target generation 2.
    let base_dir = setup.source.join("dev/basecount");
    write_package(
        &base_dir,
        M3_BASE_ID,
        "Base count tool",
        wordcount_source(),
        "[]",
    );
    std::fs::write(
        base_dir.join("tool.yaml"),
        "name: basecount\ndescription: Base count tool\nparameters:\n  type: object\n  additionalProperties: false\n  properties:\n    text:\n      type: string\n  required:\n    - text\n",
    )
    .unwrap();
    // The builtin baseline wordcount is byte-identical to the package
    // the first run writes below, so both names resolve to one artifact.
    let wordcount_dir = setup.source.join("dev/wordcount");
    std::fs::create_dir_all(&wordcount_dir).unwrap();
    std::fs::write(wordcount_dir.join("manifest.yaml"), &manifest).unwrap();
    std::fs::write(wordcount_dir.join("tools.rss"), &entry_source).unwrap();
    std::fs::write(wordcount_dir.join("tool.yaml"), &tool_yaml).unwrap();
    let (base_graph, base_generation, _) = m4_publish_graph(
        &http,
        0,
        &[
            ("dev/basecount", M3_BASE_ID, "1.0.0"),
            ("dev/wordcount", WORDCOUNT_ID, "1.0.0"),
        ],
    )
    .await;
    assert_eq!(base_generation, 1, "baseline must be generation 1");
    assert_eq!(
        m3_activation(&setup.config, &setup.db),
        (base_graph.clone(), base_generation),
        "baseline graph must be the published generation-1 graph"
    );

    // Setup: one session, workspace bound through the HTTP route before any
    // run starts (the named lifecycle workspace is the same root the run
    // requests below resolve to).
    let session_id = m3_create_session(&http).await;
    let (status, bound, raw) = http
        .request(
            "POST",
            &format!("/v1/sessions/{session_id}/workspace"),
            json!({"workspace": "name:lifecycle"}),
        )
        .await;
    assert_eq!(status, 200, "workspace bind: {raw}");
    assert_eq!(bound["session"]["workspace"]["selector"], "name:lifecycle");

    // The package contents defined above are what the first run writes.
    std::fs::create_dir_all(setup.workspace.join("wordcount_pkg")).unwrap();

    // -- Step 1: first run writes the package, stages it, and completes.
    let provider = Arc::new(GatedProvider::new());
    service.inject_provider_host(Arc::clone(&provider) as Arc<dyn AgentProviderHost>);
    let run_id = m3_create_run(&http, &session_id, "write, stage and activate wordcount").await;
    let sse = m5_spawn_sse(http.address, run_id.clone());
    provider
        .wait_for_index(0, Duration::from_secs(60))
        .expect("initial provider call");
    provider.release(tool_call(
        "m5-w1",
        "write_file",
        json!({"path": "main.rss", "content": main_source}),
    ));
    provider
        .wait_for_index(1, Duration::from_secs(60))
        .expect("main source write follow-up");
    provider.release(tool_call(
        "m5-w2",
        "write_file",
        json!({"path": "wordcount_pkg/tools.rss", "content": entry_source}),
    ));
    provider
        .wait_for_index(2, Duration::from_secs(60))
        .expect("entry source write follow-up");
    provider.release(tool_call(
        "m5-w3",
        "write_file",
        json!({"path": "wordcount_pkg/manifest.yaml", "content": manifest}),
    ));
    provider
        .wait_for_index(3, Duration::from_secs(60))
        .expect("manifest write follow-up");
    provider.release(tool_call(
        "m5-w4",
        "write_file",
        json!({"path": "wordcount_pkg/tool.yaml", "content": tool_yaml}),
    ));
    let stage_request = provider
        .wait_for_index(4, Duration::from_secs(60))
        .expect("stage provider call");
    let stage_names = m3_tool_names(&stage_request);
    for expected in [
        "write_file",
        "plugin_stage",
        "plugin_activate",
        "plugin_status",
        "plugin_disable",
        "plugin_rollback",
    ] {
        assert!(
            stage_names.iter().any(|name| name == expected),
            "enabled run must advertise {expected}: {stage_names:?}"
        );
    }
    // The written bytes are durable before any approval exists, and the
    // active generation has not moved.
    assert_eq!(
        std::fs::read_to_string(setup.workspace.join("main.rss")).unwrap(),
        main_source,
        "main.rss bytes written by the tool must land on disk exactly"
    );
    assert_eq!(
        std::fs::read_to_string(setup.workspace.join("wordcount_pkg/tools.rss")).unwrap(),
        entry_source,
        "entry source bytes written by the tool must land on disk exactly"
    );
    assert_eq!(
        std::fs::read_to_string(setup.workspace.join("wordcount_pkg/manifest.yaml")).unwrap(),
        manifest,
        "manifest bytes written by the tool must land on disk exactly"
    );
    assert_eq!(
        std::fs::read_to_string(setup.workspace.join("wordcount_pkg/tool.yaml")).unwrap(),
        tool_yaml,
        "tool.yaml bytes written by the tool must land on disk exactly"
    );
    assert_eq!(
        m3_activation(&setup.config, &setup.db),
        (base_graph.clone(), base_generation),
        "writes and staging preparation must not advance the generation"
    );
    provider.release(tool_call(
        "m5-stage",
        "plugin_stage",
        m3_stage_args_for(WORDCOUNT_ID, "1.0.0"),
    ));
    let after_stage = provider
        .wait_for_index(5, Duration::from_secs(60))
        .expect("post-stage provider call");
    let mut approval_ids = m3_scan_approval_ids(&after_stage.to_string());
    approval_ids.retain(|id| id.contains(&run_id));
    assert_eq!(
        approval_ids.len(),
        1,
        "one staged approval: {approval_ids:?} request: {after_stage}"
    );
    let approval_id = approval_ids[0].clone();

    // The model-visible tool content must carry the staged binding: a live
    // model only continues the chain when it can read the approval id and the
    // generation facts from the tool result itself.
    let staged_content = tool_result_content(&after_stage["messages"], "m5-stage");
    assert!(
        staged_content.contains(&approval_id),
        "staged tool content must name the approval id: {staged_content}"
    );
    assert!(
        staged_content.contains("\"target_generation\""),
        "staged tool content must carry the generation facts: {staged_content}"
    );

    // -- Step 2: staging froze a `human_pending` approval whose binding is
    // server-computed and whose preview names the whole change.
    let binding = service
        .staged_plugin_binding(&approval_id)
        .expect("durable staged binding");
    assert_eq!(binding["run_id"], run_id);
    assert_eq!(binding["session_id"], session_id);
    assert_eq!(binding["deployment_space"], "owner-space");
    assert_eq!(binding["expected_generation"], 1);
    assert_eq!(binding["target_generation"], 2);
    assert_eq!(binding["package_id"], WORDCOUNT_ID);
    assert_eq!(binding["version"], "1.0.0");
    assert_eq!(binding["tool_name"], "wordcount");
    let artifact_id = binding["artifact_id"].as_str().expect("artifact id");
    assert!(
        !artifact_id.is_empty(),
        "binding must carry the artifact id"
    );
    let graph_a = binding["graph_id"]
        .as_str()
        .expect("candidate graph")
        .to_string();
    assert!(!graph_a.is_empty(), "binding must carry the graph id");
    assert!(
        binding["expires_at_ms"]
            .as_u64()
            .is_some_and(|value| value > 0),
        "binding must carry a deadline: {binding}"
    );
    let packages = binding["packages"].as_array().expect("binding packages");
    assert!(
        packages.iter().any(|item| {
            item["package_id"] == WORDCOUNT_ID && item["artifact_id"] == artifact_id
        }),
        "binding packages must pin the candidate artifact: {binding}"
    );
    // Schema digest: the binding schema diff must equal the staged change
    // exactly, and the locked extension captured from the package must
    // carry the canonical parameters of the written `tool.yaml`.
    assert_eq!(
        binding["schema_diff"],
        json!({"added_tools": [], "removed_tools": ["basecount"], "changed_tools": []}),
        "binding schema diff must match the staged change exactly: {binding}"
    );
    let candidate_lock = {
        let persistence = rustscript_agent::GatewayPersistence::open(&setup.config, &setup.db)
            .expect("reopen candidate lock store");
        rustscript_agent::plugins::PluginControlStore::new(&persistence)
            .load_lock(&graph_a)
            .expect("candidate lock")
            .lock
    };
    assert_eq!(
        candidate_lock.graph_id, graph_a,
        "binding graph must name the stored candidate lock"
    );
    let candidate_extensions = match &candidate_lock.harness_selection {
        rustscript_agent::plugins::HarnessSelection::ToolExtensions { extensions, .. } => {
            extensions
        }
        other => panic!("candidate lock must select tool extensions: {other:?}"),
    };
    let locked_wordcount = candidate_extensions
        .iter()
        .find(|extension| extension.name == "wordcount")
        .unwrap_or_else(|| panic!("candidate lock must carry wordcount: {candidate_extensions:?}"));
    assert_eq!(locked_wordcount.package_id, WORDCOUNT_ID);
    assert_eq!(
        locked_wordcount.artifact_id, artifact_id,
        "binding artifact digest must equal the locked package artifact"
    );
    assert_eq!(locked_wordcount.description, WORDCOUNT_DESCRIPTION);
    assert_eq!(locked_wordcount.entry, "tools.rss");
    assert_eq!(
        serde_json::to_value(&locked_wordcount.parameters).expect("locked schema digest"),
        json!({"additionalProperties": false, "properties": {"text": {"type": "string"}}, "required": ["text"], "type": "object"}),
        "locked schema digest must equal the canonical parameters captured from tool.yaml"
    );
    let (status, pending, raw) = http
        .request("GET", &format!("/v1/runs/{run_id}/approvals"), json!({}))
        .await;
    assert_eq!(status, 200, "{raw}");
    let approvals = pending["approvals"].as_array().expect("approvals array");
    let previewed = approvals
        .iter()
        .find(|item| item["approval_id"] == approval_id)
        .unwrap_or_else(|| panic!("staged approval not listed: {pending}"));
    assert_eq!(previewed["tool_name"], "plugin_stage");
    assert_eq!(previewed["state"], "pending");
    let preview = previewed["preview"].as_str().unwrap_or_default();
    for expected in [
        "plugin_stage".to_string(),
        WORDCOUNT_ID.to_string(),
        "1.0.0".to_string(),
        "tool wordcount".to_string(),
        format!("artifact {artifact_id}"),
        format!("graph {graph_a}"),
        "added= removed=basecount changed=".to_string(),
        "target generation 2".to_string(),
        "expires ".to_string(),
    ] {
        assert!(
            preview.contains(&expected),
            "preview must contain {expected:?}: {preview}"
        );
    }
    assert_eq!(
        m3_activation(&setup.config, &setup.db),
        (base_graph.clone(), base_generation),
        "staging must not advance the generation before approval"
    );

    // -- Steps 3 + fault injection (lost acknowledgement): release the
    // activate call so it parks on the approval, drop the commit
    // acknowledgement exactly once, then resolve with the bare decision.
    provider.release(tool_call(
        "m5-act",
        "plugin_activate",
        json!({"approval_id": approval_id}),
    ));
    service.inject_plugin_activate_ack_loss();
    let (status, resolved, raw) = http
        .request(
            "POST",
            &format!("/v1/runs/{run_id}/approvals/{approval_id}"),
            json!({"decision": "approved"}),
        )
        .await;
    assert_eq!(status, 200, "exact human approval: {raw}");
    assert_eq!(resolved["state"], "approved");
    let after_activate = provider
        .wait_for_index(6, Duration::from_secs(60))
        .expect("post-activate provider call");
    let after_activate_text = after_activate.to_string();
    assert!(
        after_activate_text.contains("\"idempotent\":true")
            || after_activate_text.contains("\"idempotent\": true"),
        "lost ack must recover the committed receipt by request key: {after_activate_text}"
    );
    assert!(
        m4_has_pair(&after_activate_text, "generation", 2),
        "lost-ack publication must report generation 2 exactly once: {after_activate_text}"
    );
    assert!(
        after_activate_text.contains(&graph_a),
        "activation receipt must bind the staged candidate graph: {after_activate_text}"
    );
    let activation_content = tool_result_content(&after_activate["messages"], "m5-act");
    assert!(
        activation_content.contains("\"generation\"") && activation_content.contains(&graph_a),
        "activation tool content must carry the receipt to the model: {activation_content}"
    );
    // Replaying the same approval in its owning run returns the original
    // receipt and creates no second generation.
    provider.release(tool_call(
        "m5-act-replay",
        "plugin_activate",
        json!({"approval_id": approval_id}),
    ));
    let after_replay = provider
        .wait_for_index(7, Duration::from_secs(60))
        .expect("post-replay provider call");
    let replay_text = after_replay.to_string();
    assert!(
        replay_text.contains("\"idempotent\":true") || replay_text.contains("\"idempotent\": true"),
        "same-run replay must return the original receipt: {replay_text}"
    );
    assert!(
        m4_has_pair(&replay_text, "generation", 2),
        "replay must report generation 2: {replay_text}"
    );
    assert_eq!(
        m3_activation(&setup.config, &setup.db),
        (graph_a.clone(), 2),
        "lost-ack recovery and replay must not create another generation"
    );
    assert_eq!(m3_history_len(&setup.config, &setup.db), 2);
    // The first run itself calls the builtin wordcount for
    // `wordcount("abc def")` and keeps going: the live result and the
    // persisted row (asserted after completion) must both carry
    // `data.length = 7`, and the run ends with this exact final answer.
    provider.release(tool_call(
        "m5-wc-first",
        "wordcount",
        json!({"text": "abc def"}),
    ));
    let after_first_wordcount = provider
        .wait_for_index(8, Duration::from_secs(60))
        .expect("post-first-wordcount provider call");
    assert!(
        m4_has_pair(&after_first_wordcount.to_string(), "length", 7),
        "first-run builtin wordcount must return data.length=7 live: {after_first_wordcount}"
    );
    provider.release_final(json!({
        "text": "m5 first run complete",
        "tool_calls": [],
        "usage": {"input_tokens": 1, "output_tokens": 1, "total_tokens": 2},
        "reasoning": "",
        "stop_reason": "stop"
    }));
    let events = wait_run_terminal(&service, &run_id).await;
    assert!(
        events.iter().any(|event| event["event"] == "run.completed"),
        "first run must complete over SSE: {events:?}"
    );
    for call_id in [
        "m5-w1",
        "m5-w2",
        "m5-w3",
        "m5-w4",
        "m5-stage",
        "m5-act",
        "m5-act-replay",
        "m5-wc-first",
    ] {
        assert!(
            events.iter().any(|event| {
                event["event"] == "tool.completed"
                    && event["data"]["tool_call_id"].as_str() == Some(call_id)
            }),
            "every completed tool call of the first run must publish tool.completed ({call_id}): {events:?}"
        );
    }
    let wire = tokio::time::timeout(Duration::from_secs(30), sse)
        .await
        .expect("SSE collector must finish after run.completed")
        .unwrap_or_else(|_| String::new());
    assert!(
        wire.contains("run.completed") && wire.contains("tool.completed"),
        "the SSE wire must carry tool.completed through run.completed: {wire}"
    );
    for call_id in ["m5-w1", "m5-w2", "m5-w3", "m5-w4", "m5-wc-first"] {
        assert!(
            wire.contains(call_id),
            "SSE wire must carry {call_id}: {wire}"
        );
    }
    // Step 3 receipt: request-keyed, durable, bound to the candidate graph.
    let receipt = m5_receipt(&setup.config, &setup.db, &approval_id).expect("durable receipt");
    assert_eq!(receipt["generation"], 2);
    assert_eq!(
        receipt["graph_id"], graph_a,
        "receipt must bind candidate A"
    );
    assert_eq!(
        receipt["artifact_id"], artifact_id,
        "receipt must bind the staged artifact digest"
    );
    let generation_a = 2;

    // Step 1 persistence: the first run's own wordcount call and its
    // final answer are durable session rows, read back over HTTP.
    let messages = m4_session_messages(&http, &session_id).await;
    let result_first = tool_result_text(&messages, "m5-wc-first");
    assert!(
        m4_has_pair(&result_first, "length", 7),
        "first run must persist data.length=7 for wordcount(\"abc def\"): {result_first}"
    );
    let rows = messages
        .get("data")
        .and_then(Value::as_array)
        .or_else(|| messages.as_array())
        .unwrap_or_else(|| panic!("messages have no rows: {messages}"));
    let mut final_texts: Vec<String> = Vec::new();
    for message in rows {
        if let Some(text) = message.get("text").and_then(Value::as_str) {
            final_texts.push(text.to_string());
        }
        match message.get("content") {
            Some(Value::String(text)) => final_texts.push(text.clone()),
            Some(Value::Array(blocks)) => {
                for block in blocks {
                    if let Some(text) = block.get("text").and_then(Value::as_str) {
                        final_texts.push(text.to_string());
                    }
                }
            }
            _ => {}
        }
    }
    assert!(
        final_texts
            .iter()
            .any(|text| text == "m5 first run complete"),
        "first run final answer text must persist exactly: {final_texts:?} {messages}"
    );

    // -- Step 4: a fresh run in the same session discovers and really calls
    // the published tool; the result persists with `data.length = 7`.
    let requests_a = m4_scripted_run(
        &http,
        &service,
        &session_id,
        "count with the published wordcount",
        vec![tool_call(
            "m5-wc-a",
            "wordcount",
            json!({"text": "abc def"}),
        )],
    )
    .await;
    let schema_a = tool_by_name(&requests_a[0], "wordcount").clone();
    assert_eq!(schema_a["description"], WORDCOUNT_DESCRIPTION);
    assert_eq!(
        m3_activation(&setup.config, &setup.db),
        (graph_a.clone(), generation_a),
        "activation must stay on candidate A while the step-4 run executes"
    );
    let messages = m4_session_messages(&http, &session_id).await;
    let result_a = tool_result_text(&messages, "m5-wc-a");
    assert!(
        m4_has_pair(&result_a, "length", 7),
        "step-4 run must persist data.length=7 for wordcount(\"abc def\"): {result_a}"
    );

    // -- Step 5: negative controls. A denied candidate and, separately, an
    // expired approval must leave pointer, history and receipts untouched.
    let denied_provider = Arc::new(GatedProvider::new());
    let (run_denied, approval_denied) = m3_parked_stage(
        &http,
        &service,
        &denied_provider,
        &session_id,
        m3_stage_args_for(WORDCOUNT_ID, "1.0.0"),
    )
    .await;
    let (status, _, raw) = http
        .request(
            "POST",
            &format!("/v1/runs/{run_denied}/approvals/{approval_denied}"),
            json!({"decision": "denied"}),
        )
        .await;
    assert_eq!(status, 200, "deny: {raw}");
    let denied_text = m3_finish_parked(&service, &denied_provider, &run_denied).await;
    assert!(
        denied_text.contains("plugin_approval_denied"),
        "denied activation must fail closed: {denied_text}"
    );
    assert_eq!(
        m3_activation(&setup.config, &setup.db),
        (graph_a.clone(), generation_a)
    );
    assert_eq!(m3_history_len(&setup.config, &setup.db), 2);
    assert!(
        m5_receipt(&setup.config, &setup.db, &approval_denied).is_none(),
        "a denied candidate must record no publication receipt"
    );

    service.set_plugin_stage_ttl_ms(300);
    let expired_provider = Arc::new(GatedProvider::new());
    let (run_expired, approval_expired) = m3_parked_stage(
        &http,
        &service,
        &expired_provider,
        &session_id,
        m3_stage_args_for(WORDCOUNT_ID, "1.0.0"),
    )
    .await;
    tokio::time::sleep(Duration::from_millis(800)).await;
    let (status, _, raw) = http
        .request(
            "POST",
            &format!("/v1/runs/{run_expired}/approvals/{approval_expired}"),
            json!({"decision": "approved"}),
        )
        .await;
    assert_eq!(status, 410, "expired approval must be refused: {raw}");
    let expired_text = m3_finish_parked(&service, &expired_provider, &run_expired).await;
    assert!(
        expired_text.contains("plugin_approval_expired"),
        "expired activation must fail closed: {expired_text}"
    );
    assert_eq!(
        m3_activation(&setup.config, &setup.db),
        (graph_a.clone(), generation_a)
    );
    assert_eq!(m3_history_len(&setup.config, &setup.db), 2);
    assert!(
        m5_receipt(&setup.config, &setup.db, &approval_expired).is_none(),
        "an expired candidate must record no publication receipt"
    );
    service.set_plugin_stage_ttl_ms(900_000);
    // Step 5 schema witness: the denied and expired candidates must also
    // leave the live schema untouched, read back on a fresh run.
    let requests_unchanged = m4_scripted_run(
        &http,
        &service,
        &session_id,
        "wordcount after denied and expired candidates",
        vec![tool_call(
            "m5-wc-unchanged",
            "wordcount",
            json!({"text": "abc def"}),
        )],
    )
    .await;
    assert_eq!(
        tool_by_name(&requests_unchanged[0], "wordcount"),
        &schema_a,
        "denied and expired candidates must leave the live schema unchanged"
    );
    let messages = m4_session_messages(&http, &session_id).await;
    let result_unchanged = tool_result_text(&messages, "m5-wc-unchanged");
    assert!(
        m4_has_pair(&result_unchanged, "length", 7),
        "unchanged schema must still execute with data.length=7: {result_unchanged}"
    );

    // -- Fault injection: tampered candidate bytes after approval. The
    // activation must refuse with `plugin_candidate_tampered` and the
    // pointer must not move; the exact bytes are then restored.
    let tamper_provider = Arc::new(GatedProvider::new());
    let (run_tamper, approval_tamper) = m3_parked_stage(
        &http,
        &service,
        &tamper_provider,
        &session_id,
        m3_stage_args_for(WORDCOUNT_ID, "1.0.0"),
    )
    .await;
    std::fs::write(
        setup.workspace.join("wordcount_pkg/tools.rss"),
        marked_length_source(),
    )
    .unwrap();
    // Read the approval back over HTTP after the tamper and before the
    // decision: the staged approval must still list as pending.
    let (status, pending, raw) = http
        .request(
            "GET",
            &format!("/v1/runs/{run_tamper}/approvals"),
            json!({}),
        )
        .await;
    assert_eq!(status, 200, "tampered approval read-back: {raw}");
    let approvals = pending["approvals"].as_array().expect("approvals array");
    let tampered_row = approvals
        .iter()
        .find(|item| item["approval_id"] == approval_tamper)
        .unwrap_or_else(|| panic!("tampered approval not listed: {pending}"));
    assert_eq!(
        tampered_row["state"], "pending",
        "tampered candidate approval must still be pending: {pending}"
    );
    let (status, _, raw) = http
        .request(
            "POST",
            &format!("/v1/runs/{run_tamper}/approvals/{approval_tamper}"),
            json!({"decision": "approved"}),
        )
        .await;
    assert_eq!(status, 200, "approve tampered candidate: {raw}");
    let tamper_text = m3_finish_parked(&service, &tamper_provider, &run_tamper).await;
    assert!(
        tamper_text.contains("plugin_candidate_tampered"),
        "tampered candidate must be refused: {tamper_text}"
    );
    assert_eq!(
        m3_activation(&setup.config, &setup.db),
        (graph_a.clone(), generation_a)
    );
    assert_eq!(m3_history_len(&setup.config, &setup.db), 2);
    assert!(
        m5_receipt(&setup.config, &setup.db, &approval_tamper).is_none(),
        "a tampered candidate must record no publication receipt"
    );
    std::fs::write(
        setup.workspace.join("wordcount_pkg/tools.rss"),
        wordcount_source(),
    )
    .unwrap();
    assert_eq!(
        std::fs::read_to_string(setup.workspace.join("wordcount_pkg/tools.rss")).unwrap(),
        wordcount_source(),
        "workspace bytes must be restored exactly after the tamper witness"
    );

    // -- Fault injection: a stop accepted after approval but before the
    // publication gate is taken must refuse with zero writes and settle
    // the run with the `requested` reason. The deterministic pre-gate
    // observer exists only under the workspace-io-fault feature, exactly
    // like the neighbouring stop tests; the full-feature gate runs it.
    #[cfg(feature = "workspace-io-fault")]
    {
        let stop_provider = Arc::new(GatedProvider::new());
        let (run_stop, approval_stop) = m3_parked_stage(
            &http,
            &service,
            &stop_provider,
            &session_id,
            m3_stage_args_for(WORDCOUNT_ID, "1.0.0"),
        )
        .await;
        let fired = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let service_for_observer = Arc::clone(&service);
        let run_for_observer = run_stop.clone();
        let fired_for_observer = Arc::clone(&fired);
        service.inject_commit_prepublish_observer_for_test(Arc::new(move || {
            if !fired_for_observer.swap(true, std::sync::atomic::Ordering::SeqCst) {
                let _ = service_for_observer.stop(&run_for_observer);
            }
        }));
        let (status, _, raw) = http
            .request(
                "POST",
                &format!("/v1/runs/{run_stop}/approvals/{approval_stop}"),
                json!({"decision": "approved"}),
            )
            .await;
        assert_eq!(status, 200, "approve before the pre-gate stop lands: {raw}");
        m3_wait_settled_cancelled(&service, &run_stop).await;
        assert!(
            fired.load(std::sync::atomic::Ordering::SeqCst),
            "the pre-gate observer must fire before the gate is taken"
        );
        let stop_events = service.run_events(&run_stop);
        assert_eq!(
            terminal_reason(&stop_events),
            "requested",
            "pre-gate stop must settle with the requested reason: {stop_events:?}"
        );
        assert_eq!(
            m3_activation(&setup.config, &setup.db),
            (graph_a.clone(), generation_a),
            "pre-gate stop must write no activation"
        );
        assert_eq!(m3_history_len(&setup.config, &setup.db), 2);
        assert!(
            m5_receipt(&setup.config, &setup.db, &approval_stop).is_none(),
            "pre-gate stop must record no publication receipt"
        );
    }

    // -- Step 6: publish B (upgraded wordcount plus a second pure tool),
    // prove B live, park a run on B, then roll back to A through human
    // approval. The rollback publishes a generation greater than B whose
    // graph identity equals A; the parked B run keeps its pin.
    // The 1.0.0 package stays byte-identical to the baseline and staged
    // candidate packages above (one artifact for this id and version).
    std::fs::write(setup.source.join("dev/wordcount/manifest.yaml"), &manifest).unwrap();
    std::fs::write(setup.source.join("dev/wordcount/tools.rss"), &entry_source).unwrap();
    std::fs::write(setup.source.join("dev/wordcount/tool.yaml"), &tool_yaml).unwrap();
    m4_write_package(
        &setup.source.join("dev/wordcount2"),
        WORDCOUNT_ID,
        "2.0.0",
        "wordcount",
        M4_WORDCOUNT_V2_DESCRIPTION,
        marked_length_source(),
    );
    m4_write_package(
        &setup.source.join("dev/wordcountb"),
        M4_WORDCOUNT_B_ID,
        "1.0.0",
        "wordcountb",
        M4_WORDCOUNT_B_DESCRIPTION,
        wordcount_source(),
    );
    let (graph_b, generation_b, _) = m4_publish_graph(
        &http,
        generation_a,
        &[
            ("dev/wordcount2", WORDCOUNT_ID, "2.0.0"),
            ("dev/wordcountb", M4_WORDCOUNT_B_ID, "1.0.0"),
        ],
    )
    .await;
    assert_eq!(generation_b, generation_a + 1);
    assert_ne!(graph_b, graph_a);
    let requests_b = m4_scripted_run(
        &http,
        &service,
        &session_id,
        "count on B",
        vec![tool_call(
            "m5-wc-b",
            "wordcount",
            json!({"text": "abc def"}),
        )],
    )
    .await;
    let schema_b = tool_by_name(&requests_b[0], "wordcount").clone();
    assert_eq!(schema_b["description"], M4_WORDCOUNT_V2_DESCRIPTION);
    assert_ne!(schema_b, schema_a, "B wordcount schema must differ from A");
    assert!(
        m3_tool_names(&requests_b[0])
            .iter()
            .any(|name| name == "wordcountb"),
        "B must advertise the second pure tool"
    );
    let messages = m4_session_messages(&http, &session_id).await;
    let result_b = tool_result_text(&messages, "m5-wc-b");
    assert!(m4_has_pair(&result_b, "length", 2), "B output: {result_b}");

    let parked_provider = Arc::new(GatedProvider::new());
    service.inject_provider_host(Arc::clone(&parked_provider) as Arc<dyn AgentProviderHost>);
    let run_on_b = m3_create_run(&http, &session_id, "parked on B").await;
    let parked_first = parked_provider
        .wait_for_index(0, Duration::from_secs(60))
        .expect("parked B provider call");
    assert_eq!(
        tool_by_name(&parked_first, "wordcount")["description"],
        M4_WORDCOUNT_V2_DESCRIPTION
    );
    let pin_on_b = run_pin(&setup.config, &setup.db, &run_on_b);
    assert_eq!(pin_on_b["graph_id"], graph_b, "parked run pin: {pin_on_b}");

    let rollback_provider = Arc::new(GatedProvider::new());
    let activation_a = format!("owner-space.{generation_a}");
    let (run_rb, _approval_rb, after_rb) = m4_publish_tool_call(
        &http,
        &service,
        &rollback_provider,
        &session_id,
        "roll back to A",
        "m5-rb-a",
        "plugin_rollback",
        json!({"activation_id": activation_a}),
    )
    .await;
    let after_rb_text = after_rb.to_string();
    let rollback_generation = generation_b + 1;
    assert!(
        m4_has_pair(&after_rb_text, "generation", rollback_generation),
        "rollback must publish the next generation: {after_rb_text}"
    );
    assert!(
        rollback_generation > generation_b,
        "rollback generation must exceed B"
    );
    assert!(
        after_rb_text.contains(&graph_a),
        "rollback receipt must bind graph A: {after_rb_text}"
    );
    assert_eq!(
        m3_activation(&setup.config, &setup.db),
        (graph_a.clone(), rollback_generation),
        "rolled-back pointer must be graph A at a generation greater than B"
    );
    assert_eq!(m4_history(&setup.config, &setup.db).len(), 4);
    rollback_provider.release_final(stop_turn());
    let events_rb = wait_run_terminal(&service, &run_rb).await;
    assert!(
        events_rb
            .iter()
            .any(|event| event["event"] == "run.completed"),
        "rollback run must complete: {events_rb:?}"
    );

    parked_provider.release(tool_call(
        "m5-wc-parked-b",
        "wordcount",
        json!({"text": "abc def"}),
    ));
    let parked_after = parked_provider
        .wait_for_index(1, Duration::from_secs(60))
        .expect("parked B follow-up call");
    assert_eq!(
        tool_by_name(&parked_after, "wordcount")["description"],
        M4_WORDCOUNT_V2_DESCRIPTION,
        "parked B run must keep B schemas call by call"
    );
    assert!(
        m4_has_pair(&parked_after.to_string(), "length", 2),
        "parked B run must still execute B: {parked_after}"
    );
    parked_provider.release_final(stop_turn());
    let events_on_b = wait_run_terminal(&service, &run_on_b).await;
    assert!(
        events_on_b
            .iter()
            .any(|event| event["event"] == "run.completed"),
        "parked B run must complete on its pin: {events_on_b:?}"
    );
    assert_eq!(
        run_pin(&setup.config, &setup.db, &run_on_b),
        pin_on_b,
        "rollback must not rewrite the B pin"
    );

    let requests_after = m4_scripted_run(
        &http,
        &service,
        &session_id,
        "count after rollback to A",
        vec![tool_call(
            "m5-wc-after",
            "wordcount",
            json!({"text": "abc def"}),
        )],
    )
    .await;
    assert_eq!(tool_by_name(&requests_after[0], "wordcount"), &schema_a);
    assert!(
        !m3_tool_names(&requests_after[0])
            .iter()
            .any(|name| name == "wordcountb"),
        "B's extra tool must disappear after rolling back to A"
    );
    let messages = m4_session_messages(&http, &session_id).await;
    let result_after = tool_result_text(&messages, "m5-wc-after");
    assert!(
        m4_has_pair(&result_after, "length", 7),
        "rolled-back output must be A's again: {result_after}"
    );
    assert_eq!(
        tool_result_text(&messages, "m5-wc-b"),
        result_b,
        "history must not be rewritten by the rollback"
    );

    // -- Step 7: close the gateway and reopen the same durable store. The
    // active graph and generation read back identically, and a new run
    // still resolves the tool and persists `data.length = 7`.
    http.close().await;
    let (http, service) = m3_gateway(&setup, true).await;
    assert_eq!(
        m3_activation(&setup.config, &setup.db),
        (graph_a.clone(), rollback_generation),
        "active graph and generation must read back identically after restart"
    );
    assert_eq!(m4_history(&setup.config, &setup.db).len(), 4);
    let requests_restart = m4_scripted_run(
        &http,
        &service,
        &session_id,
        "count after gateway restart",
        vec![tool_call(
            "m5-wc-restart",
            "wordcount",
            json!({"text": "abc def"}),
        )],
    )
    .await;
    assert_eq!(
        tool_by_name(&requests_restart[0], "wordcount")["description"],
        WORDCOUNT_DESCRIPTION,
        "restarted gateway must resolve graph A's wordcount"
    );
    let messages = m4_session_messages(&http, &session_id).await;
    let result_restart = tool_result_text(&messages, "m5-wc-restart");
    assert!(
        m4_has_pair(&result_restart, "length", 7),
        "post-restart run must persist data.length=7: {result_restart}"
    );

    // -- Step 8: HTTP-witnessed `plugin_disable`. Publish a two-extension
    // graph through the operator routes so the disable witness has a
    // surviving extension beside the disabled one, then disable
    // `wordcount` through the agent tool and its HTTP approval. The other
    // extension and the builtin dispatcher must keep working, and the
    // disabled tool must be absent from schema and refused if called.
    let (graph_ab, generation_ab, _) = m4_publish_graph(
        &http,
        rollback_generation,
        &[
            ("dev/wordcount", WORDCOUNT_ID, "1.0.0"),
            ("dev/wordcountb", M4_WORDCOUNT_B_ID, "1.0.0"),
        ],
    )
    .await;
    assert_eq!(generation_ab, rollback_generation + 1);
    let requests_ab = m4_scripted_run(
        &http,
        &service,
        &session_id,
        "count on the two-extension graph",
        vec![tool_call(
            "m5-wc-ab",
            "wordcount",
            json!({"text": "abc def"}),
        )],
    )
    .await;
    let names_ab = m3_tool_names(&requests_ab[0]);
    assert!(
        names_ab.iter().any(|name| name == "wordcount")
            && names_ab.iter().any(|name| name == "wordcountb"),
        "two-extension graph must advertise both tools: {names_ab:?}"
    );

    let disable_provider = Arc::new(GatedProvider::new());
    let (run_dis, approval_dis, after_dis) = m4_publish_tool_call(
        &http,
        &service,
        &disable_provider,
        &session_id,
        "disable wordcount",
        "m5-dis-wc",
        "plugin_disable",
        json!({"tool_name": "wordcount"}),
    )
    .await;
    let disable_generation = generation_ab + 1;
    assert!(
        m4_has_pair(&after_dis.to_string(), "generation", disable_generation),
        "disable must publish the next generation: {after_dis}"
    );
    disable_provider.release_final(stop_turn());
    let events_dis = wait_run_terminal(&service, &run_dis).await;
    assert!(
        events_dis
            .iter()
            .any(|event| event["event"] == "run.completed"),
        "disable run must complete: {events_dis:?}"
    );
    let (disabled_graph, disabled_generation) = m3_activation(&setup.config, &setup.db);
    assert_eq!(disabled_generation, disable_generation);
    assert_ne!(disabled_graph, graph_ab);
    assert_eq!(m4_history(&setup.config, &setup.db).len(), 6);
    let disable_receipt =
        m5_receipt(&setup.config, &setup.db, &approval_dis).expect("disable receipt");
    assert_eq!(disable_receipt["generation"], disable_generation);
    assert_eq!(disable_receipt["graph_id"], disabled_graph);
    // HTTP graph view witness: exactly the surviving extension remains.
    let (status, view, raw) = http
        .request(
            "GET",
            &format!("/v1/plugin-graphs/{disabled_graph}"),
            json!({}),
        )
        .await;
    assert_eq!(status, 200, "disabled graph view: {raw}");
    let extension_names: Vec<&str> = view["contract"]["extensions"]
        .as_array()
        .expect("extension contract")
        .iter()
        .filter_map(|item| item["name"].as_str())
        .collect();
    assert_eq!(
        extension_names,
        vec!["wordcountb"],
        "disabled graph must keep exactly the other extension: {view}"
    );

    // The surviving extension and the builtin dispatcher still execute on
    // fresh runs; the disabled tool is gone from the schema.
    let requests_surv = m4_scripted_run(
        &http,
        &service,
        &session_id,
        "use the surviving extension and the builtin dispatcher",
        vec![
            tool_call("m5-wcb-after", "wordcountb", json!({"text": "abc def"})),
            tool_call(
                "m5-write-after",
                "write_file",
                json!({"path": "after-disable.txt", "content": "native-after-disable"}),
            ),
        ],
    )
    .await;
    let names_surv = m3_tool_names(&requests_surv[0]);
    assert!(
        !names_surv.iter().any(|name| name == "wordcount"),
        "disabled tool must leave the schema: {names_surv:?}"
    );
    assert!(
        names_surv.iter().any(|name| name == "wordcountb"),
        "surviving extension must stay in the schema: {names_surv:?}"
    );
    assert!(
        names_surv.iter().any(|name| name == "write_file"),
        "builtin dispatcher must stay in the schema: {names_surv:?}"
    );
    assert!(
        names_surv.iter().any(|name| name == "plugin_status"),
        "control tools must stay available after a disable: {names_surv:?}"
    );
    let messages = m4_session_messages(&http, &session_id).await;
    let surviving = tool_result_text(&messages, "m5-wcb-after");
    assert!(
        m4_has_pair(&surviving, "length", 7),
        "surviving extension must still execute after the disable: {surviving}"
    );
    let write_block = m4_tool_block_text(&messages, "m5-write-after");
    assert!(
        !write_block.contains("unknown_tool") && !write_block.contains("plugin_tool_not_found"),
        "builtin write_file must dispatch after the disable: {write_block}"
    );
    assert_eq!(
        std::fs::read_to_string(setup.workspace.join("after-disable.txt")).unwrap(),
        "native-after-disable",
        "builtin write_file bytes must land after the disable"
    );

    // Calling the disabled tool is refused and persists no result payload.
    m4_scripted_run(
        &http,
        &service,
        &session_id,
        "call the disabled tool",
        vec![tool_call(
            "m5-wc-disabled",
            "wordcount",
            json!({"text": "abc def"}),
        )],
    )
    .await;
    let messages = m4_session_messages(&http, &session_id).await;
    let disabled_block = m4_tool_block_text(&messages, "m5-wc-disabled");
    assert!(
        !m4_has_pair(&disabled_block, "length", 7),
        "disabled tool must not produce a result payload: {disabled_block}"
    );
    assert!(
        disabled_block.contains("unknown_tool")
            || disabled_block.contains("plugin_tool_not_found")
            || disabled_block.contains("unknown tool"),
        "disabled tool call must be refused as unknown: {disabled_block}"
    );

    // -- Step 9: close the gateway. Receipts for the whole chain stay in
    // the durable store under their request keys (asserted above).
    http.close().await;
}
