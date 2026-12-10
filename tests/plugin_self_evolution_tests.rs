//! M1+M2: a pure RSS extension is captured with its descriptor, then a new
//! Gateway run discovers it beside the builtin dispatcher and persists the
//! actual VM result. The provider is scripted. Gateway, store, VM, approval,
//! and tools are not.

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use rustscript_agent::build_agent_gateway_app;
use rustscript_agent::plugins::InstallAuthorization;
use rustscript_agent::{
    AdmitRunRequest, AgentGatewayConfig, AgentGatewayState, AgentProviderHost, RunCancellation,
    ScriptedProvider,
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
}

impl GatedProvider {
    fn new() -> Self {
        Self {
            state: Mutex::new(GatedState {
                requests: Vec::new(),
                pending: None,
                released: false,
                close_after: false,
                closed: false,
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
                if cancellation.requested().is_some() || cancellation.deadline_passed() {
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
/// Ordering is the point: the admission deadline is checked *before* the
/// terminal predicate, so a tick at or past `deadline` is an observation
/// timeout even when the store already holds a qualifying `run.completed`.
/// Only a tick strictly inside the window may read and accept a terminal, and
/// the loop checks the deadline before reading events at all.
///
/// Stored terminals also carry `timestamp`, the epoch-millisecond commit
/// instant produced by `domain::timestamp()` (the same clock and unit as the
/// admitted `deadline_at_ms`, see `GatewayEvent::timestamp` in
/// `src/gateway/store.rs`), so a terminal committed after admission is rejected
/// even if the loop happened to read it before its next deadline check. A
/// fixture that omits the stored commit time cannot prove admissibility and is
/// rejected rather than assumed timely.
fn observe_terminal_within_deadline(
    events: &[Value],
    progress: ProviderProgress,
    now: tokio::time::Instant,
    deadline: tokio::time::Instant,
    deadline_at_ms: u64,
) -> Option<ObservedRunTerminal> {
    if now >= deadline {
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
        observe_terminal_within_deadline(&events, progress, deadline, deadline, deadline_at_ms),
        None,
        "a window whose remaining time is now must fail as an observation timeout even when a qualifying run.completed is already stored"
    );
    assert_eq!(
        observe_terminal_within_deadline(
            &events,
            progress,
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
        observe_terminal_within_deadline(&late, progress, now, deadline, deadline_at_ms),
        None,
        "a run.completed committed after the admitted deadline is not an admissible success"
    );
    let on_boundary = completed_run_events(deadline_at_ms);
    assert_eq!(
        observe_terminal_within_deadline(&on_boundary, progress, now, deadline, deadline_at_ms),
        Some(ObservedRunTerminal::Completed),
        "a terminal committed exactly at the deadline still satisfies timestamp <= deadline_at_ms"
    );
    let mut unstamped = completed_run_events(deadline_at_ms - 1);
    for event in &mut unstamped {
        event.as_object_mut().unwrap().remove("timestamp");
    }
    assert_eq!(
        observe_terminal_within_deadline(&unstamped, progress, now, deadline, deadline_at_ms),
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
        observe_terminal_within_deadline(&events, progress, now, deadline, deadline_at_ms),
        Some(ObservedRunTerminal::Completed),
        "a terminal committed before the deadline inside the observation window must still be accepted"
    );
    let insufficient = ProviderProgress {
        entered: 4,
        returned: 3,
    };
    assert_eq!(
        observe_terminal_within_deadline(&events, insufficient, now, deadline, deadline_at_ms),
        None,
        "the deadline bound must not relax the fourth-response success predicate"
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
        if let Some(terminal) = observe_terminal_within_deadline(
            &events,
            progress,
            now,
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
