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
        .activation_history()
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
        let refused = control.activate_with_receipt(
            binding_b["graph_id"].as_str().unwrap(),
            2,
            &refs_b,
            &receipt_key,
            "different-fingerprint",
            &approval_a,
            &json!({"generation": 3}),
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
