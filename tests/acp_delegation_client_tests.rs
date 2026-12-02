//! Delegated ACP v1 client contract.
//!
//! These tests drive the real [`DelegatedAcpClient`] against a deterministic
//! local stdio harness. No model, provider, credential or network path is
//! exercised. The harness source is compiled with `rustc` using the
//! `serde_json` rlib already built for this test profile.

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use rustscript_agent::acp::{
    AcpAgentCapabilities, AcpDelegationError, AcpDelegationLaunch, AcpRestoreMethod, AcpStopReason,
    DelegatedAcpClient,
};
use serde_json::Value;
use tokio::time::{Instant, timeout};

#[path = "fixtures/acp/delegation_build.rs"]
mod fixture_build;

const SETUP_BOUND: Duration = Duration::from_secs(20);
const OPERATION_BOUND: Duration = Duration::from_secs(10);
const CLEANUP_BOUND: Duration = Duration::from_secs(7);
static NEXT_TEST: AtomicU64 = AtomicU64::new(0);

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
            "acp-delegation-{label}-{}-{sequence}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("create isolated delegation test root");
        Self { path }
    }

    fn record_path(&self) -> PathBuf {
        self.path.join("events.jsonl")
    }

    fn store_path(&self) -> PathBuf {
        self.path.join("sessions.txt")
    }

    fn workdir(&self) -> PathBuf {
        let path = self.path.join("work");
        fs::create_dir_all(&path).expect("create harness cwd");
        path
    }
}

impl Drop for TestRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn fixture_binary() -> &'static Path {
    static FIXTURE: OnceLock<PathBuf> = OnceLock::new();
    FIXTURE
        .get_or_init(|| {
            let root = assigned_tmp_root().join(format!(
                "acp-delegation-fixture-{}-{}",
                std::process::id(),
                NEXT_TEST.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(&root).expect("create fixture build directory");
            let binary = root.join("delegation_agent");
            fixture_build::compile_delegation_agent(&binary);
            binary
        })
        .as_path()
}

fn args(root: &TestRoot, mode: &str) -> Vec<OsString> {
    vec![
        OsString::from("--events"),
        root.record_path().into_os_string(),
        OsString::from("--store"),
        root.store_path().into_os_string(),
        OsString::from("--mode"),
        OsString::from(mode),
    ]
}

fn with_extra(root: &TestRoot, mode: &str, values: &[&str]) -> Vec<OsString> {
    let mut args = args(root, mode);
    args.extend(values.iter().map(OsString::from));
    args
}

fn launch(root: &TestRoot, args: Vec<OsString>) -> AcpDelegationLaunch {
    AcpDelegationLaunch::new(fixture_binary().to_owned(), args, root.workdir())
        .expect("valid fixture launch")
}

async fn connect(root: &TestRoot, args: Vec<OsString>, budget: Duration) -> DelegatedAcpClient {
    timeout(
        SETUP_BOUND,
        DelegatedAcpClient::connect(launch(root, args), Instant::now() + budget),
    )
    .await
    .expect("connect completes")
    .expect("fixture launches")
}

fn read_events(path: &Path) -> Vec<Value> {
    // The fixture appends one JSON object per line. A read may catch a line that
    // is still being written, so complete lines are parsed and the trailing
    // partial line is ignored; the wait helpers re-read until the fence appears.
    let contents = String::from_utf8_lossy(&fs::read(path).unwrap_or_default()).into_owned();
    let mut events = Vec::new();
    for line in contents.lines().filter(|line| !line.trim().is_empty()) {
        match serde_json::from_str(line) {
            Ok(event) => events.push(event),
            Err(_) => break,
        }
    }
    events
}

fn named<'a>(events: &'a [Value], name: &str) -> Vec<&'a Value> {
    events
        .iter()
        .filter(|event| event.get("event").and_then(Value::as_str) == Some(name))
        .collect()
}

fn count(events: &[Value], name: &str) -> usize {
    named(events, name).len()
}

/// Count frames whose raw JSON-RPC method the fixture recorded as unsupported.
/// The fixture logs every unknown request/notification, including the SDK's
/// automatic `$/cancel_request`, so this observes the actual wire.
fn unsupported_method_count(events: &[Value], method: &str) -> usize {
    named(events, "unsupported_request")
        .iter()
        .filter(|event| event["data"]["method"].as_str() == Some(method))
        .count()
}

fn pid_alive(pid: u32) -> bool {
    // SAFETY: signal 0 only performs an existence/permission check.
    unsafe { libc::kill(pid as libc::pid_t, 0) == 0 }
}

async fn wait_pid_gone(pid: u32) {
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        if !pid_alive(pid) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(!pid_alive(pid), "fixture process {pid} was not reaped");
}

/// Identity of one observed process: PID plus its kernel start time.
///
/// Cleanup is verified through this identity instead of re-running the client's
/// own `/proc` group scan, so a recycled PID cannot pass as the process the test
/// saw and the assertion does not share the oracle it is checking.
#[derive(Debug, Clone, Copy)]
struct StartIdentity {
    pid: u32,
    start_ticks: u64,
}

impl StartIdentity {
    fn capture(pid: u32) -> Option<Self> {
        let fields = proc_stat_fields(pid)?;
        let start_ticks = std::str::from_utf8(fields.get(19)?)
            .ok()?
            .parse::<u64>()
            .ok()?;
        Some(Self { pid, start_ticks })
    }

    /// Alive, non-zombie, and still the same process start.
    fn alive(self) -> bool {
        let Some(fields) = proc_stat_fields(self.pid) else {
            return false;
        };
        let state = fields.first().copied().unwrap_or_default();
        let start = fields
            .get(19)
            .and_then(|field| std::str::from_utf8(field).ok())
            .and_then(|field| field.parse::<u64>().ok());
        start == Some(self.start_ticks) && state != b"Z" && state != b"X"
    }
}

fn proc_stat_fields(pid: u32) -> Option<Vec<&'static [u8]>> {
    // The test only uses this while the test binary runs; leak the stat bytes so
    // the field slices stay simple. Fixture PIDs are few.
    let stat: &'static [u8] = Box::leak(
        fs::read(format!("/proc/{pid}/stat"))
            .ok()?
            .into_boxed_slice(),
    );
    let close = stat.iter().rposition(|byte| *byte == b')')?;
    Some(
        stat[close + 1..]
            .split(|byte| byte.is_ascii_whitespace())
            .filter(|field| !field.is_empty())
            .collect(),
    )
}

async fn wait_identity_gone(identity: StartIdentity) {
    let deadline = Instant::now() + Duration::from_secs(2);
    while identity.alive() {
        if Instant::now() >= deadline {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        !identity.alive(),
        "observed process {} (start {}) is still alive",
        identity.pid,
        identity.start_ticks
    );
}

/// Wait for one fixture event as an observable fence. The wait is bounded; it
/// never orders the test by a fixed sleep.
async fn wait_for_event(path: &Path, name: &str) -> Value {
    let deadline = Instant::now() + SETUP_BOUND;
    loop {
        if let Some(event) = read_events(path)
            .into_iter()
            .find(|event| event.get("event").and_then(Value::as_str) == Some(name))
        {
            return event;
        }
        assert!(
            Instant::now() < deadline,
            "fixture did not record event {name}"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

#[tokio::test]
async fn new_session_returns_peer_id_and_one_new_request() {
    let root = TestRoot::new("new");
    let mut client = connect(&root, args(&root, "normal"), OPERATION_BOUND).await;
    assert_eq!(client.active_count(), 1);
    let pid = client.pid();

    let capabilities: AcpAgentCapabilities = client.initialize().await.expect("initialize");
    assert!(capabilities.resume, "fixture advertises resume");
    assert!(capabilities.load, "fixture advertises load");

    let session_id = client.new_session().await.expect("session/new");
    assert!(
        session_id.starts_with("fixture-session-"),
        "peer-assigned id is returned verbatim"
    );
    let result = client
        .prompt(&session_id, "inspect the fixture")
        .await
        .expect("prompt");
    assert_eq!(result.text, "delegated-reply");
    assert!(!result.truncated);
    assert_eq!(result.stop_reason, AcpStopReason::EndTurn);
    assert_eq!(
        client.prompt_wire_state(),
        Some("written"),
        "the pipe writer, not just SDK publication, delivered the prompt frame"
    );

    let cleanup = client.close().await;
    assert!(cleanup.cleanup_confirmed, "direct child was reaped");
    assert!(cleanup.direct_child_reaped);
    assert!(
        result.completed(&cleanup),
        "end_turn plus cleanup completes"
    );
    wait_pid_gone(pid).await;

    let events = read_events(&root.record_path());
    assert_eq!(count(&events, "initialize"), 1);
    assert_eq!(count(&events, "session/new"), 1);
    assert_eq!(count(&events, "session/resume"), 0);
    assert_eq!(count(&events, "session/load"), 0);
    assert_eq!(count(&events, "session/prompt"), 1);
    assert_eq!(
        count(&events, "session/cancel"),
        0,
        "a matching response consumed before close forbids a late cancel"
    );
    let new = named(&events, "session/new")[0];
    assert_eq!(new["data"]["params"]["mcpServers"], serde_json::json!([]));
    assert_eq!(
        new["data"]["params"]["cwd"],
        root.workdir().to_string_lossy().as_ref()
    );
    let prompt = named(&events, "session/prompt")[0];
    assert_eq!(prompt["data"]["sessionId"], session_id);
    assert_eq!(
        prompt["data"]["prompt"],
        serde_json::json!([{ "type": "text", "text": "inspect the fixture" }])
    );
}

#[tokio::test]
async fn resume_is_preferred_and_reuses_one_bound_id_across_children() {
    let root = TestRoot::new("resume");
    let mut first = connect(
        &root,
        with_extra(&root, "normal", &["--reply", "first-reply"]),
        OPERATION_BOUND,
    )
    .await;
    let first_pid = first.pid();
    first.initialize().await.expect("initialize");
    let session_id = first.new_session().await.expect("session/new");
    assert_eq!(
        first
            .prompt(&session_id, "remember the first task")
            .await
            .expect("first prompt")
            .text,
        "first-reply"
    );
    first.close().await;

    for (index, reply) in ["second-reply", "third-reply"].iter().enumerate() {
        let mut next = connect(
            &root,
            with_extra(&root, "normal", &["--reply", reply]),
            OPERATION_BOUND,
        )
        .await;
        assert_ne!(next.pid(), first_pid, "each delegation owns a new child");
        let capabilities = next.initialize().await.expect("initialize");
        assert!(capabilities.resume);
        assert_eq!(
            next.restore_session(session_id.clone())
                .await
                .expect("restore"),
            AcpRestoreMethod::Resume
        );
        let result = next
            .prompt(&session_id, &format!("continue task {index}"))
            .await
            .expect("restored prompt");
        assert_eq!(result.text, *reply);
        let cleanup = next.close().await;
        assert!(cleanup.cleanup_confirmed);
    }

    let events = read_events(&root.record_path());
    assert_eq!(count(&events, "start"), 3);
    assert_eq!(count(&events, "session/new"), 1);
    assert_eq!(count(&events, "session/resume"), 2);
    assert_eq!(count(&events, "session/load"), 0);
    assert_eq!(count(&events, "session/prompt"), 3);
    for prompt in named(&events, "session/prompt") {
        assert_eq!(prompt["data"]["sessionId"], session_id);
    }
}

#[tokio::test]
async fn load_only_discards_replay_history() {
    let root = TestRoot::new("load");
    let mut first = connect(&root, args(&root, "load_only"), OPERATION_BOUND).await;
    first.initialize().await.expect("initialize");
    let session_id = first.new_session().await.expect("session/new");
    first
        .prompt(&session_id, "create the session")
        .await
        .expect("first prompt");
    first.close().await;

    let mut restored = connect(&root, args(&root, "load_only"), OPERATION_BOUND).await;
    let capabilities = restored.initialize().await.expect("initialize");
    assert!(!capabilities.resume, "load-only fixture has no resume");
    assert!(capabilities.load);
    assert_eq!(
        restored
            .restore_session(session_id.clone())
            .await
            .expect("restore"),
        AcpRestoreMethod::Load
    );
    let result = restored
        .prompt(&session_id, "only the fresh answer")
        .await
        .expect("prompt");
    assert_eq!(result.text, "delegated-reply");
    assert!(
        !result.text.contains("REPLAY-SHOULD-NOT-APPEAR"),
        "load replay must not enter the prompt result"
    );
    restored.close().await;

    let events = read_events(&root.record_path());
    assert_eq!(count(&events, "session/new"), 1);
    assert_eq!(count(&events, "session/resume"), 0);
    assert_eq!(count(&events, "session/load"), 1);
}

#[tokio::test]
async fn restore_without_capability_sends_no_setup_request() {
    let root = TestRoot::new("no-restore");
    let mut client = connect(&root, args(&root, "no_restore"), OPERATION_BOUND).await;
    let capabilities = client.initialize().await.expect("initialize");
    assert!(!capabilities.resume);
    assert!(!capabilities.load);
    assert_eq!(
        client.restore_session("fixture-session-other").await,
        Err(AcpDelegationError::RestoreUnsupported)
    );
    client.close().await;

    let events = read_events(&root.record_path());
    assert_eq!(count(&events, "session/new"), 0);
    assert_eq!(count(&events, "session/resume"), 0);
    assert_eq!(count(&events, "session/load"), 0);
}

#[tokio::test]
async fn restore_failure_does_not_fall_back_to_new_or_load() {
    let root = TestRoot::new("reject-restore");
    let mut first = connect(&root, args(&root, "normal"), OPERATION_BOUND).await;
    first.initialize().await.expect("initialize");
    let session_id = first.new_session().await.expect("session/new");
    first
        .prompt(&session_id, "create")
        .await
        .expect("first prompt");
    first.close().await;

    let mut rejected = connect(&root, args(&root, "reject_restore"), OPERATION_BOUND).await;
    let capabilities = rejected.initialize().await.expect("initialize");
    assert!(capabilities.resume, "restore is advertised but rejected");
    assert_eq!(
        rejected.restore_session(session_id).await,
        Err(AcpDelegationError::RestoreFailed)
    );
    rejected.close().await;

    let events = read_events(&root.record_path());
    assert_eq!(count(&events, "session/new"), 1, "no fresh fallback");
    assert_eq!(count(&events, "session/resume"), 1);
    assert_eq!(count(&events, "session/load"), 0, "no load retry");
}

#[tokio::test]
async fn permission_is_cancelled_and_unsupported_request_is_denied() {
    let permission_root = TestRoot::new("permission");
    let mut client = connect(
        &permission_root,
        with_extra(&permission_root, "normal", &["--permission"]),
        OPERATION_BOUND,
    )
    .await;
    client.initialize().await.expect("initialize");
    let session_id = client.new_session().await.expect("session/new");
    let result = client
        .prompt(&session_id, "request permission")
        .await
        .expect("prompt");
    assert!(result.text.contains("delegated-reply"));
    client.close().await;
    let events = read_events(&permission_root.record_path());
    let responses = named(&events, "permission_response");
    assert_eq!(responses.len(), 1);
    assert_eq!(
        responses[0]["data"]["result"]["outcome"],
        serde_json::json!({ "outcome": "cancelled" }),
        "permission is answered with the protocol cancellation outcome"
    );
    let unsupported_root = TestRoot::new("unsupported");
    let sentinel = unsupported_root.path.join("sentinel-must-not-exist");
    let mut client = connect(
        &unsupported_root,
        with_extra(
            &unsupported_root,
            "normal",
            &["--unsupported", "--sentinel", sentinel.to_str().unwrap()],
        ),
        OPERATION_BOUND,
    )
    .await;
    client.initialize().await.expect("initialize");
    let session_id = client.new_session().await.expect("session/new");
    client
        .prompt(&session_id, "call an unsupported client method")
        .await
        .expect("prompt");
    client.close().await;
    assert!(
        !sentinel.exists(),
        "unsupported callback had no side effect"
    );
    let events = read_events(&unsupported_root.record_path());
    let responses = named(&events, "unsupported_response");
    assert_eq!(responses.len(), 1);
    assert_eq!(
        responses[0]["data"]["error"]["code"],
        serde_json::json!(-32601),
        "unsupported client request is denied with method-not-found"
    );
}

#[tokio::test]
async fn prompt_text_is_truncated_on_a_utf8_boundary() {
    let root = TestRoot::new("utf8");
    let mut client = connect(
        &root,
        with_extra(&root, "normal", &["--utf8-cut"]),
        OPERATION_BOUND,
    )
    .await;
    client.initialize().await.expect("initialize");
    let session_id = client.new_session().await.expect("session/new");
    let result = client
        .prompt(&session_id, "return a large answer")
        .await
        .expect("prompt");
    assert!(result.truncated, "overflow is explicit");
    assert_eq!(result.text.len(), 32_766);
    assert!(result.text.bytes().all(|byte| byte == b'a'));
    assert!(!result.text.contains('€'));
    client.close().await;
}

#[tokio::test]
async fn late_update_after_prompt_response_is_not_collected() {
    let root = TestRoot::new("late");
    let mut client = connect(
        &root,
        with_extra(
            &root,
            "normal",
            &[
                "--reply",
                "authoritative",
                "--late",
                "LATE-SHOULD-NOT-APPEAR",
            ],
        ),
        OPERATION_BOUND,
    )
    .await;
    client.initialize().await.expect("initialize");
    let session_id = client.new_session().await.expect("session/new");
    let result = client
        .prompt(&session_id, "answer once")
        .await
        .expect("prompt");
    assert_eq!(result.text, "authoritative");
    assert!(!result.text.contains("LATE-SHOULD-NOT-APPEAR"));
    client.close().await;
}

#[tokio::test]
async fn long_update_stream_is_consumed_inline_and_truncated() {
    let root = TestRoot::new("long-stream");
    let mut client = connect(
        &root,
        with_extra(
            &root,
            "normal",
            &["--flood", "200", "--flood-bytes", "32768"],
        ),
        OPERATION_BOUND,
    )
    .await;
    client.initialize().await.expect("initialize");
    let session_id = client.new_session().await.expect("session/new");
    let result = client
        .prompt(&session_id, "long stream")
        .await
        .expect("a ready consumer accepts more than 64 updates");
    assert!(result.truncated, "output overflow is explicit");
    assert_eq!(result.text.len(), 32 * 1024);
    assert_eq!(result.stop_reason, AcpStopReason::EndTurn);
    let (peak, _, _, _) = client.ingress_diagnostics();
    assert_eq!(
        peak, 1,
        "only the matching response is ever handed to the SDK unconsumed"
    );
    let cleanup = client.close().await;
    assert!(cleanup.cleanup_confirmed);
}

#[tokio::test]
async fn oversized_frame_terminates_before_sdk_dispatch() {
    let root = TestRoot::new("big-frame");
    let mut client = connect(
        &root,
        with_extra(&root, "normal", &["--big-frame"]),
        OPERATION_BOUND,
    )
    .await;
    assert_eq!(
        client.initialize().await,
        Err(AcpDelegationError::FrameTooLarge)
    );
    let cleanup = client.close().await;
    assert!(cleanup.cleanup_confirmed);
}

#[tokio::test]
async fn stubborn_child_is_cleaned_within_the_cleanup_budget() {
    let root = TestRoot::new("stubborn");
    let mut client = connect(
        &root,
        with_extra(&root, "normal", &["--stubborn"]),
        Duration::from_millis(700),
    )
    .await;
    let pid = client.pid();
    client.initialize().await.expect("initialize");
    let session_id = client.new_session().await.expect("session/new");
    let started = Instant::now();
    assert_eq!(
        client.prompt(&session_id, "never answer").await,
        Err(AcpDelegationError::DeadlineExceeded)
    );
    let cleanup = client.close().await;
    assert!(cleanup.cleanup_confirmed);
    assert!(
        started.elapsed() < CLEANUP_BOUND,
        "cleanup stays inside the separate absolute budget"
    );
    wait_pid_gone(pid).await;
}

#[tokio::test]
async fn dropping_the_client_hands_cleanup_to_the_owned_supervisor() {
    let root = TestRoot::new("drop");
    let mut client = connect(
        &root,
        with_extra(&root, "normal", &["--stubborn"]),
        OPERATION_BOUND,
    )
    .await;
    let pid = client.pid();
    client.initialize().await.expect("initialize");
    let session_id = client.new_session().await.expect("session/new");
    let event_path = root.record_path();
    {
        let prompt = client.prompt(&session_id, "hold until cancellation");
        tokio::pin!(prompt);
        tokio::select! {
            result = &mut prompt => panic!("stubborn prompt unexpectedly completed: {result:?}"),
            // Observable fence: the fixture recorded the prompt only after the
            // frame reached its stdin, so publication definitely happened.
            _ = wait_for_event(&event_path, "session/prompt") => {}
        }
    }
    drop(client);
    wait_pid_gone(pid).await;
    let events = read_events(&root.record_path());
    assert_eq!(count(&events, "session/prompt"), 1);
    assert_eq!(
        count(&events, "session/cancel"),
        1,
        "drop requests session cancellation before process cleanup"
    );
}

#[tokio::test]
async fn crash_reports_harness_exit_and_reaps_the_child() {
    let root = TestRoot::new("crash");
    let mut client = connect(
        &root,
        with_extra(&root, "normal", &["--crash"]),
        OPERATION_BOUND,
    )
    .await;
    let pid = client.pid();
    client.initialize().await.expect("initialize");
    let session_id = client.new_session().await.expect("session/new");
    assert!(matches!(
        client.prompt(&session_id, "crash").await,
        Err(AcpDelegationError::PromptFailed | AcpDelegationError::HarnessExited)
    ));
    let cleanup = client.close().await;
    assert!(cleanup.cleanup_confirmed);
    assert_eq!(
        cleanup.exit_status.and_then(|status| status.code()),
        Some(3)
    );
    wait_pid_gone(pid).await;
}

#[tokio::test]
async fn prompt_requires_the_matching_session_and_runs_once() {
    let root = TestRoot::new("one-prompt");
    let mut client = connect(&root, args(&root, "normal"), OPERATION_BOUND).await;
    client.initialize().await.expect("initialize");
    let session_id = client.new_session().await.expect("session/new");
    assert_eq!(
        client.prompt("fixture-session-other", "wrong").await,
        Err(AcpDelegationError::SessionMismatch)
    );
    let result = client
        .prompt(&session_id, "the only prompt")
        .await
        .expect("first prompt");
    assert_eq!(result.stop_reason, AcpStopReason::EndTurn);
    assert_eq!(
        client.prompt(&session_id, "second prompt").await,
        Err(AcpDelegationError::InvalidPhase)
    );
    client.close().await;
    let events = read_events(&root.record_path());
    assert_eq!(count(&events, "session/prompt"), 1);
}

#[tokio::test]
async fn cancelled_stop_reason_is_preserved() {
    let root = TestRoot::new("cancelled-reason");
    let mut client = connect(
        &root,
        with_extra(&root, "normal", &["--stop-reason", "cancelled"]),
        OPERATION_BOUND,
    )
    .await;
    client.initialize().await.expect("initialize");
    let session_id = client.new_session().await.expect("session/new");
    let result = client
        .prompt(&session_id, "return cancelled")
        .await
        .expect("prompt");
    assert_eq!(result.stop_reason, AcpStopReason::Cancelled);
    client.close().await;
}

#[tokio::test]
async fn process_group_descendant_is_terminated() {
    let root = TestRoot::new("group");
    let mut client = connect(
        &root,
        with_extra(&root, "normal", &["--descendant"]),
        OPERATION_BOUND,
    )
    .await;
    let leader = StartIdentity::capture(client.pid()).expect("leader identity");
    // Capture the descendant before any cleanup can start: its identity is
    // independent of the client's own `/proc` group scan.
    let descendant_pid = wait_for_event(&root.record_path(), "descendant").await["data"]["pid"]
        .as_u64()
        .expect("descendant pid") as u32;
    let descendant = StartIdentity::capture(descendant_pid).expect("descendant identity");
    assert!(descendant.alive(), "descendant is running before cleanup");
    client.initialize().await.expect("initialize");
    let session_id = client.new_session().await.expect("session/new");
    client
        .prompt(&session_id, "spawn a descendant")
        .await
        .expect("prompt");
    let cleanup = client.close().await;
    assert!(cleanup.cleanup_confirmed);
    wait_identity_gone(descendant).await;
    wait_identity_gone(leader).await;
}

#[tokio::test]
async fn long_byte_stream_is_consumed_inline_and_truncated() {
    let root = TestRoot::new("long-byte-stream");
    let mut client = connect(
        &root,
        with_extra(
            &root,
            "normal",
            &["--flood", "200", "--flood-bytes", "60000"],
        ),
        OPERATION_BOUND,
    )
    .await;
    client.initialize().await.expect("initialize");
    let session_id = client.new_session().await.expect("session/new");
    let result = client
        .prompt(&session_id, "twelve megabyte stream")
        .await
        .expect("consumed text is released, not charged cumulatively");
    assert!(result.truncated);
    assert_eq!(result.text.len(), 32 * 1024);
    assert_eq!(client.ingress_diagnostics().0, 1);
    let cleanup = client.close().await;
    assert!(cleanup.cleanup_confirmed);
}

#[tokio::test]
async fn unrelated_and_mismatched_responses_do_not_seal_prompt_text() {
    let root = TestRoot::new("decoy");
    let mut client = connect(
        &root,
        with_extra(
            &root,
            "normal",
            &[
                "--decoy",
                "--reply",
                "REAL",
                "--late",
                "LATE-SHOULD-NOT-APPEAR",
            ],
        ),
        OPERATION_BOUND,
    )
    .await;
    client.initialize().await.expect("initialize");
    let session_id = client.new_session().await.expect("session/new");
    let result = client
        .prompt(&session_id, "answer through decoys")
        .await
        .expect("prompt");
    assert_eq!(
        result.text, "P-S-REAL",
        "only the response carrying the prompt id closes the text phase"
    );
    assert!(!result.text.contains("LATE-SHOULD-NOT-APPEAR"));
    let cleanup = client.close().await;
    assert!(cleanup.cleanup_confirmed);
}

#[tokio::test]
async fn non_v1_handshake_is_rejected() {
    let root = TestRoot::new("protocol-version");
    let mut client = connect(
        &root,
        with_extra(&root, "normal", &["--protocol-version", "2"]),
        OPERATION_BOUND,
    )
    .await;
    assert_eq!(
        client.initialize().await,
        Err(AcpDelegationError::ProtocolVersion)
    );
    let cleanup = client.close().await;
    assert!(cleanup.cleanup_confirmed);
}

#[tokio::test]
async fn wrong_session_and_malformed_updates_are_ignored() {
    let root = TestRoot::new("bad-update");
    let mut client = connect(
        &root,
        with_extra(&root, "normal", &["--bad-update", "--reply", "REAL"]),
        OPERATION_BOUND,
    )
    .await;
    client.initialize().await.expect("initialize");
    let session_id = client.new_session().await.expect("session/new");
    let result = client
        .prompt(&session_id, "ignore bad updates")
        .await
        .expect("prompt");
    assert_eq!(result.text, "VALID-REAL");
    assert!(!result.text.contains("WRONG-SESSION"));
    client.close().await;
}

#[tokio::test]
async fn terminal_callback_is_rejected_without_side_effect() {
    let root = TestRoot::new("terminal");
    let sentinel = root.path.join("terminal-side-effect-must-not-exist");
    let mut client = connect(
        &root,
        with_extra(
            &root,
            "normal",
            &["--terminal", "--sentinel", sentinel.to_str().unwrap()],
        ),
        OPERATION_BOUND,
    )
    .await;
    client.initialize().await.expect("initialize");
    let session_id = client.new_session().await.expect("session/new");
    let result = client
        .prompt(&session_id, "create a terminal")
        .await
        .expect("prompt");
    assert_eq!(result.text, "delegated-reply");
    client.close().await;
    assert!(
        !sentinel.exists(),
        "rejected terminal callback had no side effect"
    );
    let events = read_events(&root.record_path());
    let responses = named(&events, "terminal_response");
    assert_eq!(responses.len(), 1);
    assert_eq!(
        responses[0]["data"]["error"]["code"],
        serde_json::json!(-32601),
        "terminal callback is denied with method-not-found"
    );
}

#[tokio::test]
async fn permission_burst_is_rejected_without_backlog() {
    let root = TestRoot::new("permission-burst");
    let mut client = connect(
        &root,
        with_extra(&root, "normal", &["--permission-flood", "128"]),
        OPERATION_BOUND,
    )
    .await;
    client.initialize().await.expect("initialize");
    let session_id = client.new_session().await.expect("session/new");
    let result = client
        .prompt(&session_id, "ask many times")
        .await
        .expect("prompt");
    assert_eq!(result.text, "delegated-reply");
    let (peak, permissions, rejected, _) = client.ingress_diagnostics();
    assert_eq!(peak, 1, "request handling never queues in the SDK path");
    assert_eq!(permissions, 128);
    assert_eq!(rejected, 0);
    let cleanup = client.close().await;
    assert!(cleanup.cleanup_confirmed);
    let events = read_events(&root.record_path());
    let responses = named(&events, "permission_response");
    assert_eq!(responses.len(), 128);
    for response in responses {
        assert_eq!(
            response["data"]["result"]["outcome"],
            serde_json::json!({ "outcome": "cancelled" })
        );
    }
}

#[tokio::test]
async fn mixed_burst_never_queues_frames_in_the_sdk_ingress() {
    let root = TestRoot::new("mixed-burst");
    let mut client = connect(
        &root,
        with_extra(
            &root,
            "normal",
            &[
                "--bad-update",
                "--decoy",
                "--reply",
                "REAL",
                "--flood",
                "200",
                "--flood-bytes",
                "8192",
                "--late",
                "LATE-SHOULD-NOT-APPEAR",
            ],
        ),
        OPERATION_BOUND,
    )
    .await;
    client.initialize().await.expect("initialize");
    let session_id = client.new_session().await.expect("session/new");
    let result = client
        .prompt(&session_id, "mixed burst")
        .await
        .expect("prompt");
    assert!(result.truncated);
    assert!(
        result.text.starts_with("VALID-P-S-"),
        "updates before the matching response keep their wire order"
    );
    assert!(!result.text.contains("WRONG-SESSION"));
    assert!(!result.text.contains("LATE-SHOULD-NOT-APPEAR"));
    let (peak, _, _, ignored) = client.ingress_diagnostics();
    assert_eq!(
        peak, 1,
        "200+ valid and invalid frames never accumulate in the SDK ingress"
    );
    assert_eq!(
        ignored, 3,
        "wrong-session and two malformed updates ignored"
    );
    let cleanup = client.close().await;
    assert!(cleanup.cleanup_confirmed);
}

#[tokio::test]
async fn leader_exit_first_and_lingering_group_member_is_force_terminated() {
    let root = TestRoot::new("group-forced");
    let mut client = connect(
        &root,
        with_extra(
            &root,
            "normal",
            &["--exit-after-prompt", "--group-helper", "3"],
        ),
        OPERATION_BOUND,
    )
    .await;
    let helper = StartIdentity::capture(
        wait_for_event(&root.record_path(), "group_helper").await["data"]["pid"]
            .as_u64()
            .expect("group helper pid") as u32,
    )
    .expect("group helper identity");
    assert!(helper.alive(), "helper is running before cleanup");
    client.initialize().await.expect("initialize");
    let session_id = client.new_session().await.expect("session/new");
    client
        .prompt(&session_id, "answer then exit")
        .await
        .expect("prompt");
    let started = Instant::now();
    let cleanup = client.close().await;
    assert!(
        cleanup.cleanup_confirmed,
        "cleanup only completes once the group is gone"
    );
    assert!(cleanup.group_signal_sent);
    assert!(
        cleanup.forced,
        "a member that ignores TERM requires the forced group termination path"
    );
    assert_ne!(
        helper.start_ticks, 0,
        "identity was captured from the kernel"
    );
    wait_identity_gone(helper).await;
    assert!(
        started.elapsed() < CLEANUP_BOUND,
        "group termination stays inside the shared absolute budget"
    );
}

#[tokio::test]
async fn self_exiting_group_member_is_given_a_term_grace() {
    let root = TestRoot::new("group-grace");
    let marker = root.path.join("helper-exited");
    let mut client = connect(
        &root,
        with_extra(
            &root,
            "normal",
            &[
                "--exit-after-prompt",
                "--group-helper",
                "0.9",
                "--helper-marker",
                marker.to_str().unwrap(),
            ],
        ),
        OPERATION_BOUND,
    )
    .await;
    let helper = StartIdentity::capture(
        wait_for_event(&root.record_path(), "group_helper").await["data"]["pid"]
            .as_u64()
            .expect("group helper pid") as u32,
    )
    .expect("group helper identity");
    client.initialize().await.expect("initialize");
    let session_id = client.new_session().await.expect("session/new");
    client
        .prompt(&session_id, "answer then exit")
        .await
        .expect("prompt");
    let cleanup = client.close().await;
    assert!(cleanup.cleanup_confirmed);
    wait_identity_gone(helper).await;
    assert!(
        marker.exists(),
        "the leader-exit-first path must not force-kill a member inside its TERM grace"
    );
}

#[tokio::test]
async fn close_interrupts_a_pending_setup_request() {
    let root = TestRoot::new("hang-setup");
    let mut client = connect(
        &root,
        with_extra(&root, "normal", &["--hang-setup"]),
        Duration::from_secs(30),
    )
    .await;
    let leader = StartIdentity::capture(client.pid()).expect("leader identity");
    client.initialize().await.expect("initialize");
    let mut setup = Box::pin(client.new_session());
    let event_path = root.record_path();
    let barrier = wait_for_event(&event_path, "session/new");
    tokio::pin!(barrier);
    tokio::select! {
        result = &mut setup => panic!("setup unexpectedly completed: {result:?}"),
        event = &mut barrier => {
            assert_eq!(event["data"]["attempt"], serde_json::json!(1));
        }
    }
    // The setup request is in flight and will never be answered. Abandon the
    // caller's wait; the supervisor still owns the child.
    drop(setup);
    let observer = client.cleanup_observer();
    assert_eq!(observer.active(), 1);
    assert!(observer.latest().is_none());

    let capacity = observer.clone();
    let started = Instant::now();
    let cleanup = client.close().await;
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "close must interrupt a pending setup instead of waiting for the run deadline"
    );
    assert!(
        cleanup.cleanup_confirmed,
        "the owned group is reaped within the shared budget: {cleanup:?}"
    );

    let final_report = observer
        .wait_for_cleanup()
        .await
        .expect("supervisor published final cleanup evidence");
    assert!(final_report.cleanup_confirmed);
    assert_eq!(
        capacity.active(),
        0,
        "the slot is released only after proof"
    );
    wait_identity_gone(leader).await;

    let events = read_events(&root.record_path());
    assert_eq!(count(&events, "session/new"), 1, "no setup retry");
    assert_eq!(
        count(&events, "session/prompt"),
        0,
        "shutdown never prompts without a session"
    );
}

#[tokio::test]
async fn cleanup_observer_confirms_after_the_client_is_dropped() {
    let root = TestRoot::new("observer");
    let mut client = connect(
        &root,
        with_extra(
            &root,
            "normal",
            &["--exit-after-prompt", "--group-helper", "2.5"],
        ),
        OPERATION_BOUND,
    )
    .await;
    let leader = StartIdentity::capture(client.pid()).expect("leader identity");
    let helper = StartIdentity::capture(
        wait_for_event(&root.record_path(), "group_helper").await["data"]["pid"]
            .as_u64()
            .expect("group helper pid") as u32,
    )
    .expect("group helper identity");
    assert!(helper.alive(), "the helper delays the group cleanup");
    client.initialize().await.expect("initialize");
    let session_id = client.new_session().await.expect("session/new");
    client
        .prompt(&session_id, "answer then exit")
        .await
        .expect("prompt");

    let observer = client.cleanup_observer();
    drop(client);
    assert_eq!(
        observer.active(),
        1,
        "the slot stays charged while the owned group is still alive"
    );
    assert!(
        observer.latest().is_none(),
        "no cleanup evidence exists before the group is reaped"
    );

    let capacity = observer.clone();
    let report = observer
        .wait_for_cleanup()
        .await
        .expect("supervisor published final cleanup evidence");
    assert!(report.cleanup_confirmed);
    assert_eq!(capacity.active(), 0, "the slot follows the final proof");
    wait_identity_gone(helper).await;
    wait_identity_gone(leader).await;
}

#[tokio::test]
async fn abandoned_setup_wait_does_not_leak_ingress_quota() {
    let root = TestRoot::new("quota-release");
    let fence = root.path.join("release-first-new");
    let mut client = connect(
        &root,
        with_extra(
            &root,
            "normal",
            &["--reject-first-new", "--fence", fence.to_str().unwrap()],
        ),
        OPERATION_BOUND,
    )
    .await;
    client.initialize().await.expect("initialize");

    let mut first = Box::pin(client.new_session());
    let event_path = root.record_path();
    let barrier = wait_for_event(&event_path, "session/new");
    tokio::pin!(barrier);
    tokio::select! {
        result = &mut first => panic!("first setup unexpectedly completed: {result:?}"),
        _ = &mut barrier => {}
    }
    // Abandon the caller's wait while the response is still in flight.
    drop(first);
    // Observable fence: the fixture answers only after this file appears.
    fs::write(&fence, b"go").expect("release the fixture response");

    let session_id = client
        .new_session()
        .await
        .expect("a later setup is not charged for the abandoned response");
    assert_eq!(
        client.ingress_diagnostics().0,
        1,
        "the actor released the consumed protocol-error response"
    );
    let result = client
        .prompt(&session_id, "the connection stays usable")
        .await
        .expect("prompt");
    assert_eq!(result.text, "delegated-reply");
    assert!(client.close().await.cleanup_confirmed);
}

#[tokio::test]
async fn cancelled_before_publication_sends_no_prompt_and_no_cancel() {
    let root = TestRoot::new("pre-publish-stop");
    let mut client = connect(&root, args(&root, "normal"), OPERATION_BOUND).await;
    client.initialize().await.expect("initialize");
    let session_id = client.new_session().await.expect("session/new");

    // Establish the shutdown decision before the prompt command is submitted.
    // Whether the actor observes the watch first or the queued command first,
    // the pre-publication gate must refuse to enqueue the prompt.
    client.request_shutdown();
    let result = client
        .prompt(&session_id, "must never reach the harness")
        .await;
    assert!(
        result.is_err(),
        "a decided stop must refuse publication: {result:?}"
    );
    assert_eq!(
        client.prompt_wire_state(),
        None,
        "no prompt frame may be armed for an unpublished prompt"
    );

    let cleanup = client.close().await;
    assert!(cleanup.cleanup_confirmed);
    let events = read_events(&root.record_path());
    assert_eq!(count(&events, "session/prompt"), 0, "zero wire prompts");
    assert_eq!(count(&events, "session/cancel"), 0, "zero cancels");
}

#[tokio::test]
async fn deadline_before_publication_sends_no_prompt_and_no_cancel() {
    let root = TestRoot::new("pre-publish-deadline");
    // Build/resolve the fixture and its cwd before starting the clock, so the
    // absolute deadline measures only the ACP connection, not test setup.
    let launch = launch(&root, args(&root, "normal"));
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut client = timeout(SETUP_BOUND, DelegatedAcpClient::connect(launch, deadline))
        .await
        .expect("connect completes")
        .expect("fixture launches");
    client.initialize().await.expect("initialize");
    let session_id = client.new_session().await.expect("session/new");

    // Wait for the actual absolute deadline instead of guessing a duration.
    tokio::time::sleep_until(deadline).await;
    let result = client
        .prompt(&session_id, "must not be published after the deadline")
        .await;
    assert!(
        matches!(
            result,
            Err(AcpDelegationError::DeadlineExceeded | AcpDelegationError::Closed)
        ),
        "expired deadline is reported without a prompt: {result:?}"
    );
    assert_eq!(client.prompt_wire_state(), None);

    let cleanup = client.close().await;
    assert!(cleanup.cleanup_confirmed);
    let events = read_events(&root.record_path());
    assert_eq!(count(&events, "session/prompt"), 0);
    assert_eq!(count(&events, "session/cancel"), 0);
}

#[tokio::test]
async fn published_prompt_still_outstanding_sends_exactly_one_cancel() {
    let root = TestRoot::new("published-cancel");
    let mut client = connect(
        &root,
        with_extra(&root, "normal", &["--stubborn"]),
        OPERATION_BOUND,
    )
    .await;
    client.initialize().await.expect("initialize");
    let session_id = client.new_session().await.expect("session/new");
    let event_path = root.record_path();
    {
        let prompt = client.prompt(&session_id, "hold the turn");
        tokio::pin!(prompt);
        tokio::select! {
            result = &mut prompt => panic!("stubborn prompt unexpectedly completed: {result:?}"),
            // The fixture records the prompt only after its stdin received the
            // complete frame, so this fence proves publication and delivery.
            _ = wait_for_event(&event_path, "session/prompt") => {}
        }
    }
    // The caller's wait is withdrawn here while the turn is still outstanding.
    let cleanup = client.close().await;
    assert!(cleanup.cleanup_confirmed);
    let events = read_events(&root.record_path());
    assert_eq!(count(&events, "session/prompt"), 1, "one published attempt");
    assert_eq!(
        count(&events, "session/cancel"),
        1,
        "a published outstanding prompt gets exactly one cancel"
    );
    assert_eq!(
        unsupported_method_count(&events, "$/cancel_request"),
        0,
        "the SDK's deferred automatic cancellation must not reach the wire"
    );
}

#[tokio::test]
async fn unconfirmed_bounded_close_completes_through_the_observer() {
    let root = TestRoot::new("bounded-close");
    let mut client = connect(
        &root,
        with_extra(
            &root,
            "normal",
            &["--exit-after-prompt", "--group-helper", "2.5"],
        ),
        OPERATION_BOUND,
    )
    .await;
    let leader = StartIdentity::capture(client.pid()).expect("leader identity");
    let helper = StartIdentity::capture(
        wait_for_event(&root.record_path(), "group_helper").await["data"]["pid"]
            .as_u64()
            .expect("group helper pid") as u32,
    )
    .expect("group helper identity");
    assert!(helper.alive(), "the helper delays group termination");
    client.initialize().await.expect("initialize");
    let session_id = client.new_session().await.expect("session/new");
    client
        .prompt(&session_id, "answer then exit")
        .await
        .expect("prompt");

    let observer = client.cleanup_observer();
    // The group helper ignores SIGTERM for 2.5s, so a 50ms close cannot have
    // observed termination; the default production wait is unchanged.
    let report = client.close_with_wait(Duration::from_millis(50)).await;
    assert!(
        !report.cleanup_confirmed,
        "bounded close must return unconfirmed evidence: {report:?}"
    );
    assert_eq!(
        observer.active(),
        1,
        "the supervisor keeps capacity until cleanup is proven"
    );
    assert!(observer.latest().is_none());

    let final_report = observer
        .clone()
        .wait_for_cleanup()
        .await
        .expect("supervisor published final cleanup evidence");
    assert!(final_report.cleanup_confirmed);
    assert_eq!(observer.active(), 0, "the slot follows the final proof");
    wait_identity_gone(helper).await;
    wait_identity_gone(leader).await;
}

/// A clean close must really close our stdin write end. The benign fixture
/// records `stdin_eof` only after the pipe returns EOF and then exits zero, so
/// this proves the natural-exit window runs before any group signal instead of
/// relying on a flag or on the supervisor task dropping its last handle later.
#[tokio::test]
async fn clean_close_closes_stdin_and_the_harness_exits_on_eof() {
    let root = TestRoot::new("eof");
    let mut client = connect(&root, args(&root, "normal"), OPERATION_BOUND).await;
    let pid = client.pid();
    client.initialize().await.expect("initialize");
    let session_id = client.new_session().await.expect("session/new");
    let result = client
        .prompt(&session_id, "answer exactly once")
        .await
        .expect("prompt");
    assert_eq!(result.text, "delegated-reply");

    let cleanup = client.close().await;
    assert!(
        cleanup.cleanup_confirmed,
        "cleanup was confirmed: {cleanup:?}"
    );
    assert_eq!(
        cleanup.exit_status.and_then(|status| status.code()),
        Some(0),
        "the harness exited normally on EOF, not on a group signal: {cleanup:?}"
    );
    wait_pid_gone(pid).await;

    let events = read_events(&root.record_path());
    assert_eq!(count(&events, "session/prompt"), 1);
    assert_eq!(
        count(&events, "stdin_eof"),
        1,
        "our stdin write end was actually closed before the group was terminated"
    );
    assert_eq!(
        events.last().and_then(|event| event["event"].as_str()),
        Some("stdin_eof"),
        "EOF is observed after the prompt and immediately before natural exit"
    );
}
