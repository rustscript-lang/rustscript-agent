//! Sol blocker regressions for the provider-free MCP tool core.
//!
//! These tests exercise the public executor and capability surfaces without
//! provider configuration. They cover lifetime admission bounds, process
//! table bounds, shutdown/effect cancellation, output-cap safety, and the
//! retained-workspace binding.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use rustscript_agent::capabilities::{
    ApprovalGate, CancellationFlag, CapabilityLifecycle, CapabilityOwner, CapabilityRisk,
    DurableStarted, DurableToolLifecycle, FilesystemCapability, FilesystemLimits, LifecycleClock,
    LifecycleError, LifecycleLimits, NeverCancelled, PrepareMetadata, PrepareOutcome, SystemClock,
    TokenIssuer, UuidIssuer,
};
use rustscript_agent::mcp::ToolProfile;
use rustscript_agent::mcp::executor::{
    McpToolExecutor, McpToolExecutorConfig, McpToolExecutorError,
};
use serde_json::json;

static NEXT_FIXTURE: AtomicU64 = AtomicU64::new(0);

struct Fixture {
    parent: PathBuf,
    root: PathBuf,
}

impl Fixture {
    fn new(label: &str) -> Self {
        let sequence = NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed);
        let parent = std::env::temp_dir().join(format!(
            "mcp-hardening-{label}-{}-{sequence}",
            std::process::id()
        ));
        let root = parent.join("workspace");
        fs::create_dir_all(&root).expect("create hardening fixture");
        Self { parent, root }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.parent);
    }
}

fn executor(root: &Path) -> McpToolExecutor {
    McpToolExecutor::new(McpToolExecutorConfig::new(root))
        .unwrap_or_else(|error| panic!("construct executor: {error}"))
}

fn read(
    executor: &McpToolExecutor,
    call_id: &str,
) -> Result<rustscript_agent::ToolResult, McpToolExecutorError> {
    executor.execute_tool(Some(call_id), "read_file", &json!({"path": "hello.txt"}))
}

#[test]
fn invalid_requests_do_not_consume_call_identities() {
    let fixture = Fixture::new("invalid-ids");
    fs::write(fixture.root.join("hello.txt"), "hello\n").expect("write hello");
    let executor = executor(&fixture.root);

    let unknown = executor
        .execute_tool(Some("reusable-id"), "not_a_tool", &json!({}))
        .expect_err("unknown tool");
    assert!(matches!(unknown, McpToolExecutorError::UnknownTool { .. }));

    let invalid = executor
        .execute_tool(Some("reusable-id"), "read_file", &json!({}))
        .expect_err("invalid arguments");
    assert!(matches!(
        invalid,
        McpToolExecutorError::InvalidArguments { .. }
    ));

    let read_only = McpToolExecutor::new(
        McpToolExecutorConfig::new(&fixture.root).with_profile(ToolProfile::ReadOnly),
    )
    .expect("read-only executor");
    let disabled = read_only
        .execute_tool(
            Some("reusable-id"),
            "write_file",
            &json!({"path": "x", "content": "y"}),
        )
        .expect_err("disabled tool");
    assert!(matches!(
        disabled,
        McpToolExecutorError::DisabledTool { .. }
    ));

    let accepted = read(&executor, "reusable-id").expect("schema-valid request may reuse the id");
    assert!(accepted.ok, "result={accepted:?}");
}

#[test]
fn lifetime_quota_rejection_does_not_retain_the_rejected_call_id() {
    let fixture = Fixture::new("quota-id");
    fs::write(fixture.root.join("hello.txt"), "hello\n").expect("write hello");
    let executor =
        McpToolExecutor::new(McpToolExecutorConfig::new(&fixture.root).with_max_tool_calls(1))
            .expect("construct executor");
    let first = read(&executor, "admitted-call").expect("first admitted call");
    assert!(first.ok);

    let over = read(&executor, "quota-call").expect_err("hard admission quota must reject");
    assert_eq!(over.code(), "call_quota_exhausted", "error={over:?}");
    let retry = read(&executor, "quota-call").expect_err("rejected id must stay reusable");
    assert_eq!(
        retry.code(),
        "call_quota_exhausted",
        "rejected call id must not become a duplicate: {retry:?}"
    );
}

#[test]
fn concurrent_admission_never_exceeds_the_lifetime_bound() {
    let fixture = Fixture::new("concurrent-admission");
    fs::write(fixture.root.join("hello.txt"), "hello\n").expect("write hello");
    let executor = Arc::new(
        McpToolExecutor::new(McpToolExecutorConfig::new(&fixture.root).with_max_tool_calls(2))
            .expect("construct executor"),
    );

    let mut handles = Vec::new();
    for index in 0..8 {
        let executor = Arc::clone(&executor);
        handles.push(std::thread::spawn(move || {
            read(&executor, &format!("concurrent-{index}")).is_ok()
        }));
    }
    let successes = handles
        .into_iter()
        .map(|handle| handle.join().expect("join admission thread"))
        .filter(|admitted| *admitted)
        .count();
    assert_eq!(successes, 2, "lifetime quota over-admitted calls");
}

#[test]
fn call_deadline_stops_a_running_process_and_settles() {
    let fixture = Fixture::new("call-deadline");
    let executor = McpToolExecutor::new(
        McpToolExecutorConfig::new(&fixture.root).with_call_timeout(Duration::from_millis(100)),
    )
    .expect("construct executor");
    let result = executor
        .execute_tool(
            Some("deadline-call"),
            "terminal",
            &json!({
                "argv": ["/bin/sleep", "5"],
                "timeout_ms": 30000,
            }),
        )
        .expect("deadline returns a canonical result");
    assert!(!result.ok, "deadline result={result:?}");
    assert_eq!(
        result.error.as_ref().map(|error| error.code.as_str()),
        Some("deadline_elapsed")
    );
    assert_eq!(executor.open_token_count(), 0);
}

#[test]
fn unknown_tool_diagnostics_escape_control_characters() {
    let fixture = Fixture::new("control-name");
    let executor = executor(&fixture.root);
    let error = executor
        .execute_tool(Some("control-call"), "bad\u{1b}[31mtool", &json!({}))
        .expect_err("unknown tool");
    match error {
        McpToolExecutorError::UnknownTool { name } => {
            assert_eq!(name, "bad\\u{1b}[31mtool");
        }
        other => panic!("expected unknown tool, got {other:?}"),
    }
}

#[test]
fn process_table_per_owner_bound_rejects_new_children() {
    let fixture = Fixture::new("process-bound");
    let executor = executor(&fixture.root);
    for index in 0..9 {
        let result = executor
            .execute_tool(
                Some(&format!("spawn-{index}")),
                "terminal",
                &json!({"argv": ["/bin/sleep", "30"], "background": true}),
            )
            .expect("terminal dispatch");
        if index < 8 {
            assert!(result.ok, "spawn {index} result={result:?}");
            assert!(
                result.data.get("process_id").is_some(),
                "spawn {index} result={result:?}"
            );
        } else {
            assert!(
                !result.ok,
                "ninth child exceeded the per-owner process bound: {result:?}"
            );
        }
    }
    executor.shutdown();
}

fn warm_terminal(executor: &McpToolExecutor, background: bool) {
    let warmup = executor
        .execute_tool(
            Some("terminal-warmup"),
            "terminal",
            &json!({"argv": ["/bin/true"], "background": background}),
        )
        .expect("prepare terminal dispatch before starting the rendezvous");
    assert!(warmup.ok, "terminal warmup must complete: {warmup:?}");
}

fn child_present(pid: u32) -> std::io::Result<bool> {
    Path::new(&format!("/proc/{pid}")).try_exists()
}

fn records_child(executor: &McpToolExecutor, pid: u32) -> bool {
    #[cfg(feature = "workspace-io-fault")]
    {
        executor.processes_for_test().live_pids() == [pid]
    }
    #[cfg(not(feature = "workspace-io-fault"))]
    {
        let _ = pid;
        executor.process_table_len() == 1
    }
}

fn read_child_pid(path: &Path) -> std::io::Result<Option<u32>> {
    match fs::read_to_string(path) {
        Ok(text) if text.ends_with('\n') => text
            .trim()
            .parse::<u32>()
            .ok()
            .filter(|pid| *pid > 0)
            .map(Some)
            .ok_or_else(|| std::io::Error::other("invalid child PID marker")),
        Ok(_) => Ok(None), // The shell may not have finished writing the marker.
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn run_parked_foreground_call(
    fixture: &Fixture,
    executor: &McpToolExecutor,
    cancel: bool,
) -> (u32, rustscript_agent::ToolResult) {
    warm_terminal(executor, false);
    let release = fixture.root.join("release");
    let effect = fixture.root.join("leaked.txt");
    std::thread::scope(|scope| {
        let (sender, receiver) = std::sync::mpsc::channel();
        let worker = scope.spawn(move || {
            let result = executor.execute_tool(
                Some("shutdown-cancel-call"),
                "terminal",
                &json!({
                    "argv": [
                        "/bin/sh", "-ec",
                        "printf '%s\\n' \"$$\" > started; while [ ! -e release ]; do sleep 0.01; done; printf leaked > leaked.txt"
                    ],
                    "timeout_ms": 30000,
                }),
            );
            let _ = sender.send(result);
        });

        let ready_path = fixture.root.join("started");
        // Fixture startup has its own bound; the five-second shutdown clock
        // starts only after the shell has reported readiness.
        let deadline = Instant::now() + Duration::from_secs(30);
        let ready = loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break Err("shell did not publish its startup marker before the deadline".into());
            }
            match read_child_pid(&ready_path) {
                Ok(_) if worker.is_finished() => break Err("foreground call returned early".into()),
                Ok(Some(pid)) => match (child_present(pid), effect.try_exists()) {
                    (Ok(true), Ok(false)) if records_child(executor, pid) => break Ok(pid),
                    (Ok(true), Ok(false)) => {
                        std::thread::sleep(Duration::from_millis(10).min(remaining))
                    }
                    (Ok(false), _) => break Err(format!("foreground child {pid} exited early")),
                    (_, Ok(true)) => break Err("effect appeared before release".into()),
                    (Err(error), _) | (_, Err(error)) => break Err(error.to_string()),
                },
                Ok(_) => std::thread::sleep(Duration::from_millis(10).min(remaining)),
                Err(error) => break Err(format!("read shell startup marker: {error}")),
            }
        };

        let started = Instant::now();
        let advance = if cancel || ready.is_err() {
            executor.shutdown();
            Ok(())
        } else {
            fs::write(&release, b"")
        };
        let result = receiver.recv_timeout(Duration::from_secs(10));
        let elapsed = started.elapsed();
        if ready.is_err() || advance.is_err() || result.is_err() {
            // Release a surviving shell before joining on a fixture failure.
            executor.shutdown();
            let _ = fs::write(&release, b"");
        }
        worker.join().expect("foreground worker");
        let pid = ready.expect("foreground shell must start with the release gate closed");
        advance.expect("open the foreground shell's release gate");
        let result = result.expect("foreground call must return");
        if cancel {
            // The first shutdown can overlap call settlement. After join, ask
            // for the final process proof under the same shutdown cutoff.
            let proof = executor.shutdown();
            let present = child_present(pid);
            // Snapshot survival before releasing the shell; the fixture's
            // release must not turn a leaked child into a passing observation.
            let released = fs::write(&release, b"");
            assert!(
                elapsed < Duration::from_secs(5),
                "shutdown took {elapsed:?}"
            );
            assert!(proof.is_clean(), "foreground process cleanup: {proof:?}");
            assert_eq!(
                executor.process_table_len(),
                0,
                "foreground ownership remains"
            );
            assert_eq!(
                executor.open_token_count(),
                0,
                "foreground call did not settle"
            );
            assert!(
                !present.expect("observe foreground child"),
                "foreground child {pid} survived shutdown"
            );
            released.expect("open the release gate after cleanup");
            assert!(
                !effect.try_exists().expect("probe effect"),
                "cancelled process call published a filesystem effect"
            );
        }
        let result = result.expect("foreground call returns a canonical result");
        #[cfg(feature = "workspace-io-fault")]
        assert_eq!(
            executor
                .durable_committed_receipt_for_test("shutdown-cancel-call")
                .as_ref(),
            Some(&result),
            "the returned result must be the call's durable receipt"
        );
        (pid, result)
    })
}

#[test]
fn admitted_foreground_process_publishes_when_released() {
    let fixture = Fixture::new("shutdown-release-control");
    let (_, result) = run_parked_foreground_call(&fixture, &executor(&fixture.root), false);
    assert!(result.ok, "released call must succeed: {result:?}");
    assert_eq!(
        fs::read_to_string(fixture.root.join("leaked.txt")).expect("read published effect"),
        "leaked"
    );
}

#[test]
fn shutdown_cancels_an_admitted_foreground_process_call() {
    let fixture = Fixture::new("shutdown-cancel");
    let executor = executor(&fixture.root);
    let (pid, result) = run_parked_foreground_call(&fixture, &executor, true);
    // VM preemption can settle the already-published spawn before cooperative
    // cancellation returns its result. Check the exact foreground spawn
    // receipt; it records publication, not command completion.
    if result.ok {
        assert!(
            result.content.is_empty() && result.error.is_none(),
            "invalid spawn receipt: {result:?}"
        );
        assert_eq!(
            result.data,
            json!({"effect": "process_spawn", "pid": pid, "background": false, "process_state": "running"})
        );
    } else {
        assert_typed_cancellation(&result);
    }
}

#[cfg(feature = "workspace-io-fault")]
#[test]
fn shutdown_returns_the_cooperative_foreground_cancellation_receipt() {
    let fixture = Fixture::new("shutdown-cooperative-cancel");
    let executor = McpToolExecutor::new(
        McpToolExecutorConfig::new(&fixture.root).with_epoch_check_interval_for_test(u32::MAX),
    )
    .expect("construct cooperative foreground executor");
    let (_, result) = run_parked_foreground_call(&fixture, &executor, true);
    assert_typed_cancellation(&result);
}

fn assert_typed_cancellation(result: &rustscript_agent::ToolResult) {
    assert!(!result.ok, "shutdown-cancelled call must fail: {result:?}");
    let code = result
        .error
        .as_ref()
        .map(|error| error.code.as_str())
        .unwrap_or("");
    assert!(
        code == "cancelled" || code == "deadline_elapsed",
        "expected typed cancellation, got {code:?}: {result:?}"
    );
}

#[test]
fn impossible_output_cap_is_rejected_before_an_effect_publishes() {
    let fixture = Fixture::new("small-output");
    let config = McpToolExecutorConfig::new(&fixture.root).with_max_output_bytes(64);
    match McpToolExecutor::new(config) {
        Err(error) => {
            assert_eq!(error.code(), "invalid_config", "error={error:?}");
        }
        Ok(executor) => {
            let _ = executor.execute_tool(
                Some("small-cap-write"),
                "write_file",
                &json!({"path": "small-cap.txt", "content": "payload\n"}),
            );
            assert!(
                !fixture.root.join("small-cap.txt").exists(),
                "an impossible receipt cap must reject before publication"
            );
        }
    }
}

#[test]
fn minimum_safe_output_cap_preserves_committed_receipts_and_truncation() {
    let fixture = Fixture::new("min-output");
    fs::write(
        fixture.root.join("large.txt"),
        "abcdefghijklmnopqrstuvwxyz".repeat(128),
    )
    .expect("write large fixture");
    let executor =
        McpToolExecutor::new(McpToolExecutorConfig::new(&fixture.root).with_max_output_bytes(512))
            .expect("minimum safe cap constructs");
    let written = executor
        .execute_tool(
            Some("min-cap-write"),
            "write_file",
            &json!({"path": "small.txt", "content": "receipt\n"}),
        )
        .expect("write dispatch");
    assert!(written.ok, "committed receipt must survive: {written:?}");
    assert_eq!(
        fs::read_to_string(fixture.root.join("small.txt")).expect("read written file"),
        "receipt\n"
    );

    let truncated = executor
        .execute_tool(
            Some("min-cap-read"),
            "read_file",
            &json!({"path": "large.txt"}),
        )
        .expect("large read dispatch");
    assert!(
        truncated.ok,
        "truncation is a successful bounded result: {truncated:?}"
    );
    assert!(truncated.truncated, "artifact receipt must mark truncation");
    assert_eq!(
        truncated.artifacts.len(),
        1,
        "large output must publish exactly one artifact: {truncated:?}"
    );
    assert!(
        truncated.content.starts_with("artifact "),
        "artifact receipt content must be canonical: {truncated:?}"
    );
}

#[test]
fn minimum_safe_output_cap_supports_process_receipts() {
    let fixture = Fixture::new("min-process-output");
    let executor =
        McpToolExecutor::new(McpToolExecutorConfig::new(&fixture.root).with_max_output_bytes(512))
            .expect("minimum safe cap constructs");
    let terminal = executor
        .execute_tool(
            Some("min-cap-terminal"),
            "terminal",
            &json!({"argv": ["/bin/echo", "hello"]}),
        )
        .expect("terminal dispatch");
    assert!(
        terminal.ok,
        "terminal receipt must fit the minimum cap: {terminal:?}"
    );
    assert!(terminal.content.contains("hello"), "result={terminal:?}");
    let background = executor
        .execute_tool(
            Some("min-cap-background"),
            "terminal",
            &json!({"argv": ["/bin/sleep", "30"], "background": true}),
        )
        .expect("background dispatch");
    assert!(background.ok, "background receipt must fit: {background:?}");
    let process_id = background.data["process_id"]
        .as_str()
        .expect("background process id")
        .to_string();
    let killed = executor
        .execute_tool(
            Some("min-cap-kill"),
            "process",
            &json!({"action": "kill", "process_id": process_id}),
        )
        .expect("process kill dispatch");
    assert!(killed.ok, "process receipt must fit: {killed:?}");
    executor.shutdown();
}

#[test]
fn workspace_path_replacement_cannot_redirect_the_retained_root() {
    let fixture = Fixture::new("workspace-replace");
    fs::write(fixture.root.join("original.txt"), "original\n").expect("write original");
    let executor = executor(&fixture.root);
    let moved = fixture.parent.join("workspace-moved");
    fs::rename(&fixture.root, &moved).expect("move workspace");
    let evil = fixture.parent.join("evil");
    fs::create_dir_all(&evil).expect("create evil workspace");
    fs::write(evil.join("original.txt"), "evil\n").expect("write evil file");
    std::os::unix::fs::symlink(&evil, &fixture.root).expect("replace workspace with symlink");

    let result = executor
        .execute_tool(
            Some("retained-root-read"),
            "read_file",
            &json!({"path": "original.txt"}),
        )
        .expect("read through retained root");
    assert!(
        !result.ok,
        "a replaced workspace path must fail closed instead of redirecting: {result:?}"
    );
    assert_ne!(
        result.content, "evil\n",
        "replacement must not redirect the root"
    );
}

#[test]
fn lifetime_expiry_rejects_without_retaining_a_call_identity() {
    let fixture = Fixture::new("lifetime-expiry");
    fs::write(fixture.root.join("hello.txt"), "hello\n").expect("write hello");
    let executor = McpToolExecutor::new(
        McpToolExecutorConfig::new(&fixture.root).with_server_lifetime(Duration::from_millis(50)),
    )
    .expect("construct executor");
    std::thread::sleep(Duration::from_millis(100));
    let error = read(&executor, "expired-call").expect_err("expired lifetime rejects");
    assert!(
        matches!(error.code(), "lifetime_elapsed" | "executor_closed"),
        "expired lifetime must close admission: {error:?}"
    );
    assert_eq!(executor.admitted_call_count(), 0);
    assert_eq!(executor.retained_call_id_count(), 0);
    let later = read(&executor, "expired-call").expect_err("closed executor rejects");
    assert_eq!(later.code(), "executor_closed");
}

#[test]
fn shutdown_after_lifetime_expiry_still_reaps_owned_processes() {
    let fixture = Fixture::new("lifetime-expiry-shutdown");
    // Do cold dispatch preparation outside the short lifetime. The timed
    // executor must still admit and publish its own background child.
    {
        let warmup = executor(&fixture.root);
        warm_terminal(&warmup, true);
        assert!(warmup.shutdown().is_clean(), "reap the warmup child");
    }
    let lifetime = Duration::from_secs(5);
    let cleanup_timeout = Duration::from_millis(500);
    let constructing = Instant::now();
    let executor = McpToolExecutor::new(
        McpToolExecutorConfig::new(&fixture.root)
            .with_server_lifetime(lifetime)
            .with_process_cleanup_timeout(cleanup_timeout),
    )
    .expect("construct executor");
    let constructed = Instant::now();
    let pid_path = fixture.root.join("expiry.pid");
    let spawn = executor
        .execute_tool(
            Some("expiry-live-child"),
            "terminal",
            &json!({
                "argv": ["/bin/sh", "-ec", "printf '%s\\n' \"$$\" > expiry.pid; exec /bin/sleep 30"],
                "background": true,
            }),
        )
        .expect("terminal dispatch");
    assert!(
        spawn.ok,
        "spawn took {:?}: {spawn:?}",
        constructed.elapsed()
    );
    let pid = loop {
        let remaining = lifetime.saturating_sub(constructing.elapsed());
        assert!(!remaining.is_zero(), "child PID not observed before expiry");
        if let Some(pid) = read_child_pid(&pid_path).expect("read background child PID") {
            break pid;
        }
        std::thread::sleep(Duration::from_millis(10).min(remaining));
    };
    assert_eq!(executor.process_table_len(), 1);
    assert!(
        records_child(&executor, pid),
        "the timed executor must own the marked PID"
    );
    assert!(child_present(pid).expect("observe live background child"));
    assert!(!executor.is_closed(), "the child must start before expiry");
    assert!(
        constructing.elapsed() < lifetime,
        "live-child observation missed the lifetime"
    );

    let expiry_observation = constructed + lifetime + cleanup_timeout;
    while !executor.is_closed() {
        let remaining = expiry_observation.saturating_duration_since(Instant::now());
        assert!(
            !remaining.is_zero(),
            "the lifetime watchdog must close admission"
        );
        std::thread::sleep(Duration::from_millis(10).min(remaining));
    }
    assert!(
        constructing.elapsed() >= lifetime,
        "executor closed before expiry"
    );
    let expired = read(&executor, "expiry-probe").expect_err("expired lifetime rejects");
    assert!(
        matches!(expired.code(), "lifetime_elapsed" | "executor_closed"),
        "expired lifetime must close admission: {expired:?}"
    );
    assert_eq!(executor.admitted_call_count(), 1);

    let started = Instant::now();
    let proof = executor.shutdown();
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "post-expiry shutdown exceeded the shared deadline: {:?}",
        started.elapsed()
    );
    assert_eq!(
        executor.process_table_len(),
        0,
        "shutdown after lifetime expiry must still drain owned processes"
    );
    assert!(proof.is_clean(), "post-expiry process cleanup: {proof:?}");
    assert!(
        !child_present(pid).expect("observe reaped background child"),
        "background child {pid} survived expiry and shutdown"
    );
}

#[test]
fn cancel_call_stops_a_running_process_without_a_late_effect() {
    let fixture = Fixture::new("cancel-call");
    let executor = Arc::new(executor(&fixture.root));
    let (sender, receiver) = std::sync::mpsc::channel();
    let worker = {
        let executor = Arc::clone(&executor);
        std::thread::spawn(move || {
            let result = executor.execute_tool(
                Some("cancelled-call"),
                "terminal",
                &json!({
                    "argv": ["/bin/sh", "-c", "sleep 2; printf leaked > late.txt"],
                    "timeout_ms": 30000,
                }),
            );
            let _ = sender.send(result);
        })
    };
    std::thread::sleep(Duration::from_millis(300));
    assert!(
        executor.cancel_call("cancelled-call"),
        "admitted call must be cancellable"
    );
    let result = receiver
        .recv_timeout(Duration::from_secs(10))
        .expect("cancelled call returns");
    worker.join().expect("worker");
    let result = result.expect("cancellation returns a canonical result");
    assert!(!result.ok, "cancelled result={result:?}");
    let code = result
        .error
        .as_ref()
        .map(|error| error.code.as_str())
        .unwrap_or("");
    assert!(
        code == "cancelled" || code == "deadline_elapsed",
        "expected typed cancellation, got {code:?}"
    );
    assert_eq!(executor.open_token_count(), 0, "cancelled call must settle");
    std::thread::sleep(Duration::from_millis(2_200));
    assert!(!fixture.root.join("late.txt").exists());
}

#[test]
fn process_table_bound_is_configurable_and_cleanup_is_bounded() {
    let fixture = Fixture::new("process-table-bound");
    let executor = McpToolExecutor::new(
        McpToolExecutorConfig::new(&fixture.root)
            .with_max_processes(2)
            .with_max_processes_per_owner(2)
            .with_process_cleanup_timeout(Duration::from_millis(200)),
    )
    .expect("construct executor");
    for index in 0..2 {
        let result = executor
            .execute_tool(
                Some(&format!("bounded-spawn-{index}")),
                "terminal",
                &json!({"argv": ["/bin/sleep", "30"], "background": true}),
            )
            .expect("terminal dispatch");
        assert!(result.ok, "spawn {index} result={result:?}");
    }
    assert_eq!(executor.process_table_len(), 2);
    let over = executor
        .execute_tool(
            Some("bounded-spawn-over"),
            "terminal",
            &json!({"argv": ["/bin/sleep", "30"], "background": true}),
        )
        .expect("terminal dispatch");
    assert!(!over.ok, "table cap must reject a third record: {over:?}");
    assert_eq!(executor.process_table_len(), 2);

    let started = Instant::now();
    executor.shutdown();
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "shutdown exceeded the shared cleanup deadline: {:?}",
        started.elapsed()
    );
    assert_eq!(executor.process_table_len(), 0);
}

#[test]
fn shutdown_and_drop_reap_live_children_with_a_barrier() {
    for drop_mode in [false, true] {
        let fixture = Fixture::new(if drop_mode {
            "drop-child"
        } else {
            "shutdown-child"
        });
        let executor = Arc::new(executor(&fixture.root));
        let spawn = executor
            .execute_tool(
                Some("live-child"),
                "terminal",
                &json!({
                    "argv": ["/bin/sh", "-c", "echo $$ > shell.pid; exec sleep 30"],
                    "background": true,
                }),
            )
            .expect("terminal dispatch");
        assert!(spawn.ok, "spawn result={spawn:?}");
        let pid = wait_for_pid(&fixture.root.join("shell.pid"));
        let barrier = Arc::new(std::sync::Barrier::new(2));
        let worker_executor = if drop_mode {
            executor
        } else {
            Arc::clone(&executor)
        };
        let worker = {
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                barrier.wait();
                if drop_mode {
                    drop(worker_executor);
                } else {
                    worker_executor.shutdown();
                }
            })
        };
        barrier.wait();
        worker.join().expect("cleanup worker");
        let deadline = Instant::now() + Duration::from_secs(3);
        while Path::new(&format!("/proc/{pid}")).exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(
            !Path::new(&format!("/proc/{pid}")).exists(),
            "live child {pid} survived {}",
            if drop_mode { "drop" } else { "shutdown" }
        );
    }
}

fn wait_for_pid(path: &Path) -> i32 {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if let Ok(text) = fs::read_to_string(path)
            && let Ok(pid) = text.trim().parse::<i32>()
        {
            return pid;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("child did not publish its pid at {}", path.display());
}

#[test]
fn concurrent_lifecycle_prepare_never_oversubscribes_the_call_limit() {
    let workspace = Fixture::new("lifecycle-quota");
    let owner = CapabilityOwner::new("profile", "session", "run").expect("owner");
    let gate = Arc::new(SynchronizingApproval::new(2));
    let durable = Arc::new(CountingDurable::default());
    let lifecycle = Arc::new(
        CapabilityLifecycle::builder()
            .owner(owner.clone())
            .registry_identity("registry")
            .workspace(&workspace.root)
            .limits(LifecycleLimits {
                max_tool_calls: 1,
                max_output_bytes: 4096,
                max_summary_bytes: 128,
            })
            .deadline_ms(u64::MAX)
            .clock(Arc::new(SystemClock) as Arc<dyn LifecycleClock>)
            .tokens(Arc::new(UuidIssuer) as Arc<dyn TokenIssuer>)
            .durable(durable.clone() as Arc<dyn DurableToolLifecycle>)
            .approval(gate as Arc<dyn ApprovalGate>)
            .cancellation(Arc::new(NeverCancelled) as Arc<dyn CancellationFlag>)
            .build()
            .expect("lifecycle"),
    );
    let start = Arc::new(std::sync::Barrier::new(2));
    let mut handles = Vec::new();
    for index in 0..2 {
        let lifecycle = Arc::clone(&lifecycle);
        let owner = owner.clone();
        let start = Arc::clone(&start);
        handles.push(std::thread::spawn(move || {
            start.wait();
            lifecycle.prepare(
                &owner,
                PrepareMetadata {
                    run_id: "run".to_string(),
                    call_id: format!("call-{index}"),
                    tool_name: "fixture_tool".to_string(),
                    argument_digest: format!("digest-{index}"),
                    registry_identity: "registry".to_string(),
                    risk_class: CapabilityRisk::Read,
                    summary: "fixture".to_string(),
                },
            )
        }));
    }
    let outcomes: Vec<_> = handles
        .into_iter()
        .map(|handle| handle.join().expect("join prepare"))
        .collect();
    let executed = outcomes
        .iter()
        .filter(|outcome| matches!(outcome, Ok(PrepareOutcome::Execute { .. })))
        .count();
    let limited = outcomes
        .iter()
        .filter(|outcome| matches!(outcome, Err(LifecycleError::LimitExceeded)))
        .count();
    assert_eq!(executed, 1, "outcomes={outcomes:?}");
    assert_eq!(limited, 1, "outcomes={outcomes:?}");
    assert_eq!(durable.started.load(Ordering::SeqCst), 1);
}

#[test]
fn cancelled_admitted_file_effect_is_not_published() {
    let fixture = Fixture::new("file-cancel");
    let cancel = Arc::new(AtomicBool::new(false));
    let owner = CapabilityOwner::new("profile", "session", "run").expect("owner");
    let lifecycle = CapabilityLifecycle::builder()
        .owner(owner.clone())
        .registry_identity("registry")
        .workspace(&fixture.root)
        .limits(LifecycleLimits {
            max_tool_calls: 8,
            max_output_bytes: 4096,
            max_summary_bytes: 128,
        })
        .deadline_ms(u64::MAX)
        .clock(Arc::new(SystemClock) as Arc<dyn LifecycleClock>)
        .tokens(Arc::new(UuidIssuer) as Arc<dyn TokenIssuer>)
        .durable(Arc::new(CountingDurable::default()) as Arc<dyn DurableToolLifecycle>)
        .approval(Arc::new(AllowAllApproval) as Arc<dyn ApprovalGate>)
        .cancellation(Arc::new(ManualCancel(Arc::clone(&cancel))) as Arc<dyn CancellationFlag>)
        .build()
        .expect("lifecycle");
    let token = match lifecycle
        .prepare(
            &owner,
            PrepareMetadata {
                run_id: "run".to_string(),
                call_id: "cancel-file".to_string(),
                tool_name: "fixture_tool".to_string(),
                argument_digest: "digest".to_string(),
                registry_identity: "registry".to_string(),
                risk_class: CapabilityRisk::Write,
                summary: "fixture".to_string(),
            },
        )
        .expect("prepare")
    {
        PrepareOutcome::Execute {
            execution_token, ..
        } => execution_token,
        other => panic!("expected execute, got {other:?}"),
    };
    let filesystem = FilesystemCapability::new(
        lifecycle.clone(),
        owner,
        FilesystemLimits {
            max_read_bytes: 64,
            max_write_bytes: 64,
            max_list_entries: 4,
        },
    )
    .expect("filesystem");
    filesystem.inject_before_write({
        let cancel = Arc::clone(&cancel);
        Arc::new(move |_path, _bytes| {
            cancel.store(true, Ordering::SeqCst);
            Ok(())
        })
    });
    let error = filesystem
        .write_atomic(&token, "late.txt", "*", b"late\n")
        .expect_err("cancellation must stop publication");
    assert_eq!(error.code(), "cancelled");
    assert!(!fixture.root.join("late.txt").exists());
}

struct ManualCancel(Arc<AtomicBool>);

impl CancellationFlag for ManualCancel {
    fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

struct AllowAllApproval;

impl ApprovalGate for AllowAllApproval {
    fn authorize(&self, metadata: &PrepareMetadata) -> Result<CapabilityRisk, LifecycleError> {
        Ok(metadata.risk_class)
    }
}

struct SynchronizingApproval {
    count: Mutex<usize>,
    ready: Condvar,
    expected: usize,
}

impl SynchronizingApproval {
    fn new(expected: usize) -> Self {
        Self {
            count: Mutex::new(0),
            ready: Condvar::new(),
            expected,
        }
    }
}

impl ApprovalGate for SynchronizingApproval {
    fn authorize(&self, metadata: &PrepareMetadata) -> Result<CapabilityRisk, LifecycleError> {
        Ok(metadata.risk_class)
    }

    fn authorize_at(
        &self,
        metadata: &PrepareMetadata,
        _generation: u64,
        _now_ms: u64,
    ) -> Result<CapabilityRisk, LifecycleError> {
        let mut count = self.count.lock().expect("approval count");
        *count += 1;
        self.ready.notify_all();
        let deadline = Instant::now() + Duration::from_millis(150);
        while *count < self.expected && Instant::now() < deadline {
            let (guard, _) = self
                .ready
                .wait_timeout(count, Duration::from_millis(20))
                .expect("approval wait");
            count = guard;
        }
        Ok(metadata.risk_class)
    }
}

#[derive(Default)]
struct CountingDurable {
    started: std::sync::atomic::AtomicUsize,
}

impl DurableToolLifecycle for CountingDurable {
    fn assert_active_run(&self, _run_id: &str) -> Result<(), LifecycleError> {
        Ok(())
    }

    fn prepare_parent(
        &self,
        _run_id: &str,
        _call_id: &str,
        _tool_name: &str,
    ) -> Result<(), LifecycleError> {
        Ok(())
    }

    fn replay_result(
        &self,
        _run_id: &str,
        _call_id: &str,
        _tool_name: &str,
    ) -> Result<Option<serde_json::Value>, LifecycleError> {
        Ok(None)
    }

    fn commit_started(&self, _record: &DurableStarted) -> Result<(), LifecycleError> {
        self.started.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    fn commit_result(
        &self,
        _call_id: &str,
        result: &serde_json::Value,
    ) -> Result<serde_json::Value, LifecycleError> {
        Ok(result.clone())
    }

    fn interrupt(&self, _call_id: &str) -> Result<(), LifecycleError> {
        Ok(())
    }
}
