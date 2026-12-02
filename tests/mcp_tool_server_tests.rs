//! Provider-free MCP tool-provider behavior.
//!
//! These tests exercise the standalone RSS executor rooted at a canonical
//! workspace. They never construct an `AgentService`, load provider
//! configuration, or run the bundled agent loop.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use rustscript_agent::ToolResult;
#[cfg(all(unix, feature = "workspace-io-fault"))]
use rustscript_agent::capabilities::hold_reap_serial_for_test;
#[cfg(all(unix, feature = "workspace-io-fault"))]
use rustscript_agent::capabilities::pause_retained_reaper_for_test;
use rustscript_agent::capabilities::{
    AllowAllApproval, CapabilityLifecycle, CapabilityOwner, CapabilityRisk, DurableStarted,
    DurableToolLifecycle, LifecycleError, LifecycleLimits, PrepareMetadata, PrepareOutcome,
    ProcessCleanupProof, SystemClock, UuidIssuer, sweep_spawned_children,
};
#[cfg(feature = "workspace-io-fault")]
use rustscript_agent::capabilities::{
    clear_sweep_group_observer_for_test, registered_child_for_test,
    set_sweep_group_observer_for_test, sweep_registered_child_for_test,
};
use rustscript_agent::mcp::ToolProfile;
use rustscript_agent::mcp::catalog;
use rustscript_agent::mcp::executor::{
    AdmissionCancellation, McpToolExecutor, McpToolExecutorConfig, McpToolExecutorError,
};
use rustscript_agent::mcp::result;
use rustscript_agent::mcp::server::RustScriptToolServer;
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
            "mcp-executor-{label}-{}-{sequence}",
            std::process::id()
        ));
        let root = parent.join("workspace");
        fs::create_dir_all(&root).expect("create executor fixture");
        Self { parent, root }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.parent);
    }
}

fn executor(root: &PathBuf) -> McpToolExecutor {
    McpToolExecutor::new(McpToolExecutorConfig::new(root))
        .unwrap_or_else(|error| panic!("construct standalone executor: {error}"))
}

fn read_only_executor(root: &PathBuf) -> McpToolExecutor {
    McpToolExecutor::new(McpToolExecutorConfig::new(root).with_profile(ToolProfile::ReadOnly))
        .unwrap_or_else(|error| panic!("construct read-only executor: {error}"))
}

#[test]
fn standalone_executor_returns_canonical_read_file_result() {
    let fixture = Fixture::new("read-file");
    fs::write(fixture.root.join("hello.txt"), "hello\n").expect("write fixture file");
    let executor = executor(&fixture.root);

    let result = executor
        .execute_tool(
            Some("call-read-1"),
            "read_file",
            &json!({"path": "hello.txt"}),
        )
        .unwrap_or_else(|error| panic!("read_file through executor: {error}"));

    assert_eq!(
        result,
        ToolResult::success("hello\n", json!({"offset": 1, "line_count": 1}))
    );
}

#[test]
fn standalone_executor_rejects_unknown_tool_before_dispatch() {
    let fixture = Fixture::new("unknown-tool");
    let executor = executor(&fixture.root);

    let error = executor
        .execute_tool(Some("call-unknown-1"), "not_a_real_tool", &json!({}))
        .expect_err("unknown tool must be rejected");
    assert!(
        matches!(
            error,
            McpToolExecutorError::UnknownTool { ref name } if name == "not_a_real_tool"
        ),
        "error={error:?}"
    );
    assert_eq!(error.code(), "unknown_tool");
}

#[test]
fn standalone_executor_rejects_arguments_that_do_not_match_the_descriptor() {
    let fixture = Fixture::new("invalid-args");
    let executor = executor(&fixture.root);

    let missing_path = executor
        .execute_tool(Some("call-invalid-1"), "read_file", &json!({}))
        .expect_err("missing required path must be rejected");
    assert!(
        matches!(missing_path, McpToolExecutorError::InvalidArguments { .. }),
        "error={missing_path:?}"
    );
    assert_eq!(missing_path.code(), "invalid_arguments");

    let extra_property = executor
        .execute_tool(
            Some("call-invalid-2"),
            "read_file",
            &json!({"path": "hello.txt", "unexpected": true}),
        )
        .expect_err("additional properties must be rejected");
    assert!(
        matches!(
            extra_property,
            McpToolExecutorError::InvalidArguments { .. }
        ),
        "error={extra_property:?}"
    );

    let non_object = executor
        .execute_tool(Some("call-invalid-3"), "read_file", &json!("hello.txt"))
        .expect_err("non-object arguments must be rejected");
    assert!(
        matches!(non_object, McpToolExecutorError::InvalidArguments { .. }),
        "error={non_object:?}"
    );
}

#[test]
fn read_only_executor_disables_write_and_execute_before_any_effect() {
    let fixture = Fixture::new("read-only");
    let executor = read_only_executor(&fixture.root);

    let write_error = executor
        .execute_tool(
            Some("call-write-1"),
            "write_file",
            &json!({"path": "blocked.txt", "content": "must not exist\n"}),
        )
        .expect_err("read-only write_file must be disabled");
    assert!(
        matches!(
            write_error,
            McpToolExecutorError::DisabledTool {
                ref name,
                ref risk_class
            } if name == "write_file" && risk_class == "write"
        ),
        "error={write_error:?}"
    );
    assert_eq!(write_error.code(), "disabled_tool");

    let terminal_error = executor
        .execute_tool(
            Some("call-terminal-1"),
            "terminal",
            &json!({"argv": ["/bin/true"]}),
        )
        .expect_err("read-only terminal must be disabled");
    assert!(
        matches!(
            terminal_error,
            McpToolExecutorError::DisabledTool {
                ref name,
                ref risk_class
            } if name == "terminal" && risk_class == "execute"
        ),
        "error={terminal_error:?}"
    );

    assert!(
        !fixture.root.join("blocked.txt").exists(),
        "disabled write_file must not create a file"
    );
}

#[test]
fn standalone_executor_confines_paths_to_the_canonical_workspace() {
    let fixture = Fixture::new("escape");
    fs::write(
        fixture.parent.join("outside-secret.txt"),
        "outside-secret\n",
    )
    .expect("write outside fixture");
    let executor = executor(&fixture.root);

    let result = executor
        .execute_tool(
            Some("call-escape-1"),
            "read_file",
            &json!({"path": "../outside-secret.txt"}),
        )
        .expect("confinement failure is a canonical tool result");

    assert!(!result.ok, "result={result:?}");
    assert_eq!(
        result.error.as_ref().map(|error| error.code.as_str()),
        Some("path_denied")
    );
    assert_eq!(result.content, "");
    assert_eq!(result.data, json!({}));
    assert!(!result.truncated);
    assert!(result.artifacts.is_empty());
}

#[test]
fn standalone_executor_rejects_a_duplicate_call_id_within_one_lifetime() {
    let fixture = Fixture::new("duplicate-call");
    fs::write(fixture.root.join("hello.txt"), "hello\n").expect("write fixture file");
    let executor = executor(&fixture.root);

    let first = executor
        .execute_tool(
            Some("call-duplicate"),
            "read_file",
            &json!({"path": "hello.txt"}),
        )
        .expect("first call succeeds");
    assert_eq!(
        first,
        ToolResult::success("hello\n", json!({"offset": 1, "line_count": 1}))
    );

    let duplicate = executor
        .execute_tool(
            Some("call-duplicate"),
            "read_file",
            &json!({"path": "hello.txt"}),
        )
        .expect_err("duplicate call id must be rejected");
    assert!(
        matches!(
            duplicate,
            McpToolExecutorError::DuplicateCallId { ref call_id } if call_id == "call-duplicate"
        ),
        "error={duplicate:?}"
    );
    assert_eq!(duplicate.code(), "duplicate_call_id");

    let generated = executor
        .execute_tool(None, "read_file", &json!({"path": "hello.txt"}))
        .expect("generated call id succeeds");
    assert_eq!(generated.content, "hello\n");
}

#[test]
fn standalone_executor_keeps_process_ownership_across_calls_and_cleans_up() {
    let fixture = Fixture::new("process-lifecycle");
    let executor = executor(&fixture.root);

    let spawn = executor
        .execute_tool(
            Some("call-process-spawn"),
            "terminal",
            &json!({
                "argv": ["/bin/sh", "-c", "printf process-ready"],
                "background": true,
            }),
        )
        .expect("background terminal dispatch");
    assert!(spawn.ok, "spawn result={spawn:?}");
    assert_eq!(spawn.data["background"], json!(true));
    let process_id = spawn.data["process_id"]
        .as_str()
        .expect("background terminal returns a process id")
        .to_string();

    let poll = executor
        .execute_tool(
            Some("call-process-poll"),
            "process",
            &json!({"action": "poll", "process_id": process_id}),
        )
        .expect("process poll dispatch");
    assert!(poll.ok, "poll result={poll:?}");
    assert!(
        poll.content.contains("process-ready"),
        "poll content={:?}",
        poll.content
    );

    let kill = executor
        .execute_tool(
            Some("call-process-kill"),
            "process",
            &json!({"action": "kill", "process_id": process_id}),
        )
        .expect("process kill dispatch");
    assert!(kill.ok, "kill result={kill:?}");

    executor.shutdown();
    assert!(executor.is_closed());
    let closed = executor
        .execute_tool(
            Some("call-after-close"),
            "read_file",
            &json!({"path": "hello.txt"}),
        )
        .expect_err("closed executor must reject calls");
    assert!(
        matches!(closed, McpToolExecutorError::Closed),
        "error={closed:?}"
    );
}

#[test]
fn standalone_executor_catalog_and_result_mapping_share_one_registry_contract() {
    let fixture = Fixture::new("catalog-integration");
    fs::write(fixture.root.join("hello.txt"), "hello\n").expect("write fixture file");
    let executor = executor(&fixture.root);

    let tools = catalog::catalog_from_registry(executor.registry(), executor.profile())
        .expect("catalog from executor registry");
    let catalog_names: Vec<&str> = tools.iter().map(|tool| tool.name.as_ref()).collect();
    let registry_names: Vec<&str> = executor
        .registry()
        .names()
        .iter()
        .map(String::as_str)
        .collect();
    assert_eq!(catalog_names, registry_names);

    let read_file = tools
        .iter()
        .find(|tool| tool.name.as_ref() == "read_file")
        .expect("read_file tool");
    assert_eq!(
        read_file.schema_as_json_value(),
        executor
            .registry()
            .descriptor("read_file")
            .expect("read_file descriptor")
            .schema
    );

    let result = executor
        .execute_tool(
            Some("call-integration"),
            "read_file",
            &json!({"path": "hello.txt"}),
        )
        .expect("read_file through executor");
    let converted = result::to_call_tool_result(&result);
    assert_eq!(converted.is_error, Some(false));
    assert_eq!(
        converted.structured_content,
        Some(json!({"offset": 1, "line_count": 1}))
    );
    assert_eq!(
        converted.content[0].as_text().expect("text block").text,
        "hello\n"
    );
    let meta = converted.meta.as_ref().expect("result metadata");
    assert_eq!(meta.0[result::TRUNCATED_META_KEY], json!(false));
    assert_eq!(meta.0[result::ARTIFACTS_META_KEY], json!([]));
}

#[test]
fn read_only_executor_catalog_contains_only_its_admitted_tools() {
    let fixture = Fixture::new("read-only-catalog");
    let executor = read_only_executor(&fixture.root);

    let tools = catalog::catalog_from_registry(executor.registry(), executor.profile())
        .expect("read-only catalog");
    let names: Vec<&str> = tools.iter().map(|tool| tool.name.as_ref()).collect();
    assert_eq!(names, ["read_file", "search_files"]);
}

#[test]
fn standalone_executor_is_send_and_sync_for_the_mcp_service() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<McpToolExecutor>();
    assert_send_sync::<McpToolExecutorConfig>();
}

#[test]
fn standalone_executor_rejects_an_invalid_workspace_before_construction() {
    let relative = McpToolExecutor::new(McpToolExecutorConfig::new("relative/workspace"))
        .map(|_| ())
        .expect_err("relative workspace must be rejected");
    assert!(
        matches!(relative, McpToolExecutorError::InvalidConfig { .. }),
        "error={relative:?}"
    );
    assert_eq!(relative.code(), "invalid_config");

    let file = Fixture::new("workspace-file");
    let file_path = file.parent.join("workspace-file.txt");
    fs::write(&file_path, "not a directory").expect("write workspace file");
    let not_directory = McpToolExecutor::new(McpToolExecutorConfig::new(&file_path))
        .map(|_| ())
        .expect_err("file workspace must be rejected");
    assert!(
        matches!(not_directory, McpToolExecutorError::InvalidConfig { .. }),
        "error={not_directory:?}"
    );
}

/// Blocking seam used to hold a worker at an exact executor observation point.
#[derive(Default)]
struct SeamGate {
    state: Mutex<(bool, bool)>,
    changed: Condvar,
}

impl SeamGate {
    fn mark_started(&self) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.0 = true;
        self.changed.notify_all();
    }

    fn wait_started(&self) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        while !state.0 {
            state = self
                .changed
                .wait(state)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
        }
    }

    fn wait_released(&self) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        while !state.1 {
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
        state.1 = true;
        self.changed.notify_all();
    }
}

/// Cancellation is linearized at the admission lock: the request source is
/// re-checked while the lock is held, before the identity is burned and before
/// any prepare. A cancellation recorded after the lock was taken but before
/// that check must still refuse the call.
#[cfg(feature = "workspace-io-fault")]
#[test]
fn cancellation_at_the_admission_lock_boundary_never_admits_or_effects() {
    let fixture = Fixture::new("admission-boundary");
    let executor = Arc::new(
        McpToolExecutor::new(McpToolExecutorConfig::new(&fixture.root)).expect("executor"),
    );
    let gate = Arc::new(SeamGate::default());
    let observer_gate = Arc::clone(&gate);
    executor.set_admission_observer_for_test(Arc::new(move |call_id: &str| {
        if call_id == "boundary-call" {
            observer_gate.mark_started();
            observer_gate.wait_released();
        }
    }));
    let probe = Arc::new(AtomicBool::new(false));

    let worker = {
        let executor = Arc::clone(&executor);
        let probe = Arc::clone(&probe);
        std::thread::spawn(move || {
            executor.execute_tool_with_cancellation(
                Some("boundary-call"),
                "write_file",
                &json!({"path": "boundary.txt", "content": "leaked\n"}),
                Some(AdmissionCancellation::new(move || {
                    probe.load(Ordering::SeqCst)
                })),
            )
        })
    };
    gate.wait_started();
    // The worker holds the admission lock here. Cancel the request source, and
    // start `cancel_call` so it is waiting on that same lock. Admission must
    // observe the request source when it resumes; the pre-admission intent is
    // not recorded until `cancel_call` acquires the lock.
    probe.store(true, Ordering::SeqCst);
    let canceller = {
        let executor = Arc::clone(&executor);
        std::thread::spawn(move || executor.cancel_call("boundary-call"))
    };
    std::thread::sleep(Duration::from_millis(50));
    gate.release();

    let error = worker
        .join()
        .expect("worker")
        .expect_err("a cancelled admission must be refused");
    assert!(
        matches!(error, McpToolExecutorError::Cancelled { ref call_id } if call_id == "boundary-call"),
        "error={error:?}"
    );
    let _ = canceller.join();
    assert_eq!(
        executor.admitted_call_count(),
        0,
        "no call may be admitted after the request token was cancelled"
    );
    assert_eq!(
        executor.retained_identity_count_for_test(),
        1,
        "the refused identity must be burned and charged exactly once"
    );
    assert_eq!(executor.retained_call_id_count(), 1);
    assert_eq!(
        executor.pending_pre_admission_cancellations_for_test(),
        0,
        "an intent recorded after admission must not linger"
    );
    assert!(
        !fixture.root.join("boundary.txt").exists(),
        "a refused admission must prepare no effect"
    );
}

/// Sequential cancel-then-call cycles must charge burned identities to the
/// same quota as admitted calls. Otherwise `ids` would grow without bound
/// while the pending-intent set stayed under its own cap.
#[cfg(feature = "workspace-io-fault")]
#[test]
fn cancellation_identities_are_charged_to_the_lifetime_quota() {
    let fixture = Fixture::new("cancel-quota");
    fs::write(fixture.root.join("hello.txt"), "hello\n").expect("hello");
    let executor =
        McpToolExecutor::new(McpToolExecutorConfig::new(&fixture.root).with_max_tool_calls(2))
            .expect("executor");

    for index in 0..2 {
        let call_id = format!("burned-{index}");
        assert!(executor.cancel_call(&call_id), "cancel must be recorded");
        let error = executor
            .execute_tool(Some(&call_id), "read_file", &json!({"path": "hello.txt"}))
            .expect_err("a cancelled identity must be refused");
        assert!(
            matches!(error, McpToolExecutorError::Cancelled { .. }),
            "error={error:?}"
        );
    }
    assert_eq!(executor.retained_identity_count_for_test(), 2);
    assert_eq!(executor.retained_call_id_count(), 2);

    for index in 2..8 {
        let call_id = format!("burned-{index}");
        assert!(executor.cancel_call(&call_id));
        let error = executor
            .execute_tool(Some(&call_id), "read_file", &json!({"path": "hello.txt"}))
            .expect_err("the identity quota must bound burned cancellations");
        assert!(
            matches!(error, McpToolExecutorError::CallQuotaExhausted { limit: 2 }),
            "error={error:?}"
        );
    }
    assert_eq!(
        executor.retained_call_id_count(),
        2,
        "burned identities must never exceed the advertised quota"
    );
    assert_eq!(executor.admitted_call_count(), 0);
}

/// A request cancelled before any worker exists still burns its identity and
/// is charged to the quota.
#[cfg(feature = "workspace-io-fault")]
#[test]
fn pre_spawn_cancellation_burns_the_identity_without_a_worker() {
    let fixture = Fixture::new("pre-spawn-cancel");
    let executor =
        McpToolExecutor::new(McpToolExecutorConfig::new(&fixture.root).with_max_tool_calls(1))
            .expect("executor");

    let error = executor.refuse_cancelled_call("never-spawned");
    assert!(
        matches!(error, McpToolExecutorError::Cancelled { .. }),
        "error={error:?}"
    );
    assert_eq!(executor.admitted_call_count(), 0);
    assert_eq!(executor.retained_identity_count_for_test(), 1);
    assert_eq!(executor.retained_call_id_count(), 1);
    // The same identity cannot be admitted later.
    let duplicate = executor
        .execute_tool(
            Some("never-spawned"),
            "read_file",
            &json!({"path": "anything.txt"}),
        )
        .expect_err("a burned identity must stay refused");
    assert!(
        matches!(duplicate, McpToolExecutorError::DuplicateCallId { .. }),
        "error={duplicate:?}"
    );
}

/// A child can exist while its worker owns only a spawn reservation. The
/// process table proves a timeout there, and the exit sweep must still be able
/// to signal and reap the real OS child directly.
#[cfg(all(unix, feature = "workspace-io-fault"))]
#[test]
fn exit_sweep_reaps_a_child_held_between_spawn_and_record() {
    let fixture = Fixture::new("exit-window");
    let executor = Arc::new(
        McpToolExecutor::new(
            McpToolExecutorConfig::new(&fixture.root)
                .with_process_cleanup_timeout(Duration::from_millis(300)),
        )
        .expect("executor"),
    );
    let gate = Arc::new(SeamGate::default());
    executor
        .processes_for_test()
        .set_after_os_spawn_hook(Arc::new({
            let gate = Arc::clone(&gate);
            move || {
                gate.mark_started();
                gate.wait_released();
            }
        }));
    let worker = {
        let executor = Arc::clone(&executor);
        std::thread::spawn(move || {
            executor.execute_tool(
                Some("exit-window"),
                "terminal",
                &json!({
                    "argv": [
                        "/bin/sh",
                        "-c",
                        "printf '%s' $$ > exit-window.pid; exec sleep 30"
                    ]
                }),
            )
        })
    };
    gate.wait_started();

    let pid_file = fixture.root.join("exit-window.pid");
    let pid_deadline = Instant::now() + Duration::from_secs(5);
    let pid = loop {
        if let Ok(text) = fs::read_to_string(&pid_file)
            && let Ok(pid) = text.trim().parse::<u32>()
        {
            break pid;
        }
        assert!(
            Instant::now() < pid_deadline,
            "child pid file never appeared"
        );
        std::thread::sleep(Duration::from_millis(10));
    };
    assert!(registered_child_for_test(pid));
    assert_eq!(
        unsafe { libc::kill(pid as libc::pid_t, 0) },
        0,
        "the reservation-owned child must be alive before the sweep"
    );

    let proof = executor.shutdown();
    assert!(
        matches!(proof, ProcessCleanupProof::TimedOut { .. }),
        "a reservation-only table must prove a timeout: {proof:?}"
    );
    assert_eq!(
        unsafe { libc::kill(pid as libc::pid_t, 0) },
        0,
        "the child must still be alive while only its reservation exists"
    );

    assert!(
        sweep_registered_child_for_test(pid, Instant::now() + Duration::from_secs(2)),
        "the exit sweep must prove the reservation-owned child gone"
    );
    let gone_deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
        if rc != 0 {
            break;
        }
        assert!(
            Instant::now() < gone_deadline,
            "the swept child must be signalled and reaped"
        );
        std::thread::sleep(Duration::from_millis(10));
    }

    gate.release();
    let _ = worker.join();
}

/// A request cancelled immediately after admission's first token check must
/// still never prepare or publish. The cancellation source is consumed again
/// under the admission lock after the call is registered; this source reports
/// "not cancelled" on the first observation and "cancelled" on the second,
/// exactly modelling a cancellation that lands in that boundary.
#[cfg(feature = "workspace-io-fault")]
#[test]
fn cancellation_immediately_after_the_admission_token_check_never_prepares() {
    use std::sync::atomic::AtomicUsize;

    let fixture = Fixture::new("post-token-cancel");
    let executor = Arc::new(
        McpToolExecutor::new(McpToolExecutorConfig::new(&fixture.root)).expect("executor"),
    );
    let observations = Arc::new(AtomicUsize::new(0));
    let source = {
        let observations = Arc::clone(&observations);
        AdmissionCancellation::new(move || observations.fetch_add(1, Ordering::SeqCst) >= 1)
    };

    let error = executor
        .execute_tool_with_cancellation(
            Some("post-token-call"),
            "write_file",
            &json!({"path": "post-token.txt", "content": "leaked\n"}),
            Some(source),
        )
        .expect_err("a cancellation after the token check must refuse the call");
    assert!(
        matches!(error, McpToolExecutorError::Cancelled { ref call_id } if call_id == "post-token-call"),
        "error={error:?}"
    );
    assert!(
        observations.load(Ordering::SeqCst) >= 2,
        "admission must consume the request cancellation again after registration"
    );
    assert_eq!(
        executor.admitted_call_count(),
        0,
        "the boundary-cancelled call must not remain admitted"
    );
    assert_eq!(
        executor.retained_identity_count_for_test(),
        1,
        "the refused identity must be burned and charged exactly once"
    );
    assert_eq!(executor.retained_call_id_count(), 1);
    assert_eq!(
        executor.durable_commit_count_for_test(),
        0,
        "prepare must never have started: no durable start/commit was written"
    );
    assert!(
        !fixture.root.join("post-token.txt").exists(),
        "no effect may be published after a boundary cancellation"
    );
}

/// A group leader can exit before the exit sweep runs. Its unreaped zombie
/// must not hide live descendants: the sweep signals the process group before
/// it reaps the leader, so the descendant cannot outlive the leader.
#[cfg(all(unix, feature = "workspace-io-fault"))]
#[test]
fn exit_sweep_signals_the_group_after_its_leader_exited() {
    fn process_alive(pid: u32) -> bool {
        unsafe { libc::kill(pid as libc::pid_t, 0) == 0 }
    }

    let fixture = Fixture::new("exit-group");
    let executor = Arc::new(
        McpToolExecutor::new(
            McpToolExecutorConfig::new(&fixture.root)
                .with_process_cleanup_timeout(Duration::from_millis(300)),
        )
        .expect("executor"),
    );
    let gate = Arc::new(SeamGate::default());
    executor
        .processes_for_test()
        .set_after_os_spawn_hook(Arc::new({
            let gate = Arc::clone(&gate);
            move || {
                gate.mark_started();
                gate.wait_released();
            }
        }));
    let worker = {
        let executor = Arc::clone(&executor);
        std::thread::spawn(move || {
            executor.execute_tool(
                Some("exit-group"),
                "terminal",
                &json!({
                    "argv": [
                        "/bin/sh",
                        "-c",
                        "sleep 30 & printf '%s' $! > desc.pid; printf '%s' $$ > root.pid; exit 0"
                    ]
                }),
            )
        })
    };
    gate.wait_started();

    let read_pid = |name: &str| -> u32 {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Ok(text) = fs::read_to_string(fixture.root.join(name))
                && let Ok(pid) = text.trim().parse::<u32>()
            {
                return pid;
            }
            assert!(
                Instant::now() < deadline,
                "the child pid file {name} never appeared"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    };
    let descendant = read_pid("desc.pid");
    let root = read_pid("root.pid");
    assert!(
        registered_child_for_test(root),
        "the spawned group leader must be registered"
    );

    assert!(
        sweep_registered_child_for_test(root, Instant::now() + Duration::from_secs(2)),
        "the exit sweep must prove the group leader gone"
    );
    let gone_deadline = Instant::now() + Duration::from_secs(3);
    while process_alive(descendant) {
        assert!(
            Instant::now() < gone_deadline,
            "a descendant of an already-exited leader must be killed with its group"
        );
        std::thread::sleep(Duration::from_millis(10));
    }

    gate.release();
    let _ = worker.join();
}

/// An accepted cancellation intent is never erased by a failed attempt. A
/// later attempt with the same explicit client id is still refused before
/// prepare, even when the earlier attempt failed tool validation.
#[cfg(feature = "workspace-io-fault")]
#[test]
fn a_rejected_attempt_keeps_its_intent_until_a_valid_attempt_is_refused() {
    let fixture = Fixture::new("intent-retained");
    fs::write(fixture.root.join("hello.txt"), "hello\n").expect("hello file");
    let executor = executor(&fixture.root);

    assert!(
        executor.cancel_call("retained-intent"),
        "the intent is recorded before the call fails validation"
    );
    let rejected = executor
        .execute_tool(Some("retained-intent"), "not_a_tool", &json!({}))
        .expect_err("unknown tool");
    assert!(matches!(rejected, McpToolExecutorError::UnknownTool { .. }));
    assert_eq!(
        executor.pending_pre_admission_cancellations_for_test(),
        1,
        "a failed attempt must not erase an accepted cancellation intent"
    );

    let valid = executor
        .execute_tool(
            Some("retained-intent"),
            "read_file",
            &json!({"path": "hello.txt"}),
        )
        .expect_err("the later valid attempt with the cancelled id must be refused");
    assert!(
        matches!(valid, McpToolExecutorError::Cancelled { ref call_id } if call_id == "retained-intent"),
        "error={valid:?}"
    );
    assert_eq!(
        executor.pending_pre_admission_cancellations_for_test(),
        0,
        "admission consumes the intent when it refuses the call"
    );
    assert_eq!(executor.admitted_call_count(), 0);
    assert_eq!(
        executor.retained_identity_count_for_test(),
        1,
        "the refused identity is burned exactly once"
    );
}

/// A cancellation that lands after admission's registered token check, but
/// before the handler observes its cancellation branch, must still be visible
/// to the publication fence. The request source is retained in the call state
/// and consulted by the fence, so no prepare and no effect may happen.
///
/// The source reports "not cancelled" for admission's two checks and
/// "cancelled" for every later observation, exactly modelling that boundary.
#[cfg(feature = "workspace-io-fault")]
#[test]
fn cancellation_after_the_registered_token_check_never_prepares() {
    use std::sync::atomic::AtomicUsize;

    let fixture = Fixture::new("post-registration-cancel");
    let executor = Arc::new(
        McpToolExecutor::new(McpToolExecutorConfig::new(&fixture.root)).expect("executor"),
    );
    let observations = Arc::new(AtomicUsize::new(0));
    let source = {
        let observations = Arc::clone(&observations);
        AdmissionCancellation::new(move || observations.fetch_add(1, Ordering::SeqCst) >= 2)
    };

    let result = executor
        .execute_tool_with_cancellation(
            Some("post-registration-call"),
            "write_file",
            &json!({"path": "post-registration.txt", "content": "leaked\n"}),
            Some(source),
        )
        .expect("a fence-level cancellation returns a failed tool result, not an executor error");
    assert!(
        !result.ok,
        "the cancelled call must fail at or before prepare: {result:?}"
    );
    assert!(
        observations.load(Ordering::SeqCst) >= 3,
        "the publication fence must consult the retained request source"
    );
    assert_eq!(
        executor.durable_prepare_count_for_test(),
        0,
        "prepare must never run for a call cancelled before its first effect"
    );
    assert_eq!(executor.durable_commit_count_for_test(), 0);
    assert!(
        !fixture.root.join("post-registration.txt").exists(),
        "no effect may be published after a fence-visible cancellation"
    );
}

/// A request held before admission must be refused when the transport's
/// terminal overflow latch closes, even though no teardown has run yet and the
/// executor is not `closed`. The worker is released after the latch, so on the
/// old behavior it would admit and publish the write.
#[cfg(feature = "workspace-io-fault")]
#[test]
fn the_terminal_overflow_latch_refuses_a_worker_held_before_admission() {
    let fixture = Fixture::new("gate-pre-admission");
    let executor = Arc::new(
        McpToolExecutor::new(McpToolExecutorConfig::new(&fixture.root)).expect("executor"),
    );
    let gate = Arc::new(AtomicBool::new(false));
    executor.set_admission_gate(Arc::clone(&gate));
    let seam = Arc::new(SeamGate::default());
    executor.set_pre_admission_observer_for_test(Arc::new({
        let seam = Arc::clone(&seam);
        move |_| {
            seam.mark_started();
            seam.wait_released();
        }
    }));

    let worker = {
        let executor = Arc::clone(&executor);
        std::thread::spawn(move || {
            executor.execute_tool(
                Some("gate-held-call"),
                "write_file",
                &json!({"path": "gate-held.txt", "content": "leaked\n"}),
            )
        })
    };
    seam.wait_started();
    // Close the transport latch exactly as a reader-queue overflow does. The
    // executor is not closed and no watchdog teardown has run.
    gate.store(true, Ordering::SeqCst);
    seam.release();

    let result = worker.join().expect("held worker");
    assert!(
        matches!(result, Err(McpToolExecutorError::Closed)),
        "a latched terminal input must refuse the queued call: {result:?}"
    );
    assert_eq!(executor.admitted_call_count(), 0);
    assert_eq!(executor.retained_identity_count_for_test(), 0);
    assert!(
        !fixture.root.join("gate-held.txt").exists(),
        "a refused queued call must not publish an effect"
    );
}

/// The overflow hook cancels an already-active call as soon as the terminal
/// latch closes, and every later call is refused at admission.
///
/// The call is held inside the atomic write's staging step, after admission and
/// prepare: the publication fence must refuse it when the latch cancels the
/// call's own token, so the staged bytes are never published.
#[cfg(feature = "workspace-io-fault")]
#[test]
fn terminal_input_cancels_an_active_call_and_refuses_a_later_one() {
    let fixture = Fixture::new("overflow-active");
    let executor = Arc::new(
        McpToolExecutor::new(McpToolExecutorConfig::new(&fixture.root)).expect("executor"),
    );
    let server = RustScriptToolServer::from_executor(Arc::clone(&executor)).expect("server");
    let staging = Arc::new(SeamGate::default());
    executor
        .filesystem_for_test()
        .inject_during_staging(Arc::new({
            let staging = Arc::clone(&staging);
            move || {
                staging.mark_started();
                staging.wait_released();
            }
        }));
    let worker = {
        let executor = Arc::clone(&executor);
        std::thread::spawn(move || {
            executor.execute_tool(
                Some("active-overflow"),
                "write_file",
                &json!({"path": "overflow-active.txt", "content": "leaked\n"}),
            )
        })
    };
    staging.wait_started();

    // Close the terminal input latch exactly as a reader-queue overflow does.
    server.terminate_input_for_test();
    staging.release();

    let result = worker.join().expect("active worker");
    match result {
        Ok(result) => {
            assert!(
                !result.ok,
                "the cancelled active call must not report success: {result:?}"
            );
            assert_eq!(
                result.error.as_ref().map(|error| error.code.as_str()),
                Some("cancelled"),
                "the cancelled active call must report the typed cancellation: {result:?}"
            );
        }
        Err(error) => assert!(
            matches!(error, McpToolExecutorError::Cancelled { .. }),
            "the cancelled active call must report cancellation, not {error:?}"
        ),
    }
    assert!(
        !fixture.root.join("overflow-active.txt").exists(),
        "a call cancelled while staging must not publish its effect"
    );

    let late = executor.execute_tool(
        Some("late-after-overflow"),
        "read_file",
        &json!({"path": "hello.txt"}),
    );
    assert!(
        matches!(late, Err(McpToolExecutorError::Closed)),
        "a call after the terminal latch must be refused: {late:?}"
    );
}

/// A worker parked between the admission gate check and the registration of
/// its call must not escape a terminal input overflow: the overflow latch is
/// taken under the admission lock, registration re-reads it, and the
/// publication fence reads it too, so the write can never be published.
#[cfg(feature = "workspace-io-fault")]
#[test]
fn overflow_between_the_gate_check_and_registration_writes_nothing() {
    let fixture = Fixture::new("gate-at-registration");
    let executor = Arc::new(
        McpToolExecutor::new(McpToolExecutorConfig::new(&fixture.root)).expect("executor"),
    );
    let server = RustScriptToolServer::from_executor(Arc::clone(&executor)).expect("server");
    let seam = Arc::new(SeamGate::default());
    executor.set_admission_observer_for_test(Arc::new({
        let seam = Arc::clone(&seam);
        move |call_id: &str| {
            if call_id == "gate-registration-call" {
                seam.mark_started();
                seam.wait_released();
            }
        }
    }));

    let worker = {
        let executor = Arc::clone(&executor);
        std::thread::spawn(move || {
            executor.execute_tool(
                Some("gate-registration-call"),
                "write_file",
                &json!({"path": "gate-registration.txt", "content": "leaked\n"}),
            )
        })
    };
    seam.wait_started();

    // Close the terminal latch exactly as a reader-queue overflow does, from
    // another thread: the latch and the cancellation snapshot both need the
    // admission lock the parked worker currently holds.
    let overflow = {
        let server = server.clone();
        std::thread::spawn(move || server.terminate_input_for_test())
    };
    std::thread::sleep(Duration::from_millis(100));
    seam.release();

    let result = worker.join().expect("parked worker");
    overflow.join().expect("overflow thread");
    assert!(
        !result.as_ref().is_ok_and(|result| result.ok),
        "a call whose registration raced the overflow must not succeed: {result:?}"
    );
    assert_eq!(
        executor.durable_prepare_count_for_test(),
        0,
        "no durable prepare may run for a call cancelled at registration"
    );
    assert_eq!(executor.durable_commit_count_for_test(), 0);
    assert!(
        !fixture.root.join("gate-registration.txt").exists(),
        "a call cancelled at registration must not publish an artifact"
    );
}

/// A cancellation that lands after a call's durable run check has passed, but
/// before its durable parent record is written, must refuse the prepare. The
/// durable implementation cancels from inside `assert_active_run`, which is
/// exactly the interval the lifecycle previously left open.
#[cfg(feature = "workspace-io-fault")]
#[test]
fn cancellation_between_assert_active_run_and_prepare_never_prepares() {
    use std::sync::OnceLock;

    struct CancelInAssertActiveRun {
        lifecycle: OnceLock<CapabilityLifecycle>,
        prepares: std::sync::atomic::AtomicUsize,
        call_id: String,
    }

    impl DurableToolLifecycle for CancelInAssertActiveRun {
        fn assert_active_run(&self, _run_id: &str) -> Result<(), LifecycleError> {
            let lifecycle = self.lifecycle.get().expect("lifecycle installed");
            lifecycle.request_call_cancellation(&self.call_id);
            Ok(())
        }

        fn prepare_parent(
            &self,
            _run_id: &str,
            _call_id: &str,
            _tool_name: &str,
        ) -> Result<(), LifecycleError> {
            self.prepares.fetch_add(1, Ordering::SeqCst);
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

    let fixture = Fixture::new("prepare-fence");
    let owner = CapabilityOwner::new("mcp", "prepare-fence", "run").expect("owner");
    let durable = Arc::new(CancelInAssertActiveRun {
        lifecycle: OnceLock::new(),
        prepares: std::sync::atomic::AtomicUsize::new(0),
        call_id: "prepare-fence-call".to_string(),
    });
    let lifecycle = CapabilityLifecycle::builder()
        .owner(owner.clone())
        .registry_identity("registry-prepare-fence")
        .workspace(fixture.root.clone())
        .limits(LifecycleLimits {
            max_tool_calls: 8,
            max_output_bytes: 4096,
            max_summary_bytes: 4096,
        })
        .deadline_ms(u64::MAX)
        .clock(Arc::new(SystemClock))
        .tokens(Arc::new(UuidIssuer))
        .durable(Arc::clone(&durable) as Arc<dyn DurableToolLifecycle>)
        .approval(Arc::new(AllowAllApproval))
        .build()
        .expect("lifecycle");
    let _ = durable.lifecycle.set(lifecycle.clone());

    let metadata = PrepareMetadata {
        run_id: owner.run().to_string(),
        call_id: "prepare-fence-call".to_string(),
        tool_name: "write_file".to_string(),
        argument_digest: "digest".to_string(),
        registry_identity: "registry-prepare-fence".to_string(),
        risk_class: CapabilityRisk::Write,
        summary: "fenced prepare".to_string(),
    };
    let outcome = lifecycle.prepare(&owner, metadata);
    assert!(
        matches!(outcome, Err(LifecycleError::Cancelled)),
        "a cancellation between the run check and the prepare boundary must refuse: {outcome:?}"
    );
    assert_eq!(
        durable.prepares.load(Ordering::SeqCst),
        0,
        "the durable prepare must never run for a cancelled call"
    );
}

/// A reservation that publishes while the sweep is waiting on another root
/// must be signalled by the same loop.
///
/// The old sweep sampled quiescence before the wait and, at its cap, counted
/// the entries that appeared during the wait without signalling them, so the
/// late child survived. The test runs in its own process because the
/// production sweep is process-global.
#[cfg(all(unix, feature = "workspace-io-fault"))]
const SWEEP_LATE_PUBLISH_CHILD: &str = "RUSTSCRIPT_AGENT_SWEEP_LATE_PUBLISH_CHILD";

#[cfg(all(unix, feature = "workspace-io-fault"))]
#[test]
fn sweep_signals_a_child_published_while_another_root_is_reaped() {
    if std::env::var_os(SWEEP_LATE_PUBLISH_CHILD).is_none() {
        let base = std::env::temp_dir().join(format!(
            "mcp-sweep-late-{}-{}",
            std::process::id(),
            NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&base).expect("late-publish base");
        let output =
            std::process::Command::new(std::env::current_exe().expect("test executable path"))
                .args([
                    "--exact",
                    "sweep_signals_a_child_published_while_another_root_is_reaped",
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env(SWEEP_LATE_PUBLISH_CHILD, "1")
                .env(
                    "RUSTSCRIPT_AGENT_TEST_SPAWN_BEFORE_RECORD_PARK_FILE",
                    base.join("spawn.park"),
                )
                .env(
                    "RUSTSCRIPT_AGENT_TEST_SPAWN_BEFORE_RECORD_RELEASE_FILE",
                    base.join("spawn.release"),
                )
                .env(
                    "RUSTSCRIPT_AGENT_TEST_SWEEP_REAP_PARK_FILE",
                    base.join("reap.park"),
                )
                .env(
                    "RUSTSCRIPT_AGENT_TEST_SWEEP_REAP_RELEASE_FILE",
                    base.join("reap.release"),
                )
                .output()
                .expect("run isolated late-publish sweep");
        let _ = fs::remove_dir_all(&base);
        assert!(
            output.status.success(),
            "isolated late-publish sweep failed\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }

    let spawn_park = std::env::var_os("RUSTSCRIPT_AGENT_TEST_SPAWN_BEFORE_RECORD_PARK_FILE")
        .map(PathBuf::from)
        .expect("spawn park path");
    let spawn_release = std::env::var_os("RUSTSCRIPT_AGENT_TEST_SPAWN_BEFORE_RECORD_RELEASE_FILE")
        .map(PathBuf::from)
        .expect("spawn release path");
    let reap_park = std::env::var_os("RUSTSCRIPT_AGENT_TEST_SWEEP_REAP_PARK_FILE")
        .map(PathBuf::from)
        .expect("reap park path");
    let reap_release = std::env::var_os("RUSTSCRIPT_AGENT_TEST_SWEEP_REAP_RELEASE_FILE")
        .map(PathBuf::from)
        .expect("reap release path");

    let fixture = Fixture::new("sweep-late");
    let executor = Arc::new(
        McpToolExecutor::new(McpToolExecutorConfig::new(&fixture.root)).expect("executor"),
    );

    // 1. The first spawn parks between its OS spawn and the recording of its
    //    pid: a child the first drain cannot name yet.
    let late = {
        let executor = Arc::clone(&executor);
        std::thread::spawn(move || {
            executor.execute_tool(
                Some("sweep-late-reservation"),
                "terminal",
                &json!({"argv": ["/bin/sh", "-c", "exec sleep 300"]}),
            )
        })
    };
    let park_deadline = Instant::now() + Duration::from_secs(20);
    while !spawn_park.exists() {
        assert!(
            Instant::now() < park_deadline,
            "the worker never reached the create-before-record window"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    let late_pid: u32 = fs::read_to_string(&spawn_park)
        .expect("parked pid file")
        .trim()
        .parse()
        .expect("parked pid");
    assert!(
        !registered_child_for_test(late_pid),
        "the late child must be invisible to the first drain"
    );

    // 2. A registered, visible root whose reap consumes the sweep's budget.
    let background = executor
        .execute_tool(
            Some("sweep-visible-root"),
            "terminal",
            &json!({
                "argv": ["/bin/sh", "-c", "printf '%s' $$ > root.pid; exec sleep 300"],
                "background": true
            }),
        )
        .expect("background spawn");
    let _process_id = background.data["process_id"]
        .as_str()
        .expect("background process id")
        .to_string();
    let root: u32 = {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Ok(text) = fs::read_to_string(fixture.root.join("root.pid"))
                && let Ok(pid) = text.trim().parse::<u32>()
            {
                break pid;
            }
            assert!(
                Instant::now() < deadline,
                "the root pid file never appeared"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    };

    let sweep =
        std::thread::spawn(|| sweep_spawned_children(Instant::now() + Duration::from_millis(100)));
    let park_deadline = Instant::now() + Duration::from_secs(20);
    while !reap_park.exists() {
        assert!(
            Instant::now() < park_deadline,
            "the sweep never reached the visible root's reap wait"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    let parked_root: u32 = fs::read_to_string(&reap_park)
        .expect("reap park file")
        .trim()
        .parse()
        .expect("parked reap pid");
    assert_eq!(
        parked_root, root,
        "only the visible root may be in the first drain: parked={parked_root} root={root} late={late_pid}"
    );

    // 3. The parked reservation records its pid and publishes while the sweep
    //    is still inside the root's reap. It was not part of the first drain,
    //    so only a re-drain can catch it.
    fs::write(&spawn_release, b"release").expect("release late spawn");
    let recorded_deadline = Instant::now() + Duration::from_secs(10);
    while !registered_child_for_test(late_pid) {
        assert!(
            Instant::now() < recorded_deadline,
            "the released reservation must record its pid"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    // Let the sweep reach its hard cap with the newly visible root still
    // undrained.
    std::thread::sleep(Duration::from_millis(1500));
    fs::write(&reap_release, b"release").expect("release the reap wait");
    let retained = sweep.join().expect("sweep thread");

    let gone_deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let alive = unsafe { libc::kill(late_pid as libc::pid_t, 0) == 0 };
        if !alive {
            break;
        }
        assert!(
            Instant::now() < gone_deadline,
            "a child that became visible after the first drain must be caught by the final drain (retained={retained})"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(retained, 0, "the sweep must prove every batch gone");
    let late_result = late.join().expect("late worker");
    let _ = late_result;
}

/// The production exit sweep and an ordinary cleanup must never signal a
/// process group whose ownership was not proven at signal time.
///
/// The sweep reaps the root first; the ordinary cleanup then runs against the
/// same handle. Its old group number is no longer ours, so it must not be
/// signalled. The test runs in its own process because the production sweep is
/// process-global and would otherwise signal children of concurrently running
/// tests.
#[cfg(all(unix, feature = "workspace-io-fault"))]
const SWEEP_GROUP_RACE_CHILD: &str = "RUSTSCRIPT_AGENT_SWEEP_GROUP_RACE_CHILD";

#[cfg(all(unix, feature = "workspace-io-fault"))]
#[test]
fn sweep_and_ordinary_cleanup_never_signal_an_unowned_group() {
    if std::env::var_os(SWEEP_GROUP_RACE_CHILD).is_none() {
        let base = std::env::temp_dir().join(format!(
            "mcp-sweep-race-{}-{}",
            std::process::id(),
            NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&base).expect("race base");
        let output =
            std::process::Command::new(std::env::current_exe().expect("test executable path"))
                .args([
                    "--exact",
                    "sweep_and_ordinary_cleanup_never_signal_an_unowned_group",
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env(SWEEP_GROUP_RACE_CHILD, "1")
                .output()
                .expect("run isolated sweep race");
        let _ = fs::remove_dir_all(&base);
        assert!(
            output.status.success(),
            "isolated sweep race failed\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }

    let fixture = Fixture::new("sweep-race");
    let executor = Arc::new(
        McpToolExecutor::new(
            McpToolExecutorConfig::new(&fixture.root)
                .with_process_cleanup_timeout(Duration::from_millis(300)),
        )
        .expect("executor"),
    );
    let background = executor
        .execute_tool(
            Some("sweep-race-root"),
            "terminal",
            &json!({
                "argv": ["/bin/sh", "-c", "printf '%s' $$ > root.pid; exec sleep 300"],
                "background": true
            }),
        )
        .expect("background spawn");
    assert!(
        background.data["process_id"].as_str().is_some(),
        "the background spawn must be recorded in the process table"
    );
    let root: u32 = {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Ok(text) = fs::read_to_string(fixture.root.join("root.pid"))
                && let Ok(pid) = text.trim().parse::<u32>()
            {
                break pid;
            }
            assert!(
                Instant::now() < deadline,
                "the root pid file never appeared"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    };
    let mut sentinel = std::process::Command::new("/bin/sleep")
        .arg("300")
        .spawn()
        .expect("sentinel process");

    // Every numeric group signal fired by the production helper is recorded
    // with its instant, for either path.
    let signals: Arc<Mutex<Vec<(u32, Instant)>>> = Arc::new(Mutex::new(Vec::new()));
    set_sweep_group_observer_for_test(Arc::new({
        let signals = Arc::clone(&signals);
        move |pid| {
            signals
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .push((pid, Instant::now()));
        }
    }));

    // The ordinary cleanup is ready and racing, but its group signal can only
    // run after the sweep has reaped the root: that is the ordering the old
    // unconditional `kill(-pid)` got wrong.
    let (release_ordinary, wait_release) = std::sync::mpsc::channel::<()>();
    let ordinary = {
        let executor = Arc::clone(&executor);
        std::thread::spawn(move || {
            let _ = wait_release.recv();
            // The ordinary teardown of the recorded handle: it runs the same
            // tree cleanup (and group signal) a normal shutdown uses.
            let _ = executor
                .processes_for_test()
                .shutdown_all_within(Instant::now() + Duration::from_millis(300));
        })
    };
    let sweep =
        std::thread::spawn(|| sweep_spawned_children(Instant::now() + Duration::from_secs(5)));
    let swept = sweep.join().expect("sweep thread");
    let swept_at = Instant::now();
    release_ordinary.send(()).expect("release ordinary cleanup");
    ordinary.join().expect("ordinary cleanup thread");
    clear_sweep_group_observer_for_test();

    let observed = signals
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone();
    assert_eq!(swept, 0, "the sweep must prove the root gone");
    assert!(
        observed.iter().any(|(pid, _)| *pid == root),
        "the sweep must have signalled the root's group: {observed:?}"
    );
    let after_reap = observed
        .iter()
        .filter(|(pid, at)| *pid == root && *at > swept_at)
        .count();
    assert_eq!(
        after_reap, 0,
        "the ordinary reaper must not signal a group whose root the sweep already reaped: {observed:?}"
    );
    assert!(
        unsafe { libc::kill(sentinel.id() as libc::pid_t, 0) == 0 },
        "an unrelated process must never be signalled"
    );
    let _ = sentinel.kill();
    let _ = sentinel.wait();
}

/// The exit sweep's group observation and numeric group signal are
/// serialized against an ordinary reap of the same root.
///
/// The sweep is parked after `waitid(WNOWAIT)` and before `kill(-pid)` while
/// holding the reap lock. A concurrent ordinary `try_wait` must not reap the
/// root or kill its group in that window, because a recycled pid could then
/// name an unrelated group. The sentinel proves no unrelated process was
/// signalled.
#[cfg(all(target_os = "linux", feature = "workspace-io-fault"))]
#[test]
fn exit_sweep_group_signal_is_serialized_with_the_ordinary_reaper() {
    let fixture = Fixture::new("reap-serialized");
    let executor = Arc::new(
        McpToolExecutor::new(
            McpToolExecutorConfig::new(&fixture.root)
                .with_process_cleanup_timeout(Duration::from_millis(300)),
        )
        .expect("executor"),
    );

    let sentinel = std::process::Command::new("/bin/sleep")
        .arg("300")
        .spawn()
        .expect("sentinel process");
    let sentinel_pid = sentinel.id();
    let sentinel = Arc::new(Mutex::new(Some(sentinel)));

    let background = executor
        .execute_tool(
            Some("reap-serialized-background"),
            "terminal",
            &json!({
                "argv": [
                    "/bin/sh",
                    "-c",
                    "sleep 300 & printf '%s' $! > desc.pid; printf '%s' $$ > root.pid; exit 0"
                ],
                "background": true
            }),
        )
        .expect("background spawn");
    let process_id = background.data["process_id"]
        .as_str()
        .expect("background process id")
        .to_string();

    let read_pid = |name: &str| -> u32 {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Ok(text) = fs::read_to_string(fixture.root.join(name))
                && let Ok(pid) = text.trim().parse()
            {
                return pid;
            }
            assert!(
                Instant::now() < deadline,
                "the {name} pid file never appeared"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    };
    let root = read_pid("root.pid");
    let descendant = read_pid("desc.pid");
    // Wait for the leader to become an unreaped zombie: the sweep then
    // observes it with WNOWAIT instead of finding a live child.
    let zombie_deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let stat = fs::read_to_string(format!("/proc/{root}/stat")).unwrap_or_default();
        if stat
            .rfind(')')
            .and_then(|close| stat[close + 1..].split_whitespace().next())
            == Some("Z")
        {
            break;
        }
        assert!(
            Instant::now() < zombie_deadline,
            "the background group leader never exited"
        );
        std::thread::sleep(Duration::from_millis(10));
    }

    let sweep_entered = Arc::new(SeamGate::default());
    set_sweep_group_observer_for_test(Arc::new({
        let sweep_entered = Arc::clone(&sweep_entered);
        move |pid| {
            if pid == root {
                sweep_entered.mark_started();
                sweep_entered.wait_released();
            }
        }
    }));

    let sweep = {
        let sweep_entered = Arc::clone(&sweep_entered);
        std::thread::spawn(move || {
            let swept =
                sweep_registered_child_for_test(root, Instant::now() + Duration::from_secs(5));
            sweep_entered.release();
            swept
        })
    };
    sweep_entered.wait_started();

    let reap_done = Arc::new(AtomicBool::new(false));
    let reaper = {
        let executor = Arc::clone(&executor);
        let reap_done = Arc::clone(&reap_done);
        let process_id = process_id.clone();
        std::thread::spawn(move || {
            let reaped = executor
                .processes_for_test()
                .reap_handle_for_test(&process_id);
            reap_done.store(true, Ordering::SeqCst);
            reaped
        })
    };

    // The ordinary reap must be blocked inside the sweep's observation
    // window: the leader stays an unreaped zombie and the reaper's own group
    // kill has not run, so the descendant is still alive.
    std::thread::sleep(Duration::from_millis(300));
    assert!(
        !reap_done.load(Ordering::SeqCst),
        "an ordinary reap must not interleave between WNOWAIT and the group signal"
    );
    assert!(
        unsafe { libc::kill(root as libc::pid_t, 0) == 0 },
        "the sweep's WNOWAIT window must keep the root unreaped"
    );
    assert!(
        unsafe { libc::kill(descendant as libc::pid_t, 0) == 0 },
        "no reaper may signal the group while the sweep owns the observation"
    );

    sweep_entered.release();
    let swept = sweep.join().expect("sweep thread");
    assert!(swept, "the sweep must prove the group leader gone");
    let _ = reaper.join().expect("reaper thread");

    clear_sweep_group_observer_for_test();
    let gone_deadline = Instant::now() + Duration::from_secs(5);
    for pid in [root, descendant] {
        loop {
            let alive = unsafe { libc::kill(pid as libc::pid_t, 0) == 0 };
            if !alive {
                break;
            }
            assert!(
                Instant::now() < gone_deadline,
                "pid {pid} survived the serialized sweep and reap"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    assert!(
        unsafe { libc::kill(sentinel_pid as libc::pid_t, 0) == 0 },
        "an unrelated process must never be signalled"
    );
    if let Some(mut sentinel) = sentinel
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .take()
    {
        let _ = sentinel.kill();
        let _ = sentinel.wait();
    }
}

/// Re-runs one test in a fresh process when `marker` is absent.
///
/// The exit sweep, the pidfd-failure counter and the process-wide reap lock
/// are all process globals; an isolated child keeps each scenario exact.
#[cfg(all(unix, feature = "workspace-io-fault"))]
fn run_isolated(test: &str, marker: &str, extra_env: &[(&str, PathBuf)]) -> bool {
    if std::env::var_os(marker).is_some() {
        return false;
    }
    let mut command =
        std::process::Command::new(std::env::current_exe().expect("test executable path"));
    command
        .args(["--exact", test, "--nocapture", "--test-threads=1"])
        .env(marker, "1");
    for (name, path) in extra_env {
        command.env(name, path);
    }
    let output = command.output().expect("run isolated test");
    assert!(
        output.status.success(),
        "isolated {test} failed\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    true
}

#[cfg(all(unix, feature = "workspace-io-fault"))]
fn wait_for_file(path: &std::path::Path, deadline: Instant, what: &str) {
    while !path.exists() {
        assert!(Instant::now() < deadline, "{what} never appeared");
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// The durable prepare boundary is call-scoped.
///
/// Call A is parked inside its own `prepare_parent`. Call B must still prepare,
/// conclude its approval facts and be cancelled, and a third call that has not
/// prepared must be cancellable too - all before A is released. A cancellation
/// recorded while A is inside the durable write must still refuse A at its
/// boundary exit, and must keep refusing later prepares of A.
#[cfg(all(unix, feature = "workspace-io-fault"))]
#[test]
fn prepare_gate_is_call_scoped_and_still_refuses_a_cancelled_boundary() {
    struct RecordingDurable {
        prepares: Mutex<Vec<String>>,
        park: Arc<SeamGate>,
    }

    impl DurableToolLifecycle for RecordingDurable {
        fn assert_active_run(&self, _run_id: &str) -> Result<(), LifecycleError> {
            Ok(())
        }

        fn prepare_parent(
            &self,
            _run_id: &str,
            call_id: &str,
            _tool_name: &str,
        ) -> Result<(), LifecycleError> {
            self.prepares
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .push(call_id.to_string());
            // Park inside the durable write itself, after the gate's final
            // cancellation read: this is the window the boundary must cover.
            if call_id == "gate-call-a" {
                self.park.mark_started();
                self.park.wait_released();
            }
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

    let fixture = Fixture::new("prepare-gate-scope");
    let owner = CapabilityOwner::new("mcp", "prepare-gate", "run").expect("owner");
    let park = Arc::new(SeamGate::default());
    let durable = Arc::new(RecordingDurable {
        prepares: Mutex::new(Vec::new()),
        park: Arc::clone(&park),
    });
    let lifecycle = CapabilityLifecycle::builder()
        .owner(owner.clone())
        .registry_identity("registry-prepare-gate")
        .workspace(fixture.root.clone())
        .limits(LifecycleLimits {
            max_tool_calls: 8,
            max_output_bytes: 4096,
            max_summary_bytes: 4096,
        })
        .deadline_ms(u64::MAX)
        .clock(Arc::new(SystemClock))
        .tokens(Arc::new(UuidIssuer))
        .durable(Arc::clone(&durable) as Arc<dyn DurableToolLifecycle>)
        .approval(Arc::new(AllowAllApproval))
        .build()
        .expect("lifecycle");

    let metadata = |call_id: &str| PrepareMetadata {
        run_id: owner.run().to_string(),
        call_id: call_id.to_string(),
        tool_name: "read_file".to_string(),
        argument_digest: "digest".to_string(),
        registry_identity: "registry-prepare-gate".to_string(),
        risk_class: CapabilityRisk::Read,
        summary: "call-scoped prepare".to_string(),
    };

    let parked = {
        let lifecycle = lifecycle.clone();
        let owner = owner.clone();
        let metadata = metadata("gate-call-a");
        std::thread::spawn(move || lifecycle.prepare(&owner, metadata))
    };
    park.wait_started();

    // 1. A different call prepares while call A is parked inside its durable
    //    prepare.
    let (probe_tx, probe_rx) = std::sync::mpsc::channel();
    let probe = {
        let lifecycle = lifecycle.clone();
        let owner = owner.clone();
        let metadata = metadata("gate-call-b");
        std::thread::spawn(move || {
            let _ = probe_tx.send(lifecycle.prepare(&owner, metadata));
        })
    };
    let outcome_b = probe_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("another call's prepare must not wait behind a parked prepare");
    let token_b = match outcome_b {
        Ok(PrepareOutcome::Execute {
            execution_token, ..
        }) => execution_token,
        other => panic!("call B must execute, got {other:?}"),
    };

    // 2. Cancelling B (which has a token) and C (which has none) must both be
    //    recorded before A is released. C's cancellation is the one that used
    //    to wait on A's durable write.
    let (cancel_tx, cancel_rx) = std::sync::mpsc::channel();
    let canceller = {
        let lifecycle = lifecycle.clone();
        std::thread::spawn(move || {
            let b = lifecycle.request_call_cancellation("gate-call-b");
            let c = lifecycle.request_call_cancellation("gate-call-c");
            let a = lifecycle.request_call_cancellation("gate-call-a");
            let _ = cancel_tx.send((b, c, a));
        })
    };
    let (cancelled_b, cancelled_c, cancelled_a) = cancel_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("a cancellation must be recorded without waiting on a durable write");
    assert!(cancelled_b, "B already has an open token to fence");
    assert!(!cancelled_c, "C has not prepared, so no token exists yet");
    assert!(!cancelled_a, "A has no token while it is parked");
    assert!(
        matches!(
            lifecycle.enter_publication(&token_b),
            Err(LifecycleError::Cancelled)
        ),
        "a cancelled call must not publish"
    );

    // 3. Releasing A must refuse the call: the cancellation was recorded while
    //    A was inside its durable write, so no token may be handed out.
    park.release();
    let outcome_a = parked.join().expect("parked prepare");
    assert!(
        matches!(outcome_a, Err(LifecycleError::Cancelled)),
        "a cancellation recorded inside the durable prepare must refuse it: {outcome_a:?}"
    );
    probe.join().expect("probe prepare");
    canceller.join().expect("cancellation thread");

    let refused_c = lifecycle.prepare(&owner, metadata("gate-call-c"));
    assert!(
        matches!(refused_c, Err(LifecycleError::Cancelled)),
        "a durable prepare after the call's own cancellation must be refused: {refused_c:?}"
    );
    assert_eq!(
        *durable
            .prepares
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()),
        vec!["gate-call-a".to_string(), "gate-call-b".to_string()],
        "A crossed its durable boundary before the cancellation; C and the A retry never did"
    );
    assert_eq!(lifecycle.open_token_count(), 1);
}

/// A cancellation recorded while the durable `prepare_parent` is running must
/// still refuse the call.
///
/// The call's one gate stays in its map entry from the boundary through the
/// token handoff, and the cancellation is recorded in the shared prepare
/// ledger, so a prepare that already entered the durable write still observes
/// the intent before it can hand out a token.
#[cfg(all(unix, feature = "workspace-io-fault"))]
#[test]
fn cancellation_inside_prepare_parent_refuses_the_call() {
    struct ParkedDurable {
        park: Arc<SeamGate>,
        prepares: Mutex<Vec<String>>,
    }

    impl DurableToolLifecycle for ParkedDurable {
        fn assert_active_run(&self, _run_id: &str) -> Result<(), LifecycleError> {
            Ok(())
        }

        fn prepare_parent(
            &self,
            _run_id: &str,
            call_id: &str,
            _tool_name: &str,
        ) -> Result<(), LifecycleError> {
            self.prepares
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .push(call_id.to_string());
            if call_id == "inside-prepare-call" {
                self.park.mark_started();
                self.park.wait_released();
            }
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

    let fixture = Fixture::new("prepare-parent-cancel");
    let owner = CapabilityOwner::new("mcp", "prepare-parent", "run").expect("owner");
    let park = Arc::new(SeamGate::default());
    let durable = Arc::new(ParkedDurable {
        park: Arc::clone(&park),
        prepares: Mutex::new(Vec::new()),
    });
    let metadata = |call_id: &str| PrepareMetadata {
        run_id: owner.run().to_string(),
        call_id: call_id.to_string(),
        tool_name: "read_file".to_string(),
        argument_digest: "digest".to_string(),
        registry_identity: "registry-prepare-parent".to_string(),
        risk_class: CapabilityRisk::Read,
        summary: "cancelled inside prepare_parent".to_string(),
    };
    let lifecycle = CapabilityLifecycle::builder()
        .owner(owner.clone())
        .registry_identity("registry-prepare-parent")
        .workspace(fixture.root.clone())
        .limits(LifecycleLimits {
            max_tool_calls: 8,
            max_output_bytes: 4096,
            max_summary_bytes: 4096,
        })
        .deadline_ms(u64::MAX)
        .clock(Arc::new(SystemClock))
        .tokens(Arc::new(UuidIssuer))
        .durable(Arc::clone(&durable) as Arc<dyn DurableToolLifecycle>)
        .approval(Arc::new(AllowAllApproval))
        .build()
        .expect("lifecycle");

    let parked = {
        let lifecycle = lifecycle.clone();
        let owner = owner.clone();
        let metadata = metadata("inside-prepare-call");
        std::thread::spawn(move || lifecycle.prepare(&owner, metadata))
    };
    park.wait_started();
    assert_eq!(
        lifecycle.open_token_state_count_for_test(),
        0,
        "the durable boundary must run before any token exists"
    );
    assert!(
        !lifecycle.request_call_cancellation("inside-prepare-call"),
        "a call inside its durable prepare has no token to fence yet"
    );
    park.release();

    let outcome = parked.join().expect("parked prepare");
    assert!(
        matches!(outcome, Err(LifecycleError::Cancelled)),
        "a cancellation recorded inside prepare_parent must refuse the call: {outcome:?}"
    );
    assert_eq!(
        lifecycle.open_token_count(),
        0,
        "a refused prepare must not hand out a token"
    );

    // The refusal is durable: a retry never reaches the durable write again.
    let crossed = durable
        .prepares
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .len();
    let retry = lifecycle.prepare(&owner, metadata("inside-prepare-call"));
    assert!(
        matches!(retry, Err(LifecycleError::Cancelled)),
        "the recorded cancellation must refuse every later prepare: {retry:?}"
    );
    assert_eq!(
        durable
            .prepares
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len(),
        crossed,
        "a refused prepare must not cross the durable boundary again"
    );
}

/// A cancellation recorded while `commit_started` runs must reach the token's
/// publication fence.
///
/// No token exists during that durable write, so the intent is recorded in the
/// shared prepare ledger. The token created right afterwards must inherit it as
/// its own publication cancellation instead of admitting a write.
#[cfg(all(unix, feature = "workspace-io-fault"))]
#[test]
fn cancellation_inside_commit_started_fences_the_publication() {
    struct ParkedStart {
        park: Arc<SeamGate>,
    }

    impl DurableToolLifecycle for ParkedStart {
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

        fn commit_started(&self, record: &DurableStarted) -> Result<(), LifecycleError> {
            if record.call_id == "inside-commit-call" {
                self.park.mark_started();
                self.park.wait_released();
            }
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

    let fixture = Fixture::new("commit-started-cancel");
    let owner = CapabilityOwner::new("mcp", "commit-started", "run").expect("owner");
    let park = Arc::new(SeamGate::default());
    let durable = Arc::new(ParkedStart {
        park: Arc::clone(&park),
    });
    let lifecycle = CapabilityLifecycle::builder()
        .owner(owner.clone())
        .registry_identity("registry-commit-started")
        .workspace(fixture.root.clone())
        .limits(LifecycleLimits {
            max_tool_calls: 8,
            max_output_bytes: 4096,
            max_summary_bytes: 4096,
        })
        .deadline_ms(u64::MAX)
        .clock(Arc::new(SystemClock))
        .tokens(Arc::new(UuidIssuer))
        .durable(Arc::clone(&durable) as Arc<dyn DurableToolLifecycle>)
        .approval(Arc::new(AllowAllApproval))
        .build()
        .expect("lifecycle");

    let parked = {
        let lifecycle = lifecycle.clone();
        let owner = owner.clone();
        let metadata = PrepareMetadata {
            run_id: owner.run().to_string(),
            call_id: "inside-commit-call".to_string(),
            tool_name: "read_file".to_string(),
            argument_digest: "digest".to_string(),
            registry_identity: "registry-commit-started".to_string(),
            risk_class: CapabilityRisk::Read,
            summary: "cancelled inside commit_started".to_string(),
        };
        std::thread::spawn(move || lifecycle.prepare(&owner, metadata))
    };
    park.wait_started();
    assert!(
        !lifecycle.request_call_cancellation("inside-commit-call"),
        "the call has no token while its durable start is being written"
    );
    park.release();

    let token = match parked.join().expect("parked prepare") {
        Ok(PrepareOutcome::Execute {
            execution_token, ..
        }) => execution_token,
        other => panic!("the durable start already acknowledged, got {other:?}"),
    };
    assert!(
        matches!(
            lifecycle.enter_publication(&token),
            Err(LifecycleError::Cancelled)
        ),
        "the prepare cancellation must be inherited by the publication fence"
    );
}

/// A child recorded at the OS spawn is sweepable before its worker publishes.
///
/// The worker parks between the spawn and its publication, so the only thing
/// that can stop the child at the exit cap is the registry entry written at
/// the spawn. The spawn effect must also be recorded before that worker can be
/// abandoned.
#[cfg(all(unix, feature = "workspace-io-fault"))]
const SWEEP_UNPUBLISHED_CHILD: &str = "RUSTSCRIPT_AGENT_SWEEP_UNPUBLISHED_CHILD";

#[cfg(all(unix, feature = "workspace-io-fault"))]
#[test]
fn sweep_reaps_a_child_recorded_before_its_publication() {
    let base = std::env::temp_dir().join(format!(
        "mcp-sweep-unpublished-{}-{}",
        std::process::id(),
        NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir_all(&base).expect("unpublished-sweep base");
    if run_isolated(
        "sweep_reaps_a_child_recorded_before_its_publication",
        SWEEP_UNPUBLISHED_CHILD,
        &[
            (
                "RUSTSCRIPT_AGENT_TEST_SPAWN_PARK_FILE",
                base.join("spawn.park"),
            ),
            (
                "RUSTSCRIPT_AGENT_TEST_SPAWN_RELEASE_FILE",
                base.join("spawn.release"),
            ),
        ],
    ) {
        let _ = fs::remove_dir_all(&base);
        return;
    }

    let spawn_park = std::env::var_os("RUSTSCRIPT_AGENT_TEST_SPAWN_PARK_FILE")
        .map(PathBuf::from)
        .expect("spawn park path");
    let spawn_release = std::env::var_os("RUSTSCRIPT_AGENT_TEST_SPAWN_RELEASE_FILE")
        .map(PathBuf::from)
        .expect("spawn release path");
    let fixture = Fixture::new("sweep-unpublished");
    let executor = Arc::new(
        McpToolExecutor::new(McpToolExecutorConfig::new(&fixture.root)).expect("executor"),
    );
    let lifecycle = Arc::clone(executor.lifecycle_for_test());
    let call_id = "sweep-unpublished-call";

    let worker = {
        let executor = Arc::clone(&executor);
        std::thread::spawn(move || {
            executor.execute_tool(
                Some(call_id),
                "terminal",
                &json!({"argv": ["/bin/sh", "-c", "exec sleep 300"], "background": true}),
            )
        })
    };
    wait_for_file(
        &spawn_park,
        Instant::now() + Duration::from_secs(20),
        "spawn park",
    );
    let parked_pid: u32 = fs::read_to_string(&spawn_park)
        .expect("parked pid file")
        .trim()
        .parse()
        .expect("parked pid");
    assert!(
        registered_child_for_test(parked_pid),
        "the pid must be sweep-visible at the OS spawn, before publication"
    );

    let sweep =
        std::thread::spawn(|| sweep_spawned_children(Instant::now() + Duration::from_millis(100)));
    let gone_deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if unsafe { libc::kill(parked_pid as libc::pid_t, 0) != 0 } {
            break;
        }
        assert!(
            Instant::now() < gone_deadline,
            "the sweep must signal and reap a child recorded before its publication"
        );
        std::thread::sleep(Duration::from_millis(10));
    }

    // The real effect is recorded before the worker's publication decision, so
    // the native ledger already owns the spawn the sweep terminated.
    let outcome = lifecycle
        .call_native_outcome(call_id)
        .expect("the spawn effect must be recorded before publication");
    assert!(
        outcome
            .record
            .process
            .is_some_and(|process| process.pid == parked_pid),
        "the native ledger must carry the recorded spawn: {outcome:?}"
    );

    // Let the sweep reach its hard cap and abandon the still-parked
    // reservation before the worker publishes. The child it already killed is
    // not counted as unproven because its record was visible to that drain.
    let retained = sweep.join().expect("sweep thread");
    assert_eq!(
        retained, 0,
        "a child recorded before publication is signalled and proven by the final drain"
    );

    fs::write(&spawn_release, b"release").expect("release the parked spawn");
    let result = worker
        .join()
        .expect("parked worker")
        .expect("terminal tool result");
    assert!(
        !result.ok,
        "the abandoned spawn must not succeed: {result:?}"
    );
    assert!(
        result
            .error
            .as_ref()
            .is_some_and(|error| error.code == "closing"),
        "the publisher must observe the abandoned reservation, not a usable handle: {result:?}"
    );
}

/// A child that exists before its pid is recorded is accounted for and
/// terminated.
///
/// The worker parks in the narrowest ownership window: the OS child exists but
/// the registry cannot name it. The final drain cannot signal that child, so it
/// must give the reservation exactly one disposition and leave the child to its
/// publisher, which terminates it as soon as it can name it - not only when a
/// later publication happens to run.
#[cfg(all(unix, feature = "workspace-io-fault"))]
const SPAWN_GAP_CHILD: &str = "RUSTSCRIPT_AGENT_SPAWN_GAP_CHILD";

#[cfg(all(unix, feature = "workspace-io-fault"))]
#[test]
fn sweep_accounts_for_a_child_spawned_before_its_pid_is_recorded() {
    let base = std::env::temp_dir().join(format!(
        "mcp-spawn-gap-{}-{}",
        std::process::id(),
        NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir_all(&base).expect("spawn-gap base");
    if run_isolated(
        "sweep_accounts_for_a_child_spawned_before_its_pid_is_recorded",
        SPAWN_GAP_CHILD,
        &[
            (
                "RUSTSCRIPT_AGENT_TEST_SPAWN_BEFORE_RECORD_PARK_FILE",
                base.join("gap.park"),
            ),
            (
                "RUSTSCRIPT_AGENT_TEST_SPAWN_BEFORE_RECORD_RELEASE_FILE",
                base.join("gap.release"),
            ),
            (
                "RUSTSCRIPT_AGENT_TEST_SPAWN_PARK_FILE",
                base.join("publish.park"),
            ),
            (
                "RUSTSCRIPT_AGENT_TEST_SPAWN_RELEASE_FILE",
                base.join("publish.release"),
            ),
        ],
    ) {
        let _ = fs::remove_dir_all(&base);
        return;
    }

    let gap_park = std::env::var_os("RUSTSCRIPT_AGENT_TEST_SPAWN_BEFORE_RECORD_PARK_FILE")
        .map(PathBuf::from)
        .expect("gap park path");
    let gap_release = std::env::var_os("RUSTSCRIPT_AGENT_TEST_SPAWN_BEFORE_RECORD_RELEASE_FILE")
        .map(PathBuf::from)
        .expect("gap release path");
    let publish_park = std::env::var_os("RUSTSCRIPT_AGENT_TEST_SPAWN_PARK_FILE")
        .map(PathBuf::from)
        .expect("publish park path");
    let publish_release = std::env::var_os("RUSTSCRIPT_AGENT_TEST_SPAWN_RELEASE_FILE")
        .map(PathBuf::from)
        .expect("publish release path");

    let fixture = Fixture::new("spawn-gap");
    let executor = Arc::new(
        McpToolExecutor::new(McpToolExecutorConfig::new(&fixture.root)).expect("executor"),
    );
    let worker = {
        let executor = Arc::clone(&executor);
        std::thread::spawn(move || {
            executor.execute_tool(
                Some("spawn-gap-call"),
                "terminal",
                &json!({"argv": ["/bin/sh", "-c", "exec sleep 300"]}),
            )
        })
    };
    wait_for_file(
        &gap_park,
        Instant::now() + Duration::from_secs(20),
        "create-before-record park",
    );
    let pid: u32 = fs::read_to_string(&gap_park)
        .expect("gap pid file")
        .trim()
        .parse()
        .expect("gap pid");
    assert!(
        !registered_child_for_test(pid),
        "the child must not be sweep-visible before its pid is recorded"
    );

    // The final drain cannot name this child: it must account for the
    // reservation exactly once instead of dropping it.
    let retained = sweep_spawned_children(Instant::now() + Duration::from_millis(50));
    assert_eq!(
        retained, 1,
        "one abandoned reservation is exactly one unproven disposition"
    );

    fs::write(&gap_release, b"release").expect("release the create-before-record park");
    wait_for_file(
        &publish_park,
        Instant::now() + Duration::from_secs(20),
        "post-record park",
    );
    // The worker is parked before its publication. The child it can now name
    // must already be terminated by the record itself, because the sweep that
    // could have owned it has already run.
    let gone_deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if unsafe { libc::kill(pid as libc::pid_t, 0) != 0 } {
            break;
        }
        assert!(
            Instant::now() < gone_deadline,
            "a child recorded after the final drain must be terminated by its publisher"
        );
        std::thread::sleep(Duration::from_millis(10));
    }

    fs::write(&publish_release, b"release").expect("release the parked publish");
    let result = worker
        .join()
        .expect("parked worker")
        .expect("terminal tool result");
    assert!(
        !result.ok,
        "the abandoned spawn must not succeed: {result:?}"
    );
    assert!(
        result
            .error
            .as_ref()
            .is_some_and(|error| error.code == "closing"),
        "the publisher must refuse a child it no longer owns: {result:?}"
    );
    assert!(
        !registered_child_for_test(pid),
        "the drained record must not be resurrected"
    );
}

/// A drained record is a tombstone: a late publish must not recreate it.
///
/// The sweep drains and reaps the recorded child without abandoning the
/// registry. The publisher that arrives afterwards must observe the drain
/// rather than recreate an entry (and reopen a pidfd) for a pid that may
/// already be recycled.
#[cfg(all(unix, feature = "workspace-io-fault"))]
const DRAINED_BEFORE_ABANDON_CHILD: &str = "RUSTSCRIPT_AGENT_DRAINED_BEFORE_ABANDON_CHILD";

#[cfg(all(unix, feature = "workspace-io-fault"))]
#[test]
fn a_drained_record_is_never_recreated_by_a_late_publish() {
    let base = std::env::temp_dir().join(format!(
        "mcp-drained-before-abandon-{}-{}",
        std::process::id(),
        NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir_all(&base).expect("drained base");
    if run_isolated(
        "a_drained_record_is_never_recreated_by_a_late_publish",
        DRAINED_BEFORE_ABANDON_CHILD,
        &[
            (
                "RUSTSCRIPT_AGENT_TEST_SPAWN_PARK_FILE",
                base.join("publish.park"),
            ),
            (
                "RUSTSCRIPT_AGENT_TEST_SPAWN_RELEASE_FILE",
                base.join("publish.release"),
            ),
        ],
    ) {
        let _ = fs::remove_dir_all(&base);
        return;
    }

    let publish_park = std::env::var_os("RUSTSCRIPT_AGENT_TEST_SPAWN_PARK_FILE")
        .map(PathBuf::from)
        .expect("publish park path");
    let publish_release = std::env::var_os("RUSTSCRIPT_AGENT_TEST_SPAWN_RELEASE_FILE")
        .map(PathBuf::from)
        .expect("publish release path");

    let fixture = Fixture::new("drained-before-abandon");
    let executor = Arc::new(
        McpToolExecutor::new(McpToolExecutorConfig::new(&fixture.root)).expect("executor"),
    );
    let worker = {
        let executor = Arc::clone(&executor);
        std::thread::spawn(move || {
            executor.execute_tool(
                Some("drained-before-abandon-call"),
                "terminal",
                &json!({"argv": ["/bin/sh", "-c", "exec sleep 300"]}),
            )
        })
    };
    wait_for_file(
        &publish_park,
        Instant::now() + Duration::from_secs(20),
        "post-record park",
    );
    let pid: u32 = fs::read_to_string(&publish_park)
        .expect("parked pid file")
        .trim()
        .parse()
        .expect("parked pid");
    assert!(
        registered_child_for_test(pid),
        "a recorded child must be sweep-visible before publication"
    );

    // Drain and reap the recorded child without abandoning the registry.
    assert!(
        sweep_registered_child_for_test(pid, Instant::now() + Duration::from_secs(5)),
        "the drain must signal and reap the recorded child"
    );
    assert!(
        !registered_child_for_test(pid),
        "a drained record stops naming a live child"
    );

    fs::write(&publish_release, b"release").expect("release the parked publish");
    let result = worker
        .join()
        .expect("parked worker")
        .expect("terminal tool result");
    assert!(
        !result.ok,
        "a publisher that lost its child to the drain must refuse: {result:?}"
    );
    assert!(
        result
            .error
            .as_ref()
            .is_some_and(|error| error.code == "closing"),
        "the spawn must report the drain, not a usable handle: {result:?}"
    );
    assert!(
        !registered_child_for_test(pid),
        "publish must never recreate a drained record"
    );
    assert!(
        unsafe { libc::kill(pid as libc::pid_t, 0) != 0 },
        "the drained child must stay reaped"
    );
}

/// The destructor obeys the group decision, exactly like every other reaper.
///
/// Another reaper owns the group decision for the whole teardown, so no attempt
/// can decide it. The destructor must then leave the leader unreaped (its pid
/// still reserves the group id) and keep the exit-sweep record that still owns
/// the tree instead of dropping the last ownership it has.
#[cfg(all(unix, feature = "workspace-io-fault"))]
const DESTRUCTOR_PENDING_CHILD: &str = "RUSTSCRIPT_AGENT_DESTRUCTOR_PENDING_CHILD";

#[cfg(all(target_os = "linux", feature = "workspace-io-fault"))]
#[test]
fn destructor_with_a_pending_group_decision_keeps_the_leader_and_the_record() {
    if run_isolated(
        "destructor_with_a_pending_group_decision_keeps_the_leader_and_the_record",
        DESTRUCTOR_PENDING_CHILD,
        &[],
    ) {
        return;
    }

    let fixture = Fixture::new("destructor-pending");
    let executor = Arc::new(
        McpToolExecutor::new(
            McpToolExecutorConfig::new(&fixture.root)
                .with_process_cleanup_timeout(Duration::from_millis(300)),
        )
        .expect("executor"),
    );
    let background = executor
        .execute_tool(
            Some("destructor-pending-root"),
            "terminal",
            &json!({
                "argv": [
                    "/bin/sh",
                    "-c",
                    "printf '%s' $$ > root.pid; exec sleep 300"
                ],
                "background": true
            }),
        )
        .expect("background spawn");
    assert!(
        background.data["process_id"].as_str().is_some(),
        "the background spawn must be recorded in the process table"
    );
    let pid: u32 = {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Ok(text) = fs::read_to_string(fixture.root.join("root.pid"))
                && let Ok(pid) = text.trim().parse()
            {
                break pid;
            }
            assert!(
                Instant::now() < deadline,
                "the root pid file never appeared"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    };

    // Another reaper owns the group decision for the whole teardown.
    let reap_lock = hold_reap_serial_for_test();
    let proof = executor.shutdown();
    assert!(
        !proof.is_clean(),
        "a decision that timed out must never report a cleaned tree: {proof:?}"
    );
    // The destructor runs while the decision is still Pending. It must not
    // reap the leader and must keep the sweep's ownership of the tree.
    drop(executor);

    let state = proc_state(pid);
    assert!(
        state.as_deref().is_some_and(|state| state != "Z"),
        "the destructor must not kill or reap a leader whose group decision timed out: {state:?}"
    );
    assert!(
        registered_child_for_test(pid),
        "an unproven tree must stay owned by the exit sweep, not lose its record"
    );

    // Releasing the decision lock hands the retained tree to the bounded
    // reclaimer. It must decide, kill and reap without waiting for process
    // exit, and the record must disappear only after that proof.
    drop(reap_lock);
    let reclaim_deadline = Instant::now() + Duration::from_secs(10);
    while registered_child_for_test(pid) || proc_state(pid).is_some() {
        assert!(
            Instant::now() < reclaim_deadline,
            "the retained tree must be reclaimed in a long-lived process: record={} state={:?}",
            registered_child_for_test(pid),
            proc_state(pid)
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// An ordinary cleanup must never reap the group leader before the group
/// decision, even when no pidfd is usable.
///
/// The leader exits and leaves a live descendant in its process group. The
/// reaping observation used to free the leader first, after which the group
/// signal saw `ECHILD` and skipped the kill.
#[cfg(all(unix, feature = "workspace-io-fault"))]
const NO_PIDFD_DESCENDANT_CHILD: &str = "RUSTSCRIPT_AGENT_NO_PIDFD_DESCENDANT_CHILD";

#[cfg(all(target_os = "linux", feature = "workspace-io-fault"))]
#[test]
fn ordinary_cleanup_without_a_pidfd_keeps_the_leader_for_the_group_signal() {
    if run_isolated(
        "ordinary_cleanup_without_a_pidfd_keeps_the_leader_for_the_group_signal",
        NO_PIDFD_DESCENDANT_CHILD,
        &[],
    ) {
        return;
    }

    let fixture = Fixture::new("no-pidfd-descendant");
    let executor = Arc::new(
        McpToolExecutor::new(
            McpToolExecutorConfig::new(&fixture.root)
                .with_process_cleanup_timeout(Duration::from_millis(500)),
        )
        .expect("executor"),
    );
    // The spawn-time acquisition, the registry's acquisition and the retained
    // handle's lazy retry all fail: this handle has no usable pidfd.
    executor.processes_for_test().fail_pidfd_opens_for_test(8);
    // Keep the retained handle reachable instead of letting the spawn-failure
    // path kill and forget it.
    executor
        .processes_for_test()
        .withhold_cleanup_proof_for_test();

    let spawn = executor
        .execute_tool(
            Some("no-pidfd-descendant"),
            "terminal",
            &json!({
                "argv": [
                    "/bin/sh",
                    "-c",
                    "sleep 300 & printf '%s' $! > desc.pid; printf '%s' $$ > root.pid; exit 0"
                ],
                "background": true
            }),
        )
        .expect("terminal tool result");
    assert!(
        !spawn.ok,
        "a failed pidfd acquisition must surface and retain the real child: {spawn:?}"
    );
    let read_pid = |name: &str| -> u32 {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Ok(text) = fs::read_to_string(fixture.root.join(name))
                && let Ok(pid) = text.trim().parse()
            {
                return pid;
            }
            assert!(
                Instant::now() < deadline,
                "the {name} pid file never appeared"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    };
    let root = read_pid("root.pid");
    let descendant = read_pid("desc.pid");
    let ids = executor.processes_for_test().handle_ids_for_test();
    assert_eq!(ids.len(), 1, "the retained child must stay owned: {ids:?}");

    // Wait for the leader to become an unreaped zombie, then run the ordinary
    // observation + cleanup path.
    let zombie_deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let stat = fs::read_to_string(format!("/proc/{root}/stat")).unwrap_or_default();
        if stat
            .rfind(')')
            .and_then(|close| stat[close + 1..].split_whitespace().next())
            == Some("Z")
        {
            break;
        }
        assert!(
            Instant::now() < zombie_deadline,
            "the group leader never exited"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    let reaped = executor.processes_for_test().reap_handle_for_test(&ids[0]);
    assert!(reaped, "the ordinary reap must observe and reap the leader");

    let gone_deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if unsafe { libc::kill(descendant as libc::pid_t, 0) != 0 } {
            break;
        }
        assert!(
            Instant::now() < gone_deadline,
            "the group signal must kill a descendant of a leader without a pidfd"
        );
        std::thread::sleep(Duration::from_millis(10));
    }

    executor.processes_for_test().allow_cleanup_proof_for_test();
    let _proof = executor
        .processes_for_test()
        .shutdown_all_within(Instant::now() + Duration::from_secs(5));
    let _ = executor.shutdown();
}

/// A reap-lock timeout must leave the tree pending, never report it clean, and
/// never take the cleanup action the missing decision was supposed to guard.
#[cfg(all(unix, feature = "workspace-io-fault"))]
const REAP_LOCK_TIMEOUT_CHILD: &str = "RUSTSCRIPT_AGENT_REAP_LOCK_TIMEOUT_CHILD";

#[cfg(all(target_os = "linux", feature = "workspace-io-fault"))]
#[test]
fn cleanup_lock_timeout_never_reports_a_cleaned_tree() {
    if run_isolated(
        "cleanup_lock_timeout_never_reports_a_cleaned_tree",
        REAP_LOCK_TIMEOUT_CHILD,
        &[],
    ) {
        return;
    }

    let fixture = Fixture::new("reap-lock-timeout");
    let executor = Arc::new(
        McpToolExecutor::new(
            McpToolExecutorConfig::new(&fixture.root)
                .with_process_cleanup_timeout(Duration::from_millis(600)),
        )
        .expect("executor"),
    );
    let background = executor
        .execute_tool(
            Some("reap-lock-timeout-root"),
            "terminal",
            &json!({"argv": ["/bin/sh", "-c", "exec sleep 300"], "background": true}),
        )
        .expect("background spawn");
    assert!(
        background.data["process_id"].as_str().is_some(),
        "the background spawn must be recorded in the process table"
    );
    let pid = executor.processes_for_test().live_pids()[0];

    // Another reaper owns the group decision for this whole teardown.
    let reap_lock = hold_reap_serial_for_test();
    let processes = Arc::clone(executor.processes_for_test());
    let proof = std::thread::spawn(move || {
        processes.shutdown_all_within(Instant::now() + Duration::from_millis(600))
    })
    .join()
    .expect("teardown thread");
    assert!(
        !proof.is_clean(),
        "a reap-lock timeout must stay pending, not Cleaned: {proof:?}"
    );
    assert!(
        proof.retained() >= 1,
        "the unproven tree must stay retained: {proof:?}"
    );
    // The root must still be a running process: no kill or reap may run while
    // the group decision is held by another reaper. A reaped or killed root
    // shows up as a zombie here, and that is exactly what the old cleanup did.
    // A SIGKILL is delivered asynchronously, so give the kernel a moment to
    // settle before reading the state. An untouched root keeps sleeping.
    std::thread::sleep(Duration::from_millis(300));
    let state = proc_state(pid);
    assert!(
        state.as_deref().is_some_and(|state| state != "Z"),
        "the cleanup must not kill or reap a root whose group decision timed out: {state:?}"
    );

    // With the lock free, a later attempt takes the decision and kills it.
    drop(reap_lock);
    let _retry = executor
        .processes_for_test()
        .shutdown_all_within(Instant::now() + Duration::from_secs(2));
    let gone_deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let state = proc_state(pid);
        if state.is_none() || state.as_deref() == Some("Z") {
            break;
        }
        assert!(
            Instant::now() < gone_deadline,
            "a later attempt with the lock free must still decide the tree: {state:?}"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    let _ = executor.shutdown();
}

/// Kernel state letter of one process, or `None` when it is gone.
#[cfg(all(target_os = "linux", feature = "workspace-io-fault"))]
fn proc_state(pid: u32) -> Option<String> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    stat.rfind(')')
        .and_then(|close| stat[close + 1..].split_whitespace().next())
        .map(str::to_string)
}

/// A sealed cancelled-before-prepare ledger must fail closed across
/// `commit_started`.
///
/// The ledger seals when it is at capacity. A cancellation that arrives while
/// the call is already inside `commit_started` can no longer be stored by id,
/// so the only safe disposition is refusal: the handed-out token must not
/// publish, and the lifecycle must not rely on an owner-installed cancellation
/// source to notice it. The default source reports `Active` in this test.
#[cfg(all(unix, feature = "workspace-io-fault"))]
#[test]
fn sealed_prepare_ledger_fails_closed_across_commit_started() {
    struct ParkedStart {
        park: Arc<SeamGate>,
    }

    impl DurableToolLifecycle for ParkedStart {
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

        fn commit_started(&self, record: &DurableStarted) -> Result<(), LifecycleError> {
            if record.call_id == "sealed-commit-call" {
                self.park.mark_started();
                self.park.wait_released();
            }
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

    let fixture = Fixture::new("sealed-prepare-ledger");
    let owner = CapabilityOwner::new("mcp", "sealed-ledger", "run").expect("owner");
    let park = Arc::new(SeamGate::default());
    let durable = Arc::new(ParkedStart {
        park: Arc::clone(&park),
    });
    let lifecycle = CapabilityLifecycle::builder()
        .owner(owner.clone())
        .registry_identity("registry-sealed-ledger")
        .workspace(fixture.root.clone())
        .limits(LifecycleLimits {
            max_tool_calls: 2,
            max_output_bytes: 4096,
            max_summary_bytes: 4096,
        })
        .deadline_ms(u64::MAX)
        .clock(Arc::new(SystemClock))
        .tokens(Arc::new(UuidIssuer))
        .durable(Arc::clone(&durable) as Arc<dyn DurableToolLifecycle>)
        .approval(Arc::new(AllowAllApproval))
        .build()
        .expect("lifecycle");

    let parked = {
        let lifecycle = lifecycle.clone();
        let owner = owner.clone();
        let metadata = PrepareMetadata {
            run_id: owner.run().to_string(),
            call_id: "sealed-commit-call".to_string(),
            tool_name: "read_file".to_string(),
            argument_digest: "digest".to_string(),
            registry_identity: "registry-sealed-ledger".to_string(),
            risk_class: CapabilityRisk::Read,
            summary: "sealed ledger commit started".to_string(),
        };
        std::thread::spawn(move || lifecycle.prepare(&owner, metadata))
    };
    park.wait_started();

    // Fill the lifetime-bounded cancelled ledger to capacity with calls that
    // never prepared. The third distinct intent cannot be stored: the ledger
    // must seal instead of forgetting it.
    assert!(!lifecycle.request_call_cancellation("ledger-filler-a"));
    assert!(!lifecycle.request_call_cancellation("ledger-filler-b"));
    let (_, _, cancelled, sealed) = lifecycle.prepare_gate_state_for_test();
    assert_eq!(cancelled, 2);
    assert!(!sealed);
    assert!(
        !lifecycle.request_call_cancellation("sealed-commit-call"),
        "the parked call has no token while its durable start is being written"
    );
    let (_, _, cancelled, sealed) = lifecycle.prepare_gate_state_for_test();
    assert_eq!(
        cancelled, 2,
        "a sealed ledger must not claim the overflowing intent was recorded"
    );
    assert!(
        sealed,
        "the third distinct pre-prepare cancellation must seal the ledger"
    );

    park.release();
    let token = match parked.join().expect("parked prepare") {
        Ok(PrepareOutcome::Execute {
            execution_token, ..
        }) => execution_token,
        other => panic!("the durable start already acknowledged, got {other:?}"),
    };
    assert!(
        matches!(
            lifecycle.enter_publication(&token),
            Err(LifecycleError::Cancelled)
        ),
        "a sealed ledger must fence the publication even though the default cancellation source reports Active"
    );
}

/// One call id owns exactly one prepare gate and one durable start.
///
/// A second prepare while the first is inside its durable boundary must be
/// refused before it can create another gate or cross the boundary again, and
/// a late prepare after the token handoff must not resurrect a gate either.
/// Every prepare of the call shares the same admission gate, and the map is
/// empty again once the call has handed off.
#[cfg(all(unix, feature = "workspace-io-fault"))]
#[test]
fn same_call_prepares_share_one_gate_and_no_late_gate_is_created() {
    struct ParkedSameCall {
        park: Arc<SeamGate>,
        crossings: Mutex<Vec<String>>,
        parked: AtomicBool,
    }

    impl DurableToolLifecycle for ParkedSameCall {
        fn assert_active_run(&self, _run_id: &str) -> Result<(), LifecycleError> {
            Ok(())
        }

        fn prepare_parent(
            &self,
            _run_id: &str,
            call_id: &str,
            _tool_name: &str,
        ) -> Result<(), LifecycleError> {
            self.crossings
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .push(call_id.to_string());
            if call_id == "same-id-call" && !self.parked.swap(true, Ordering::SeqCst) {
                self.park.mark_started();
                self.park.wait_released();
            }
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

    let fixture = Fixture::new("same-call-gate");
    let owner = CapabilityOwner::new("mcp", "same-call", "run").expect("owner");
    let park = Arc::new(SeamGate::default());
    let durable = Arc::new(ParkedSameCall {
        park: Arc::clone(&park),
        crossings: Mutex::new(Vec::new()),
        parked: AtomicBool::new(false),
    });
    let lifecycle = CapabilityLifecycle::builder()
        .owner(owner.clone())
        .registry_identity("registry-same-call")
        .workspace(fixture.root.clone())
        .limits(LifecycleLimits {
            max_tool_calls: 4,
            max_output_bytes: 4096,
            max_summary_bytes: 4096,
        })
        .deadline_ms(u64::MAX)
        .clock(Arc::new(SystemClock))
        .tokens(Arc::new(UuidIssuer))
        .durable(Arc::clone(&durable) as Arc<dyn DurableToolLifecycle>)
        .approval(Arc::new(AllowAllApproval))
        .build()
        .expect("lifecycle");

    let metadata = |call_id: &str| PrepareMetadata {
        run_id: owner.run().to_string(),
        call_id: call_id.to_string(),
        tool_name: "read_file".to_string(),
        argument_digest: "digest".to_string(),
        registry_identity: "registry-same-call".to_string(),
        risk_class: CapabilityRisk::Read,
        summary: "same-id prepare".to_string(),
    };

    let first = {
        let lifecycle = lifecycle.clone();
        let owner = owner.clone();
        let metadata = metadata("same-id-call");
        std::thread::spawn(move || lifecycle.prepare(&owner, metadata))
    };
    park.wait_started();
    let second = {
        let lifecycle = lifecycle.clone();
        let owner = owner.clone();
        let metadata = metadata("same-id-call");
        std::thread::spawn(move || lifecycle.prepare(&owner, metadata))
    };
    // Let the second prepare reach the point where the old implementation
    // would have waited for the shared gate and then crossed the boundary
    // again.
    std::thread::sleep(Duration::from_millis(50));
    park.release();

    let outcome_first = first.join().expect("first prepare");
    let outcome_second = second.join().expect("second prepare");
    assert!(
        matches!(outcome_first, Ok(PrepareOutcome::Execute { .. })),
        "the admitted prepare must hand out a token: {outcome_first:?}"
    );
    assert!(
        matches!(outcome_second, Err(LifecycleError::UnresolvedCall)),
        "a concurrent prepare of the same call must be refused: {outcome_second:?}"
    );

    // A late prepare after the handoff must observe the open token before it
    // can create another gate or cross the durable boundary.
    let late = lifecycle.prepare(&owner, metadata("same-id-call"));
    assert!(
        matches!(late, Err(LifecycleError::UnresolvedCall)),
        "a late prepare of a handed-off call must be refused: {late:?}"
    );

    assert_eq!(
        *durable
            .crossings
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()),
        vec!["same-id-call".to_string()],
        "one call id must have exactly one durable prepare boundary crossing"
    );
    let (created, live, _, _) = lifecycle.prepare_gate_state_for_test();
    assert_eq!(
        created, 1,
        "exactly one admission gate may ever be created for one call id"
    );
    assert_eq!(live, 0, "no idle admission gate may remain in the map");
    assert_eq!(lifecycle.open_token_count(), 1);
}

/// An unproven reap after a successful group decision must still keep the
/// exit-sweep record, and the bounded reclaimer must eventually drop it.
///
/// The destructor may not report a tree clean when its own final reap
/// observation does not prove the leader gone. The registration is the only
/// remaining owner at that point, so it moves into the retained-child list
/// instead of being forgotten. A long-lived caller must then reclaim it
/// without waiting for process exit.
#[cfg(all(target_os = "linux", feature = "workspace-io-fault"))]
const DESTRUCTOR_UNPROVEN_CHILD: &str = "RUSTSCRIPT_AGENT_DESTRUCTOR_UNPROVEN_CHILD";

#[cfg(all(target_os = "linux", feature = "workspace-io-fault"))]
#[test]
fn destructor_with_an_unproven_reap_keeps_the_record_until_reclaimed() {
    if run_isolated(
        "destructor_with_an_unproven_reap_keeps_the_record_until_reclaimed",
        DESTRUCTOR_UNPROVEN_CHILD,
        &[],
    ) {
        return;
    }

    let fixture = Fixture::new("destructor-unproven");
    let executor = Arc::new(
        McpToolExecutor::new(
            McpToolExecutorConfig::new(&fixture.root)
                .with_process_cleanup_timeout(Duration::from_millis(300)),
        )
        .expect("executor"),
    );
    let background = executor
        .execute_tool(
            Some("destructor-unproven-root"),
            "terminal",
            &json!({
                "argv": [
                    "/bin/sh",
                    "-c",
                    "printf '%s' $$ > root.pid; exec sleep 300"
                ],
                "background": true
            }),
        )
        .expect("background spawn");
    assert!(
        background.data["process_id"].as_str().is_some(),
        "the background spawn must be recorded in the process table"
    );
    let pid: u32 = {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Ok(text) = fs::read_to_string(fixture.root.join("root.pid"))
                && let Ok(pid) = text.trim().parse()
            {
                break pid;
            }
            assert!(
                Instant::now() < deadline,
                "the root pid file never appeared"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    };

    // The group decision during teardown succeeds, but the destructor's own
    // final reap observation is forced to look unproven. Keep the reclaimer
    // paused so the retained record is observable before it reclaims it. The
    // record is taken out of the table so only the handle destructor under
    // test can decide its fate.
    pause_retained_reaper_for_test(true);
    let handle = executor
        .processes_for_test()
        .take_handle_for_test(pid)
        .expect("the background process record must own the handle");
    handle.force_destructor_reap_unproven_for_test();
    drop(handle);
    drop(executor);
    assert!(
        registered_child_for_test(pid),
        "an unproven reap after a successful group decision must keep the exit-sweep record"
    );

    // Resume the reclaimer: it must reap the signalled child and drop the
    // record without the process having to exit.
    pause_retained_reaper_for_test(false);
    let reclaim_deadline = Instant::now() + Duration::from_secs(10);
    while registered_child_for_test(pid) || proc_state(pid).is_some() {
        assert!(
            Instant::now() < reclaim_deadline,
            "the retained unproven record must be reclaimed after a proven disappearance: \
             record={} state={:?}",
            registered_child_for_test(pid),
            proc_state(pid)
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Reads a pid from a park file once it appears.
///
/// Used only with the Linux fixture tests below; keep its cfg aligned with
/// their `/proc`-based proof.
#[cfg(all(target_os = "linux", feature = "workspace-io-fault"))]
fn wait_for_parked_pid(path: &std::path::Path, deadline: Instant, what: &str) -> u32 {
    wait_for_file(path, deadline, what);
    fs::read_to_string(path)
        .unwrap_or_else(|error| panic!("read {what}: {error}"))
        .trim()
        .parse()
        .unwrap_or_else(|error| panic!("parse {what} pid: {error}"))
}

/// Waits for a failed-release decision line for `pid` while requiring that
/// the sweep-owned child still exists.
///
/// The sweep is parked before its own reap, so a worker that signals or reaps
/// the transferred child removes the process before the decision marker can
/// be observed. No PID reuse is required for this distinction.
///
/// Linux-gated with `proc_state`: this is a Linux `/proc` proof, not a
/// portable Unix one.
#[cfg(all(target_os = "linux", feature = "workspace-io-fault"))]
fn wait_for_swept_failure_marker(
    marker: &std::path::Path,
    pid: u32,
    deadline: Instant,
    context: &str,
) -> String {
    let prefix = format!("{pid} ");
    while Instant::now() < deadline {
        if let Ok(text) = fs::read_to_string(marker)
            && let Some(line) = text.lines().find(|line| line.starts_with(&prefix))
        {
            return line.to_string();
        }
        assert!(
            proc_state(pid).is_some(),
            "the worker reaped a child that the exit sweep already owned: \
             pid={pid} context={context}"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!(
        "the worker never recorded its failed-release decision: marker={marker:?} \
         marker_text={:?} state={:?} context={context}",
        fs::read_to_string(marker).ok(),
        proc_state(pid)
    );
}

/// Waits for one retained attempt line for `pid` while requiring that the
/// sweep-owned child still exists.
#[cfg(all(target_os = "linux", feature = "workspace-io-fault"))]
fn wait_for_retained_attempt(
    marker: &std::path::Path,
    pid: u32,
    deadline: Instant,
    context: &str,
) -> String {
    wait_for_swept_failure_marker(marker, pid, deadline, context)
}

/// Owns one fixture child for failure-safe cleanup.
///
/// The guard only signals a pid that `waitpid(WNOHANG)` still reports as our
/// unreaped child, so an already-reaped (or recycled) number is never
/// signalled. Normal passing paths disarm it after the sweep proved
/// disappearance.
#[cfg(all(target_os = "linux", feature = "workspace-io-fault"))]
struct OwnedFixtureChild {
    pid: Option<u32>,
}

#[cfg(all(target_os = "linux", feature = "workspace-io-fault"))]
impl OwnedFixtureChild {
    fn new(pid: u32) -> Self {
        Self { pid: Some(pid) }
    }

    fn disarm(&mut self) {
        self.pid = None;
    }
}

#[cfg(all(target_os = "linux", feature = "workspace-io-fault"))]
impl Drop for OwnedFixtureChild {
    fn drop(&mut self) {
        let Some(pid) = self.pid else {
            return;
        };
        let raw = pid as libc::pid_t;
        let mut status: libc::c_int = 0;
        // 0 means the exact recorded child is still unreaped, so its pid and
        // process-group id cannot have been reused.
        let observed = unsafe { libc::waitpid(raw, &mut status, libc::WNOHANG) };
        if observed != 0 {
            return;
        }
        unsafe {
            let _ = libc::kill(-raw, libc::SIGKILL);
            let _ = libc::kill(raw, libc::SIGKILL);
        }
        let deadline = Instant::now() + Duration::from_secs(1);
        loop {
            let mut status: libc::c_int = 0;
            let reaped = unsafe { libc::waitpid(raw, &mut status, libc::WNOHANG) };
            if reaped != 0 || Instant::now() >= deadline {
                return;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

/// Observe the exact child exit while leaving the wait status for its owner.
#[cfg(all(target_os = "linux", feature = "workspace-io-fault"))]
fn wait_for_owned_exit(pid: u32, deadline: Instant) -> std::io::Result<()> {
    let timed_out = || std::io::Error::new(std::io::ErrorKind::TimedOut, "child has not exited");
    loop {
        if Instant::now() >= deadline {
            return Err(timed_out());
        }
        // SAFETY: zeroed siginfo_t is the documented input for waitid. P_PID
        // selects this exact child and WNOWAIT leaves its exit status intact.
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        let rc = unsafe {
            libc::waitid(
                libc::P_PID,
                pid as libc::id_t,
                &mut info,
                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
            )
        };
        if rc < 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            // ECHILD (already reaped or not owned) is not exit evidence.
            return Err(error);
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(timed_out());
        }
        // SAFETY: on success, waitid filled the WEXITED result or left si_pid 0.
        let observed = unsafe { info.si_pid() };
        if observed > 0 && observed as u32 == pid {
            return Ok(());
        }
        if observed != 0 {
            return Err(std::io::Error::other("waitid reported a different child"));
        }
        std::thread::sleep(Duration::from_millis(10).min(remaining));
    }
}

#[cfg(all(target_os = "linux", feature = "workspace-io-fault"))]
#[test]
fn owned_exit_observer_leaves_the_exit_status_for_reaping() {
    use std::os::unix::process::CommandExt;

    let mut child = std::process::Command::new("/bin/cat")
        .process_group(0)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .spawn()
        .expect("spawn child held by stdin");
    let pid = child.id();
    let mut guard = OwnedFixtureChild::new(pid);
    let held = wait_for_owned_exit(pid, Instant::now() + Duration::from_millis(50));
    drop(child.stdin.take().expect("close held stdin"));
    wait_for_owned_exit(pid, Instant::now() + Duration::from_secs(5)).expect("observe child exit");
    let status = child
        .wait()
        .expect("the observer must leave the child reapable");
    guard.disarm();
    assert!(status.success(), "child must exit on EOF: {status}");
    assert_eq!(
        held.expect_err("live child is not exited").kind(),
        std::io::ErrorKind::TimedOut
    );
    let reaped = wait_for_owned_exit(pid, Instant::now() + Duration::from_secs(5));
    assert_eq!(
        reaped
            .expect_err("reaped child is no longer owned")
            .raw_os_error(),
        Some(libc::ECHILD)
    );
}

/// The retained reclaimer must revalidate its exact reservation.
///
/// The destructor's unproven branch retains a Published record and child. The
/// reclaimer selects that entry and parks before its atomic attempt; the exit
/// sweep then claims the record and parks before its own reap. The reclaimer
/// must observe the tombstone, perform no numeric signal or reap, and leave
/// the still-unreaped child entirely to the sweep.
#[cfg(all(target_os = "linux", feature = "workspace-io-fault"))]
const RETAINED_INVERSE_RACE_CHILD: &str = "RUSTSCRIPT_AGENT_RETAINED_INVERSE_RACE_CHILD";

#[cfg(all(target_os = "linux", feature = "workspace-io-fault"))]
#[test]
fn retained_reaper_that_observed_eligibility_never_touches_a_swept_child() {
    let base = std::env::temp_dir().join(format!(
        "mcp-retained-inverse-{}-{}",
        std::process::id(),
        NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir_all(&base).expect("retained inverse base");
    if run_isolated(
        "retained_reaper_that_observed_eligibility_never_touches_a_swept_child",
        RETAINED_INVERSE_RACE_CHILD,
        &[
            (
                "RUSTSCRIPT_AGENT_TEST_RETAINED_DECISION_PARK_FILE",
                base.join("decision.park"),
            ),
            (
                "RUSTSCRIPT_AGENT_TEST_RETAINED_DECISION_RELEASE_FILE",
                base.join("decision.release"),
            ),
            (
                "RUSTSCRIPT_AGENT_TEST_RETAINED_ATTEMPT_MARKER",
                base.join("attempt.marker"),
            ),
            (
                "RUSTSCRIPT_AGENT_TEST_SWEEP_REAP_PARK_FILE",
                base.join("sweep.park"),
            ),
            (
                "RUSTSCRIPT_AGENT_TEST_SWEEP_REAP_RELEASE_FILE",
                base.join("sweep.release"),
            ),
        ],
    ) {
        let _ = fs::remove_dir_all(&base);
        return;
    }

    let decision_park = std::env::var_os("RUSTSCRIPT_AGENT_TEST_RETAINED_DECISION_PARK_FILE")
        .map(PathBuf::from)
        .expect("decision park path");
    let decision_release = std::env::var_os("RUSTSCRIPT_AGENT_TEST_RETAINED_DECISION_RELEASE_FILE")
        .map(PathBuf::from)
        .expect("decision release path");
    let attempt_marker = std::env::var_os("RUSTSCRIPT_AGENT_TEST_RETAINED_ATTEMPT_MARKER")
        .map(PathBuf::from)
        .expect("attempt marker path");
    let sweep_park = std::env::var_os("RUSTSCRIPT_AGENT_TEST_SWEEP_REAP_PARK_FILE")
        .map(PathBuf::from)
        .expect("sweep park path");
    let sweep_release = std::env::var_os("RUSTSCRIPT_AGENT_TEST_SWEEP_REAP_RELEASE_FILE")
        .map(PathBuf::from)
        .expect("sweep release path");

    let fixture = Fixture::new("retained-inverse");
    let executor = Arc::new(
        McpToolExecutor::new(
            McpToolExecutorConfig::new(&fixture.root)
                .with_process_cleanup_timeout(Duration::from_millis(300)),
        )
        .expect("executor"),
    );
    let background = executor
        .execute_tool(
            Some("retained-inverse-root"),
            "terminal",
            &json!({
                "argv": [
                    "/bin/sh",
                    "-c",
                    "printf '%s' $$ > root.pid; exec sleep 300"
                ],
                "background": true
            }),
        )
        .expect("background spawn");
    assert!(
        background.data["process_id"].as_str().is_some(),
        "the background spawn must be recorded in the process table"
    );
    let pid = wait_for_parked_pid(
        &fixture.root.join("root.pid"),
        Instant::now() + Duration::from_secs(10),
        "root pid",
    );
    let mut guard = OwnedFixtureChild::new(pid);

    // Keep the reclaimer off the entry while the destructor's unproven branch
    // turns it into the only remaining owner of a Published record.
    pause_retained_reaper_for_test(true);
    let handle = executor
        .processes_for_test()
        .take_handle_for_test(pid)
        .expect("the background process record must own the handle");
    handle.force_destructor_reap_unproven_for_test();
    drop(handle);
    assert!(
        registered_child_for_test(pid),
        "an unproven reap must keep the exit-sweep record: pid={pid}"
    );
    // The group signal can return before the kernel publishes exit. Observe
    // exit without consuming the status the sweep must eventually reap.
    wait_for_owned_exit(pid, Instant::now() + Duration::from_secs(5)).unwrap_or_else(|error| {
        panic!("observe retained leader exit without reaping pid={pid}: {error}")
    });
    assert!(
        registered_child_for_test(pid),
        "the retained registration must survive exit observation: pid={pid}"
    );
    assert_eq!(
        proc_state(pid).as_deref(),
        Some("Z"),
        "the destructor's group decision must leave the retained leader unreaped: pid={pid}"
    );

    // Let the reclaimer select the entry and park before its atomic attempt.
    pause_retained_reaper_for_test(false);
    wait_for_file(
        &decision_park,
        Instant::now() + Duration::from_secs(10),
        "retained decision park",
    );

    // The sweep claims the same record and parks before its own reap.
    let sweep =
        std::thread::spawn(|| sweep_spawned_children(Instant::now() + Duration::from_secs(5)));
    wait_for_file(
        &sweep_park,
        Instant::now() + Duration::from_secs(10),
        "sweep reap park",
    );
    assert!(
        !registered_child_for_test(pid),
        "the sweep must have claimed the retained record: pid={pid}"
    );
    assert_eq!(
        proc_state(pid).as_deref(),
        Some("Z"),
        "the sweep must own an unreaped child before the retained reclaimer resumes: pid={pid}"
    );

    fs::write(&decision_release, b"release").expect("release the parked retained reclaimer");
    let line = wait_for_retained_attempt(
        &attempt_marker,
        pid,
        Instant::now() + Duration::from_secs(10),
        "retained eligibility-before-claim",
    );
    assert_eq!(
        line,
        format!("{pid} swept"),
        "a retained reclaimer that lost the record must observe the tombstone, not reap"
    );
    assert_eq!(
        proc_state(pid).as_deref(),
        Some("Z"),
        "the retained reclaimer must not signal or reap a child the sweep owns: pid={pid}"
    );

    fs::write(&sweep_release, b"release").expect("release the parked sweep");
    let unproven = sweep.join().expect("sweep thread");
    assert_eq!(
        unproven, 0,
        "the sweep alone must prove the still-owned retained child gone"
    );
    let gone_deadline = Instant::now() + Duration::from_secs(5);
    while proc_state(pid).is_some() {
        assert!(
            Instant::now() < gone_deadline,
            "the sweep must reap the exact retained child it owned: pid={pid}"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    guard.disarm();
    let _ = executor.shutdown();
}
