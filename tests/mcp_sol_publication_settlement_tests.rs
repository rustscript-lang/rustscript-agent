//! Second Sol re-review regressions for MCP Tasks 3-4.
//!
//! These tests exercise the real capability and executor seams with the APIs
//! that already existed at 36ae6da: a late call cancellation after an
//! irreversible publication must still settle the canonical receipt, process
//! capacity failures are typed, foreground records retire, idle lifetime
//! expiry cleans owned children, and profile-aware output minima admit valid
//! read-only configurations.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use rustscript_agent::capabilities::{
    AllowAllApproval, ArtifactCapability, ArtifactLimits, CallCancellationSource,
    CallCancellationState, CancellationFlag, CapabilityLifecycle, CapabilityOwner, CapabilityRisk,
    DurableStarted, DurableToolLifecycle, FilesystemCapability, FilesystemLimits, LifecycleClock,
    LifecycleError, LifecycleLimits, NeverCancelled, ProcessCapability, ProcessLimits,
    ProcessTableLimits, SystemClock, TokenIssuer, UuidIssuer,
};
use rustscript_agent::mcp::ToolProfile;
use rustscript_agent::mcp::executor::{McpToolExecutor, McpToolExecutorConfig};
use serde_json::{Value, json};

static NEXT_FIXTURE: AtomicU64 = AtomicU64::new(0);

struct Fixture {
    parent: PathBuf,
    root: PathBuf,
}

impl Fixture {
    fn new(label: &str) -> Self {
        let sequence = NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed);
        let parent = std::env::temp_dir().join(format!(
            "mcp-sol-settle-{label}-{}-{sequence}",
            std::process::id()
        ));
        let root = parent.join("workspace");
        fs::create_dir_all(&root).expect("create fixture workspace");
        Self { parent, root }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.parent);
    }
}

struct ManualCall(Arc<AtomicBool>);

impl CallCancellationSource for ManualCall {
    fn call_state(&self, _call_id: &str) -> CallCancellationState {
        if self.0.load(Ordering::SeqCst) {
            CallCancellationState::Cancelled
        } else {
            CallCancellationState::Active
        }
    }
}

#[derive(Default)]
struct NoopDurable;

impl DurableToolLifecycle for NoopDurable {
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
    ) -> Result<Option<Value>, LifecycleError> {
        Ok(None)
    }

    fn commit_started(&self, _record: &DurableStarted) -> Result<(), LifecycleError> {
        Ok(())
    }

    fn commit_result(&self, _call_id: &str, result: &Value) -> Result<Value, LifecycleError> {
        Ok(result.clone())
    }

    fn interrupt(&self, _call_id: &str) -> Result<(), LifecycleError> {
        Ok(())
    }
}

fn lifecycle_with_call_cancel(
    root: &Path,
    cancel: Arc<AtomicBool>,
) -> (CapabilityLifecycle, CapabilityOwner) {
    let owner = CapabilityOwner::new("sol-final", "session", "run").expect("owner");
    let lifecycle = CapabilityLifecycle::builder()
        .owner(owner.clone())
        .registry_identity("registry")
        .workspace(root)
        .limits(LifecycleLimits {
            max_tool_calls: 32,
            max_output_bytes: 8192,
            max_summary_bytes: 256,
        })
        .deadline_ms(SystemClock.now_ms().saturating_add(60_000))
        .clock(Arc::new(SystemClock) as Arc<dyn LifecycleClock>)
        .tokens(Arc::new(UuidIssuer) as Arc<dyn TokenIssuer>)
        .durable(Arc::new(NoopDurable) as Arc<dyn DurableToolLifecycle>)
        .approval(
            Arc::new(AllowAllApproval) as Arc<dyn rustscript_agent::capabilities::ApprovalGate>
        )
        .cancellation(Arc::new(NeverCancelled) as Arc<dyn CancellationFlag>)
        .call_cancellation(Arc::new(ManualCall(cancel)) as Arc<dyn CallCancellationSource>)
        .build()
        .expect("lifecycle");
    (lifecycle, owner)
}

fn prepare_token(
    lifecycle: &CapabilityLifecycle,
    owner: &CapabilityOwner,
    call_id: &str,
    risk: CapabilityRisk,
) -> String {
    match lifecycle
        .prepare(
            owner,
            rustscript_agent::capabilities::PrepareMetadata {
                run_id: owner.run().to_string(),
                call_id: call_id.to_string(),
                tool_name: "fixture_tool".to_string(),
                argument_digest: "digest".to_string(),
                registry_identity: "registry".to_string(),
                risk_class: risk,
                summary: "fixture".to_string(),
            },
        )
        .expect("prepare")
    {
        rustscript_agent::capabilities::PrepareOutcome::Execute {
            execution_token, ..
        } => execution_token,
        other => panic!("expected execute, got {other:?}"),
    }
}

fn success_receipt() -> Value {
    json!({"ok": true, "content": "receipt", "data": {}})
}

fn error_code(error: &rustscript_agent::capabilities::CapabilityError) -> &str {
    error.code()
}

#[test]
fn cancellation_before_file_publication_never_writes() {
    let fixture = Fixture::new("file-pre-cancel");
    let cancel = Arc::new(AtomicBool::new(false));
    let (lifecycle, owner) = lifecycle_with_call_cancel(&fixture.root, Arc::clone(&cancel));
    let filesystem = FilesystemCapability::new(
        lifecycle.clone(),
        owner.clone(),
        FilesystemLimits::default(),
    )
    .expect("filesystem");
    let token = prepare_token(&lifecycle, &owner, "pre-file", CapabilityRisk::Write);
    cancel.store(true, Ordering::SeqCst);
    let error = filesystem
        .write_atomic(&token, "never.txt", "*", b"no\n")
        .expect_err("cancellation before the fence must refuse the rename");
    assert_eq!(error_code(&error), "cancelled");
    assert!(!fixture.root.join("never.txt").exists());
}

#[test]
fn cancellation_before_artifact_insertion_never_stores() {
    let fixture = Fixture::new("artifact-pre-cancel");
    let cancel = Arc::new(AtomicBool::new(false));
    let (lifecycle, owner) = lifecycle_with_call_cancel(&fixture.root, Arc::clone(&cancel));
    let artifacts =
        ArtifactCapability::new(lifecycle.clone(), owner.clone(), ArtifactLimits::default())
            .expect("artifacts");
    let token = prepare_token(&lifecycle, &owner, "pre-artifact", CapabilityRisk::Read);
    cancel.store(true, Ordering::SeqCst);
    let error = artifacts
        .put_result(&token, b"payload", &json!({}))
        .expect_err("cancellation before the fence must refuse the insertion");
    assert_eq!(error_code(&error), "cancelled");
    assert_eq!(artifacts.stored_len(), 0);
}

#[test]
fn late_call_cancellation_after_file_rename_still_settles_the_receipt() {
    let fixture = Fixture::new("file-late-cancel");
    let cancel = Arc::new(AtomicBool::new(false));
    let (lifecycle, owner) = lifecycle_with_call_cancel(&fixture.root, Arc::clone(&cancel));
    let filesystem = FilesystemCapability::new(
        lifecycle.clone(),
        owner.clone(),
        FilesystemLimits::default(),
    )
    .expect("filesystem");
    let token = prepare_token(&lifecycle, &owner, "late-file", CapabilityRisk::Write);
    filesystem.inject_after_publish({
        let cancel = Arc::clone(&cancel);
        Arc::new(move |_path, _bytes| {
            cancel.store(true, Ordering::SeqCst);
            false
        })
    });

    let written = filesystem
        .write_atomic(&token, "late.txt", "*", b"committed\n")
        .expect("the rename is the irreversible publication point");
    assert!(written.hash.len() > 8);
    assert_eq!(
        fs::read_to_string(fixture.root.join("late.txt")).expect("published file"),
        "committed\n"
    );

    // The publication already won. A later effect in the same call must still
    // be refused, but that refusal cannot undo the published receipt.
    let second = filesystem
        .write_atomic(&token, "second.txt", "*", b"no\n")
        .expect_err("post-publication operations must stay cancelled");
    assert_eq!(error_code(&second), "cancelled");
    assert!(!fixture.root.join("second.txt").exists());

    lifecycle
        .commit(&owner, &token, success_receipt())
        .expect("a published effect must settle its canonical receipt exactly once");
    assert!(!lifecycle_has_open_tokens(&lifecycle));
}

fn lifecycle_has_open_tokens(lifecycle: &CapabilityLifecycle) -> bool {
    lifecycle.open_token_count() != 0
}

#[test]
fn late_call_cancellation_after_artifact_insertion_still_settles_the_receipt() {
    let fixture = Fixture::new("artifact-late-cancel");
    let cancel = Arc::new(AtomicBool::new(false));
    let (lifecycle, owner) = lifecycle_with_call_cancel(&fixture.root, Arc::clone(&cancel));
    let artifacts =
        ArtifactCapability::new(lifecycle.clone(), owner.clone(), ArtifactLimits::default())
            .expect("artifacts");
    let token = prepare_token(&lifecycle, &owner, "late-artifact", CapabilityRisk::Read);

    let stored = artifacts
        .put_result(&token, b"payload", &json!({}))
        .expect("artifact insertion publishes the result blob");
    assert_eq!(stored.len, 7);
    cancel.store(true, Ordering::SeqCst);

    let second = artifacts
        .put(&token, b"more", &json!({}))
        .expect_err("post-publication artifact operations must stay cancelled");
    assert_eq!(error_code(&second), "cancelled");

    lifecycle
        .commit(&owner, &token, success_receipt())
        .expect("an inserted artifact must retain its receipt after a later cancellation");
    assert_eq!(artifacts.stored_len(), 1);
    assert!(artifacts.stored(&stored.id).is_some());
}

#[test]
fn late_call_cancellation_after_process_spawn_still_settles_the_receipt() {
    let fixture = Fixture::new("process-late-cancel");
    let cancel = Arc::new(AtomicBool::new(false));
    let (lifecycle, owner) = lifecycle_with_call_cancel(&fixture.root, Arc::clone(&cancel));
    let processes = ProcessCapability::new_with_table_limits(
        lifecycle.clone(),
        owner.clone(),
        ProcessLimits::default(),
        ProcessTableLimits::new(4, 4, Duration::from_millis(500)).expect("table limits"),
    )
    .expect("processes");
    let token = prepare_token(&lifecycle, &owner, "late-spawn", CapabilityRisk::Execute);
    processes.set_after_os_spawn_hook({
        let cancel = Arc::clone(&cancel);
        Arc::new(move || cancel.store(true, Ordering::SeqCst))
    });

    let spawned = processes
        .spawn(
            &token,
            &[
                "/bin/sh".to_string(),
                "-c".to_string(),
                "exec sleep 30".to_string(),
            ],
            "",
            &[],
            ProcessLimits {
                timeout_ms: 10_000,
                close_after_initial: false,
                ..ProcessLimits::default()
            },
        )
        .expect("the OS spawn is the irreversible publication point");
    assert!(
        Path::new(&format!("/proc/{}", spawned.pid)).exists(),
        "published child must remain owned"
    );

    let later = processes
        .spawn(
            &token,
            &["/bin/true".to_string()],
            "",
            &[],
            ProcessLimits::default(),
        )
        .expect_err("post-publication process operations must stay cancelled");
    assert_eq!(error_code(&later), "cancelled");

    lifecycle
        .commit(&owner, &token, success_receipt())
        .expect("a spawned child must retain its receipt after a later cancellation");
    let _ = processes.shutdown_all_within(Instant::now() + Duration::from_secs(2));
}

#[test]
fn cancellation_before_os_spawn_never_executes_the_program() {
    let fixture = Fixture::new("process-pre-cancel");
    let cancel = Arc::new(AtomicBool::new(false));
    let (lifecycle, owner) = lifecycle_with_call_cancel(&fixture.root, Arc::clone(&cancel));
    let processes = ProcessCapability::new_with_table_limits(
        lifecycle.clone(),
        owner.clone(),
        ProcessLimits::default(),
        ProcessTableLimits::new(4, 4, Duration::from_millis(500)).expect("table limits"),
    )
    .expect("processes");
    let token = prepare_token(&lifecycle, &owner, "pre-spawn", CapabilityRisk::Execute);
    processes.set_before_os_spawn_hook({
        let cancel = Arc::clone(&cancel);
        Arc::new(move || cancel.store(true, Ordering::SeqCst))
    });

    let error = processes
        .spawn(
            &token,
            &[
                "/bin/sh".to_string(),
                "-c".to_string(),
                "printf executed > spawn-marker.txt".to_string(),
            ],
            "",
            &[],
            ProcessLimits::default(),
        )
        .expect_err("cancellation winning before publication must refuse the effect");
    assert_eq!(error_code(&error), "cancelled");
    assert!(
        !fixture.root.join("spawn-marker.txt").exists(),
        "no child may execute after cancellation won the publication fence"
    );
    assert_eq!(processes.table_len(), 0);
}

#[test]
fn repeated_foreground_commands_retire_records_and_recover_capacity() {
    let fixture = Fixture::new("foreground-retire");
    let executor = McpToolExecutor::new(
        McpToolExecutorConfig::new(&fixture.root)
            .with_max_processes(1)
            .with_max_processes_per_owner(1),
    )
    .expect("construct executor");
    for index in 0..4 {
        let result = executor
            .execute_tool(
                Some(&format!("foreground-{index}")),
                "terminal",
                &json!({"argv": ["/bin/echo", "hello"]}),
            )
            .expect("terminal dispatch");
        assert!(
            result.ok,
            "foreground command {index} must fit the one-record table: {result:?}"
        );
        assert_eq!(
            executor.process_table_len(),
            0,
            "a completed foreground command must retire its record"
        );
    }
}

#[test]
fn process_capacity_exhaustion_is_a_typed_process_limit_error() {
    let fixture = Fixture::new("process-limit-code");
    let executor = McpToolExecutor::new(
        McpToolExecutorConfig::new(&fixture.root)
            .with_max_processes(1)
            .with_max_processes_per_owner(1),
    )
    .expect("construct executor");
    let first = executor
        .execute_tool(
            Some("limit-first"),
            "terminal",
            &json!({"argv": ["/bin/sleep", "30"], "background": true}),
        )
        .expect("terminal dispatch");
    assert!(first.ok, "first child result={first:?}");
    let over = executor
        .execute_tool(
            Some("limit-second"),
            "terminal",
            &json!({"argv": ["/bin/sleep", "30"], "background": true}),
        )
        .expect("terminal dispatch");
    assert!(!over.ok, "capacity exhaustion must fail: {over:?}");
    assert_eq!(
        over.error.as_ref().map(|error| error.code.as_str()),
        Some("process_limit"),
        "capacity exhaustion must not be reported as invalid stdin: {over:?}"
    );
    executor.shutdown();
}

#[test]
fn idle_lifetime_expiry_cancels_and_cleans_owned_children_without_a_later_call() {
    let fixture = Fixture::new("idle-expiry");
    let executor = McpToolExecutor::new(
        McpToolExecutorConfig::new(&fixture.root)
            .with_server_lifetime(Duration::from_secs(3))
            .with_process_cleanup_timeout(Duration::from_millis(500)),
    )
    .expect("construct executor");
    let spawn = executor
        .execute_tool(
            Some("idle-child"),
            "terminal",
            &json!({
                "argv": ["/bin/sh", "-c", "echo $$ > idle.pid; exec sleep 30"],
                "background": true,
            }),
        )
        .expect("terminal dispatch");
    assert!(spawn.ok, "spawn result={spawn:?}");
    let pid = wait_for_pid(&fixture.root.join("idle.pid"));

    // No later tool call: the configured lifetime itself must initiate the
    // cancellation and bounded cleanup.
    let deadline = Instant::now() + Duration::from_secs(6);
    while Instant::now() < deadline && !executor.is_closed() {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        executor.is_closed(),
        "an idle executor must initiate shutdown at its configured lifetime"
    );
    while Instant::now() < deadline && executor.process_table_len() != 0 {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(
        executor.process_table_len(),
        0,
        "idle expiry must clean the owned child table"
    );
    assert!(
        !Path::new(&format!("/proc/{pid}")).exists(),
        "idle expiry must reap the live child"
    );
}

#[test]
fn read_only_profile_admits_a_512_byte_cap_for_short_results() {
    let fixture = Fixture::new("readonly-cap");
    fs::write(fixture.root.join("hello.txt"), "hello\n").expect("write hello");
    let executor = McpToolExecutor::new(
        McpToolExecutorConfig::new(&fixture.root)
            .with_profile(ToolProfile::ReadOnly)
            .with_max_output_bytes(512),
    )
    .expect("a read-only 512-byte cap can carry every admitted read receipt");
    let result = executor
        .execute_tool(
            Some("readonly-short"),
            "read_file",
            &json!({"path": "hello.txt"}),
        )
        .expect("read dispatch");
    assert!(result.ok, "short read result={result:?}");
    assert_eq!(result.content, "hello\n");
    assert!(!result.truncated);
    assert!(result.artifacts.is_empty());
}

#[test]
fn read_only_profile_admits_its_256_byte_proven_minimum() {
    let fixture = Fixture::new("readonly-min");
    fs::write(fixture.root.join("hello.txt"), "hello\n").expect("write hello");
    let executor = McpToolExecutor::new(
        McpToolExecutorConfig::new(&fixture.root)
            .with_profile(ToolProfile::ReadOnly)
            .with_max_output_bytes(256),
    )
    .expect("the proven read-only minimum must construct");
    let result = executor
        .execute_tool(
            Some("readonly-min-read"),
            "read_file",
            &json!({"path": "hello.txt"}),
        )
        .expect("read dispatch");
    assert!(result.ok, "short read result={result:?}");
    assert_eq!(result.content, "hello\n");
    assert!(!result.truncated);
}

#[test]
fn coding_profile_rejects_a_cap_below_the_effect_receipt_minimum() {
    let fixture = Fixture::new("coding-cap");
    let error = match McpToolExecutor::new(
        McpToolExecutorConfig::new(&fixture.root)
            .with_profile(ToolProfile::Coding)
            .with_max_output_bytes(384),
    ) {
        Ok(_) => panic!("coding mode must reject a cap that cannot hold a committed receipt"),
        Err(error) => error,
    };
    assert_eq!(error.code(), "invalid_config", "error={error:?}");
    assert!(!fixture.root.join("never-created.txt").exists());
}

#[test]
fn minimum_effect_cap_supports_patch_receipts() {
    let fixture = Fixture::new("min-patch-output");
    fs::write(fixture.root.join("patch.txt"), "before\n").expect("write patch fixture");
    let executor =
        McpToolExecutor::new(McpToolExecutorConfig::new(&fixture.root).with_max_output_bytes(512))
            .expect("minimum effect cap constructs");
    let patched = executor
        .execute_tool(
            Some("min-cap-patch"),
            "patch",
            &json!({"path": "patch.txt", "old_string": "before", "new_string": "after"}),
        )
        .expect("patch dispatch");
    assert!(
        patched.ok,
        "patch receipt must fit the minimum effect cap: {patched:?}"
    );
    assert_eq!(
        fs::read_to_string(fixture.root.join("patch.txt")).expect("read patched file"),
        "after\n"
    );
}

#[test]
fn read_only_512_cap_uses_the_artifact_receipt_path_exactly() {
    let fixture = Fixture::new("readonly-large");
    let payload = "abcdefghijklmnopqrstuvwxyz".repeat(64);
    fs::write(fixture.root.join("large.txt"), &payload).expect("write large fixture");
    let executor = McpToolExecutor::new(
        McpToolExecutorConfig::new(&fixture.root)
            .with_profile(ToolProfile::ReadOnly)
            .with_max_output_bytes(512),
    )
    .expect("read-only minimum cap constructs");
    let result = executor
        .execute_tool(
            Some("readonly-large-read"),
            "read_file",
            &json!({"path": "large.txt"}),
        )
        .expect("large read dispatch");
    assert!(result.ok, "large read result={result:?}");
    assert!(result.truncated, "artifact receipt must mark truncation");
    assert_eq!(
        result.artifacts.len(),
        1,
        "read-only large output must publish exactly one artifact: {result:?}"
    );
    assert!(
        result.content.starts_with("artifact "),
        "read-only artifact receipt must be canonical: {result:?}"
    );
    assert!(
        result
            .content
            .ends_with(&format!("({} bytes)", payload.len())),
        "artifact receipt must report the exact payload size: {result:?}"
    );
}

#[test]
fn large_read_uses_the_artifact_receipt_path_exactly() {
    let fixture = Fixture::new("large-artifact");
    let payload = "abcdefghijklmnopqrstuvwxyz".repeat(128);
    fs::write(fixture.root.join("large.txt"), &payload).expect("write large fixture");
    let executor =
        McpToolExecutor::new(McpToolExecutorConfig::new(&fixture.root).with_max_output_bytes(512))
            .expect("minimum effect cap constructs");
    let result = executor
        .execute_tool(
            Some("large-read"),
            "read_file",
            &json!({"path": "large.txt"}),
        )
        .expect("large read dispatch");
    assert!(
        result.ok,
        "truncation is a successful bounded result: {result:?}"
    );
    assert!(result.truncated, "artifact receipt must mark truncation");
    assert_eq!(
        result.artifacts.len(),
        1,
        "large output must publish exactly one artifact: {result:?}"
    );
    assert!(
        result.content.starts_with("artifact "),
        "artifact receipt content must be canonical: {result:?}"
    );
    assert!(
        result
            .content
            .ends_with(&format!("({} bytes)", payload.len())),
        "artifact receipt must report the exact payload size: {result:?}"
    );
    assert_eq!(result.data["offset"], json!(1));
    assert_eq!(result.data["line_count"], json!(1));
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
