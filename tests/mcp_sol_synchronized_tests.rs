//! Synchronized, real-seam proofs for the second Sol re-review blockers.
//!
//! These tests need the test-only publication barriers, reservation observer,
//! cleanup-proof withholding and constructor adoption hook added by the fix:
//! they drive the actual fence linearization point instead of inspecting
//! source text.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use rustscript_agent::capabilities::{
    AllowAllApproval, ArtifactCapability, ArtifactLimits, CallCancellationSource,
    CallCancellationState, CancellationFlag, CapabilityLifecycle, CapabilityOwner, CapabilityRisk,
    DurableStarted, DurableToolLifecycle, FilesystemCapability, FilesystemLimits, LifecycleClock,
    LifecycleError, LifecycleLimits, NeverCancelled, ProcessCapability, ProcessCleanupProof,
    ProcessLimits, ProcessTableLimits, SystemClock, TokenIssuer, UuidIssuer,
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
            "mcp-sol-sync-{label}-{}-{sequence}",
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
    let owner = CapabilityOwner::new("sol-sync", "session", "run").expect("owner");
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

/// A blocking test gate whose "started" signal fires inside the publication
/// fence, immediately before the irreversible native operation.
#[derive(Default)]
struct PublicationGate {
    started: (Mutex<bool>, Condvar),
    release: (Mutex<bool>, Condvar),
}

impl PublicationGate {
    fn block(&self) {
        *self
            .started
            .0
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = true;
        self.started.1.notify_all();
        let mut released = self
            .release
            .0
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        while !*released {
            released = self
                .release
                .1
                .wait(released)
                .unwrap_or_else(|error| error.into_inner());
        }
    }

    fn wait_started(&self) {
        let mut started = self
            .started
            .0
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let deadline = Instant::now() + Duration::from_secs(5);
        while !*started {
            let remaining = deadline.saturating_duration_since(Instant::now());
            assert!(!remaining.is_zero(), "publication gate was never entered");
            let (guard, _) = self
                .started
                .1
                .wait_timeout(started, remaining)
                .unwrap_or_else(|error| error.into_inner());
            started = guard;
        }
    }

    fn release(&self) {
        *self
            .release
            .0
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = true;
        self.release.1.notify_all();
    }
}

#[test]
fn in_flight_cancellation_during_file_rename_still_settles_the_receipt() {
    let fixture = Fixture::new("file-fence");
    let cancel = Arc::new(AtomicBool::new(false));
    let (lifecycle, owner) = lifecycle_with_call_cancel(&fixture.root, Arc::clone(&cancel));
    let filesystem = FilesystemCapability::new(
        lifecycle.clone(),
        owner.clone(),
        FilesystemLimits::default(),
    )
    .expect("filesystem");
    let token = prepare_token(&lifecycle, &owner, "file-fence", CapabilityRisk::Write);
    let gate = Arc::new(PublicationGate::default());
    filesystem.inject_before_publish({
        let gate = Arc::clone(&gate);
        Arc::new(move || gate.block())
    });

    let publisher = {
        let filesystem = filesystem.clone();
        let token = token.clone();
        std::thread::spawn(move || filesystem.write_atomic(&token, "fenced.txt", "*", b"durable\n"))
    };
    gate.wait_started();

    // Cancellation is requested after the publication linearization point and
    // before the rename executes. The fence must classify publication as the
    // winner, so the write and its receipt survive.
    assert!(
        lifecycle.request_call_cancellation("file-fence"),
        "the open token must accept the cancellation request"
    );
    gate.release();
    publisher
        .join()
        .expect("publisher thread")
        .expect("publication that crossed the fence must complete");
    assert_eq!(
        fs::read_to_string(fixture.root.join("fenced.txt")).expect("published file"),
        "durable\n"
    );
    let second = filesystem
        .write_atomic(&token, "after.txt", "*", b"no\n")
        .expect_err("a later effect in the same call must be cancelled");
    assert_eq!(second.code(), "cancelled");
    assert!(!fixture.root.join("after.txt").exists());
    lifecycle
        .commit(&owner, &token, success_receipt())
        .expect("a publication that crossed the fence must settle exactly once");
}

#[test]
fn in_flight_cancellation_during_artifact_insertion_still_settles_the_receipt() {
    let fixture = Fixture::new("artifact-fence");
    let cancel = Arc::new(AtomicBool::new(false));
    let (lifecycle, owner) = lifecycle_with_call_cancel(&fixture.root, Arc::clone(&cancel));
    let artifacts =
        ArtifactCapability::new(lifecycle.clone(), owner.clone(), ArtifactLimits::default())
            .expect("artifacts");
    let token = prepare_token(&lifecycle, &owner, "artifact-fence", CapabilityRisk::Read);
    let gate = Arc::new(PublicationGate::default());
    artifacts.inject_before_publish({
        let gate = Arc::clone(&gate);
        Arc::new(move || gate.block())
    });

    let publisher = {
        let artifacts = artifacts.clone();
        let token = token.clone();
        std::thread::spawn(move || artifacts.put_result(&token, b"payload", &json!({})))
    };
    gate.wait_started();
    assert!(lifecycle.request_call_cancellation("artifact-fence"));
    gate.release();
    let stored = publisher
        .join()
        .expect("publisher thread")
        .expect("artifact that crossed the fence must be inserted");
    let second = match lifecycle.enter_publication(&token) {
        Ok(_) => panic!("a later artifact publication must be cancelled"),
        Err(error) => error,
    };
    assert_eq!(second.code(), "cancelled");
    lifecycle
        .commit(&owner, &token, success_receipt())
        .expect("an inserted artifact must settle exactly once");
    assert!(artifacts.stored(&stored.id).is_some());
}

#[test]
fn in_flight_cancellation_before_the_os_spawn_boundary_refuses_the_child() {
    let fixture = Fixture::new("process-fence");
    let cancel = Arc::new(AtomicBool::new(false));
    let (lifecycle, owner) = lifecycle_with_call_cancel(&fixture.root, Arc::clone(&cancel));
    let processes = ProcessCapability::new_with_table_limits(
        lifecycle.clone(),
        owner.clone(),
        ProcessLimits::default(),
        ProcessTableLimits::new(4, 4, Duration::from_millis(500)).expect("table limits"),
    )
    .expect("processes");
    let token = prepare_token(&lifecycle, &owner, "process-fence", CapabilityRisk::Execute);
    let gate = Arc::new(PublicationGate::default());
    processes.set_before_publication_hook({
        let gate = Arc::clone(&gate);
        Arc::new(move || gate.block())
    });

    let publisher = {
        let processes = processes.clone();
        let token = token.clone();
        std::thread::spawn(move || {
            processes.spawn(
                &token,
                &[
                    "/bin/sh".to_string(),
                    "-c".to_string(),
                    "printf spawned > fence-marker.txt; exec sleep 30".to_string(),
                ],
                "",
                &[],
                ProcessLimits {
                    timeout_ms: 10_000,
                    close_after_initial: false,
                    ..ProcessLimits::default()
                },
            )
        })
    };
    gate.wait_started();
    assert!(lifecycle.request_call_cancellation("process-fence"));
    gate.release();
    // The fence is entered only after this validation/cwd hook, so the
    // cancellation wins and no OS child is created.
    let error = publisher
        .join()
        .expect("publisher thread")
        .expect_err("a spawn refused before the fence must not execute");
    assert_eq!(error.code(), "cancelled", "{error:?}");
    assert!(
        !fixture.root.join("fence-marker.txt").exists(),
        "a refused pre-fence spawn must not run the program"
    );
    assert_eq!(processes.table_len(), 0);
    let settlement = lifecycle
        .settle_call_with_receipt("process-fence", Some(&success_receipt()))
        .expect("settle");
    assert_eq!(settlement.interrupted, 1);
    assert_eq!(settlement.committed, 0);
    let _ = processes.shutdown_all_within(Instant::now() + Duration::from_secs(2));
}

#[test]
fn concurrent_spawns_reserve_capacity_before_the_os_spawn_hook() {
    let fixture = Fixture::new("spawn-reserve");
    let cancel = Arc::new(AtomicBool::new(false));
    let (lifecycle, owner) = lifecycle_with_call_cancel(&fixture.root, Arc::clone(&cancel));
    let lifecycle = Arc::new(lifecycle);
    let processes = ProcessCapability::new_with_table_limits(
        lifecycle.as_ref().clone(),
        owner.clone(),
        ProcessLimits::default(),
        ProcessTableLimits::new(2, 2, Duration::from_millis(500)).expect("table limits"),
    )
    .expect("processes");
    let crossings = Arc::new(AtomicUsize::new(0));
    processes.set_os_spawn_observer({
        let crossings = Arc::clone(&crossings);
        Arc::new(move || {
            crossings.fetch_add(1, Ordering::SeqCst);
        })
    });
    let tokens: Vec<String> = (0..8)
        .map(|index| {
            prepare_token(
                lifecycle.as_ref(),
                &owner,
                &format!("reserve-{index}"),
                CapabilityRisk::Execute,
            )
        })
        .collect();
    let barrier = Arc::new(std::sync::Barrier::new(tokens.len()));
    let mut threads = Vec::new();
    for token in tokens {
        let processes = processes.clone();
        let barrier = Arc::clone(&barrier);
        threads.push(std::thread::spawn(move || {
            barrier.wait();
            processes.spawn(
                &token,
                &["/bin/sleep".to_string(), "30".to_string()],
                "",
                &[],
                ProcessLimits {
                    timeout_ms: 10_000,
                    close_after_initial: false,
                    ..ProcessLimits::default()
                },
            )
        }));
    }
    let successes = threads
        .into_iter()
        .map(|thread| thread.join().expect("spawn thread"))
        .filter(Result::is_ok)
        .count();
    assert_eq!(successes, 2, "only the configured slots may spawn");
    assert_eq!(
        crossings.load(Ordering::SeqCst),
        2,
        "no child beyond the reserved capacity may cross the OS-spawn hook"
    );
    assert_eq!(processes.table_len(), 2);
    assert_eq!(
        processes.shutdown_all(),
        ProcessCleanupProof::Clean,
        "the two admitted children must be proved reaped"
    );
    assert_eq!(processes.table_len(), 0);
}

#[test]
fn failed_or_cancelled_spawns_release_their_reserved_capacity() {
    let fixture = Fixture::new("spawn-release");
    let cancel = Arc::new(AtomicBool::new(false));
    let (lifecycle, owner) = lifecycle_with_call_cancel(&fixture.root, Arc::clone(&cancel));
    let processes = ProcessCapability::new_with_table_limits(
        lifecycle.clone(),
        owner.clone(),
        ProcessLimits::default(),
        ProcessTableLimits::new(1, 1, Duration::from_millis(500)).expect("table limits"),
    )
    .expect("processes");

    let cancelled = prepare_token(
        &lifecycle,
        &owner,
        "release-cancel",
        CapabilityRisk::Execute,
    );
    let hook_cancel = Arc::clone(&cancel);
    processes.set_before_os_spawn_hook(Arc::new(move || {
        hook_cancel.store(true, Ordering::SeqCst);
    }));
    let error = processes
        .spawn(
            &cancelled,
            &["/bin/true".to_string()],
            "",
            &[],
            ProcessLimits::default(),
        )
        .expect_err("cancellation must release the reservation");
    assert_eq!(error.code(), "cancelled");
    assert_eq!(processes.table_len(), 0);
    cancel.store(false, Ordering::SeqCst);

    // A real spawn failure must also release the slot.
    let failing = prepare_token(&lifecycle, &owner, "release-fail", CapabilityRisk::Execute);
    let error = processes
        .spawn(
            &failing,
            &["/definitely/not/a/binary".to_string()],
            "",
            &[],
            ProcessLimits::default(),
        )
        .expect_err("a failed OS spawn must release the reservation");
    assert_ne!(error.code(), "process_limit");
    assert_eq!(processes.table_len(), 0);

    // The one real slot is still available.
    let live = prepare_token(&lifecycle, &owner, "release-live", CapabilityRisk::Execute);
    let spawned = processes
        .spawn(
            &live,
            &["/bin/sleep".to_string(), "30".to_string()],
            "",
            &[],
            ProcessLimits {
                timeout_ms: 10_000,
                close_after_initial: false,
                ..ProcessLimits::default()
            },
        )
        .expect("the released slot must be reusable");
    assert!(Path::new(&format!("/proc/{}", spawned.pid)).exists());
    let _ = processes.shutdown_all_within(Instant::now() + Duration::from_secs(2));
}

#[test]
fn cleanup_proof_withheld_past_a_short_cutoff_reports_typed_timeout_and_retains_ownership() {
    let fixture = Fixture::new("cleanup-withhold");
    let cancel = Arc::new(AtomicBool::new(false));
    let (lifecycle, owner) = lifecycle_with_call_cancel(&fixture.root, Arc::clone(&cancel));
    let processes = ProcessCapability::new_with_table_limits(
        lifecycle.clone(),
        owner.clone(),
        ProcessLimits::default(),
        ProcessTableLimits::new(2, 2, Duration::from_millis(150)).expect("table limits"),
    )
    .expect("processes");
    let token = prepare_token(&lifecycle, &owner, "cleanup-live", CapabilityRisk::Execute);
    processes
        .spawn(
            &token,
            &["/bin/sleep".to_string(), "30".to_string()],
            "",
            &[],
            ProcessLimits {
                timeout_ms: 10_000,
                close_after_initial: false,
                ..ProcessLimits::default()
            },
        )
        .expect("spawn live child");
    processes.withhold_cleanup_proof_for_test();

    let cutoff = Instant::now() + Duration::from_millis(150);
    let started = Instant::now();
    let proof = processes.shutdown_all_within(cutoff);
    let elapsed = started.elapsed();
    assert!(
        matches!(proof, ProcessCleanupProof::TimedOut { retained: 1 }),
        "withheld proof must be a typed timeout, got {proof:?}"
    );
    assert!(
        elapsed >= Duration::from_millis(140),
        "cleanup must actually wait for the configured cutoff: {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_millis(1_000),
        "cleanup must be tied to the short cutoff, not a permissive window: {elapsed:?}"
    );
    assert_eq!(
        processes.table_len(),
        1,
        "ownership must be retained until the reap is proven"
    );

    processes.allow_cleanup_proof_for_test();
    assert_eq!(
        processes.shutdown_all_within(Instant::now() + Duration::from_secs(2)),
        ProcessCleanupProof::Clean
    );
    assert_eq!(processes.table_len(), 0);
}

#[test]
fn workspace_identity_is_adopted_once_across_filesystem_and_process_setup() {
    let fixture = Fixture::new("workspace-identity");
    fs::write(fixture.root.join("marker.txt"), "original\n").expect("write original marker");
    let moved = fixture.parent.join("workspace-original");
    let replacement = fixture.parent.join("workspace-replacement");
    fs::create_dir_all(&replacement).expect("create replacement");
    fs::write(replacement.join("marker.txt"), "replacement\n").expect("write replacement marker");
    let root = fixture.root.clone();
    let replacement_for_hook = replacement.clone();
    let moved_for_hook = moved.clone();

    let executor = McpToolExecutor::new_with_workspace_hook(
        McpToolExecutorConfig::new(&root),
        Arc::new(move || {
            fs::rename(&root, &moved_for_hook).expect("move original workspace");
            std::os::unix::fs::symlink(&replacement_for_hook, &root)
                .expect("replace workspace pathname");
        }),
    )
    .expect("construction must either bind the original identity or fail closed");

    let read = executor
        .execute_tool(
            Some("identity-read"),
            "read_file",
            &json!({"path": "marker.txt"}),
        )
        .expect("read dispatch");
    if read.ok {
        assert_eq!(
            read.content, "original\n",
            "filesystem must keep the original retained identity"
        );
    } else {
        assert_ne!(
            read.content, "replacement\n",
            "a replaced pathname must never redirect the retained root"
        );
    }
    let terminal = executor
        .execute_tool(
            Some("identity-terminal"),
            "terminal",
            &json!({"argv": ["/bin/cat", "marker.txt"]}),
        )
        .expect("terminal dispatch");
    if terminal.ok {
        assert!(
            terminal.content.contains("original"),
            "process capability must bind the same retained workspace: {terminal:?}"
        );
        assert!(
            !terminal.content.contains("replacement"),
            "process capability must never observe the replacement tree: {terminal:?}"
        );
    } else {
        assert!(
            !terminal.content.contains("replacement"),
            "a fail-closed process must not leak replacement content: {terminal:?}"
        );
    }
    let written = executor
        .execute_tool(
            Some("identity-write"),
            "write_file",
            &json!({"path": "identity.txt", "content": "written\n"}),
        )
        .expect("write dispatch");
    if written.ok {
        assert!(
            moved.join("identity.txt").exists(),
            "writes must land in the original retained directory"
        );
    }
    assert!(
        !replacement.join("identity.txt").exists(),
        "the replacement pathname must never receive an effect"
    );
    assert_eq!(executor.profile(), ToolProfile::Coding, "fixture sanity");
}
