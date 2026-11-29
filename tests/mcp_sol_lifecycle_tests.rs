//! Third-review lifecycle blockers: canonical receipts across the publication
//! boundary, ownership visibility during cleanup, one teardown cutoff, and the
//! minimum output cap contract.
//!
//! Every case drives a real production path: the MCP executor's own
//! cancel/shutdown/VM flow, the confined filesystem/process capabilities, or
//! the bounded process teardown. None of them call `commit`/`settle` directly
//! to simulate the outcome under test.

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use rustscript_agent::ToolResult;
use rustscript_agent::capabilities::{
    AllowAllApproval, ArtifactCapability, ArtifactLimits, CallCancellationSource,
    CallCancellationState, CallTerminalDecision, CallTerminalRequest, CancellationFlag,
    CapabilityLifecycle, CapabilityOwner, CapabilityRisk, DurableStarted, DurableToolLifecycle,
    FilesystemCapability, FilesystemLimits, LifecycleClock, LifecycleError, LifecycleLimits,
    NativeArtifactIdentity, NativeEffectKind, NativeEffectRecord, NativeEffectStatus,
    NeverCancelled, PrepareMetadata, PrepareOutcome, ProcessCapability, ProcessCleanupProof,
    ProcessLimits, ProcessTableLimits, SystemClock, TokenIssuer, UuidIssuer,
};
use rustscript_agent::mcp::executor::{McpToolExecutor, McpToolExecutorConfig};
use serde_json::{Value, json};
use std::sync::atomic::AtomicBool;
use std::sync::{Condvar, Mutex};

static NEXT_FIXTURE: AtomicU64 = AtomicU64::new(0);

struct Fixture {
    parent: PathBuf,
    root: PathBuf,
}

impl Fixture {
    fn new(label: &str) -> Self {
        let sequence = NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed);
        let parent = std::env::temp_dir().join(format!(
            "mcp-sol-lifecycle-{label}-{}-{sequence}",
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

/// Waits until `condition` holds, failing with `label` after ten seconds.
fn wait_until(label: &str, mut condition: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !condition() {
        assert!(Instant::now() < deadline, "timed out waiting for {label}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// A blocking gate whose "started" signal fires at the exact seam under test.
#[derive(Default)]
struct SeamGate {
    started: (Mutex<bool>, Condvar),
    release: (Mutex<bool>, Condvar),
}

impl SeamGate {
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
        let deadline = Instant::now() + Duration::from_secs(10);
        while !*started {
            let remaining = deadline.saturating_duration_since(Instant::now());
            assert!(!remaining.is_zero(), "seam gate was never entered");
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

/// Run-wide cancellation flag shared with the lifecycle's effect boundary.
struct FlagCancelled(Arc<AtomicBool>);

impl CancellationFlag for FlagCancelled {
    fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::SeqCst)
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
    root: &std::path::Path,
    cancel: Arc<AtomicBool>,
) -> (CapabilityLifecycle, CapabilityOwner) {
    lifecycle_with_call_cancel_and_policy(
        root,
        cancel,
        rustscript_agent::capabilities::PublishedTokenPolicy::Abort,
    )
}

fn lifecycle_with_call_cancel_and_policy(
    root: &std::path::Path,
    cancel: Arc<AtomicBool>,
    policy: rustscript_agent::capabilities::PublishedTokenPolicy,
) -> (CapabilityLifecycle, CapabilityOwner) {
    let owner = CapabilityOwner::new("sol-lifecycle", "session", "run").expect("owner");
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
        .published_token_policy(policy)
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
            PrepareMetadata {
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
        PrepareOutcome::Execute {
            execution_token, ..
        } => execution_token,
        other => panic!("expected execute, got {other:?}"),
    }
}

fn success_receipt() -> Value {
    json!({"ok": true, "content": "receipt", "data": {}})
}

fn typed_success_receipt() -> Value {
    json!({
        "ok": true,
        "content": "receipt",
        "data": {},
        "error": null,
        "truncated": false,
        "artifacts": []
    })
}

#[derive(Default)]
struct RecordingDurable {
    results: Mutex<Vec<(String, Value)>>,
    commits: AtomicUsize,
    starts: AtomicUsize,
}

impl RecordingDurable {
    fn result(&self, call_id: &str) -> Option<Value> {
        self.results
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .iter()
            .rev()
            .find(|(call, _)| call == call_id)
            .map(|(_, result)| result.clone())
    }

    fn commit_count(&self) -> usize {
        self.commits.load(Ordering::SeqCst)
    }

    fn start_count(&self) -> usize {
        self.starts.load(Ordering::SeqCst)
    }
}

impl DurableToolLifecycle for RecordingDurable {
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
        call_id: &str,
        _tool_name: &str,
    ) -> Result<Option<Value>, LifecycleError> {
        Ok(self.result(call_id))
    }

    fn commit_started(&self, _record: &DurableStarted) -> Result<(), LifecycleError> {
        self.starts.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    fn commit_result(&self, call_id: &str, result: &Value) -> Result<Value, LifecycleError> {
        self.commits.fetch_add(1, Ordering::SeqCst);
        self.results
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .push((call_id.to_string(), result.clone()));
        Ok(result.clone())
    }

    fn interrupt(&self, _call_id: &str) -> Result<(), LifecycleError> {
        Ok(())
    }
}

/// Durable whose terminal writes can be parked after they are entered, so a
/// concurrent settlement observes the exact pending-write window.
#[derive(Default)]
struct StallingDurable {
    results: Mutex<Vec<(String, Value)>>,
    commits: AtomicUsize,
    interrupts: AtomicUsize,
    commit_gate: Mutex<Option<Arc<SeamGate>>>,
    interrupt_gate: Mutex<Option<Arc<SeamGate>>>,
    /// Fail the interrupt that parked on the gate, so a concurrent settler
    /// observes the pending window and the owner then observes the reopen.
    fail_interrupt_after_gate: AtomicBool,
}

impl StallingDurable {
    fn new() -> Self {
        Self::default()
    }

    fn stall_commit(&self, gate: Arc<SeamGate>) {
        *self.commit_gate.lock().unwrap_or_else(|e| e.into_inner()) = Some(gate);
    }

    fn stall_interrupt(&self, gate: Arc<SeamGate>) {
        *self
            .interrupt_gate
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(gate);
    }

    fn fail_interrupt_after_gate(&self) {
        self.fail_interrupt_after_gate.store(true, Ordering::SeqCst);
    }

    fn result(&self, call_id: &str) -> Option<Value> {
        self.results
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .iter()
            .rev()
            .find(|(call, _)| call == call_id)
            .map(|(_, result)| result.clone())
    }

    fn commit_count(&self) -> usize {
        self.commits.load(Ordering::SeqCst)
    }

    fn interrupt_count(&self) -> usize {
        self.interrupts.load(Ordering::SeqCst)
    }
}

impl DurableToolLifecycle for StallingDurable {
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
        call_id: &str,
        _tool_name: &str,
    ) -> Result<Option<Value>, LifecycleError> {
        Ok(self.result(call_id))
    }

    fn commit_started(&self, _record: &DurableStarted) -> Result<(), LifecycleError> {
        Ok(())
    }

    fn commit_result(&self, call_id: &str, result: &Value) -> Result<Value, LifecycleError> {
        self.commits.fetch_add(1, Ordering::SeqCst);
        let gate = self
            .commit_gate
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone();
        if let Some(gate) = gate {
            gate.block();
        }
        self.results
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .push((call_id.to_string(), result.clone()));
        Ok(result.clone())
    }

    fn interrupt(&self, _call_id: &str) -> Result<(), LifecycleError> {
        self.interrupts.fetch_add(1, Ordering::SeqCst);
        let gate = self
            .interrupt_gate
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone();
        if let Some(gate) = gate {
            gate.block();
        }
        if self.fail_interrupt_after_gate.swap(false, Ordering::SeqCst) {
            return Err(LifecycleError::ResultCommitFailed(
                "injected interrupt failure after the pending window".to_string(),
            ));
        }
        Ok(())
    }
}

fn lifecycle_with_durable(
    root: &std::path::Path,
    durable: Arc<dyn DurableToolLifecycle>,
    policy: rustscript_agent::capabilities::PublishedTokenPolicy,
) -> (CapabilityLifecycle, CapabilityOwner) {
    let owner = CapabilityOwner::new("sol-lifecycle", "session", "run").expect("owner");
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
        .durable(durable)
        .approval(
            Arc::new(AllowAllApproval) as Arc<dyn rustscript_agent::capabilities::ApprovalGate>
        )
        .cancellation(Arc::new(NeverCancelled) as Arc<dyn CancellationFlag>)
        .published_token_policy(policy)
        .build()
        .expect("lifecycle");
    (lifecycle, owner)
}

#[test]
fn later_artifact_only_appends_to_the_primary_write_record() {
    let fixture = Fixture::new("p1-append");
    let owner = CapabilityOwner::new("sol-lifecycle", "session", "append").expect("owner");
    let lifecycle = CapabilityLifecycle::builder()
        .owner(owner.clone())
        .registry_identity("registry")
        .workspace(&fixture.root)
        .limits(LifecycleLimits {
            max_tool_calls: 8,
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
        .build()
        .expect("lifecycle");
    let filesystem = FilesystemCapability::new(
        lifecycle.clone(),
        owner.clone(),
        FilesystemLimits::default(),
    )
    .expect("filesystem");
    let artifacts =
        ArtifactCapability::new(lifecycle.clone(), owner.clone(), ArtifactLimits::default())
            .expect("artifacts");
    let token = prepare_token(&lifecycle, &owner, "append-call", CapabilityRisk::Write);
    filesystem
        .write_atomic(&token, "out.txt", "*", b"written\n")
        .expect("published write");
    let stored = artifacts
        .put(&token, b"later artifact\n", &json!({}))
        .expect("later artifact store");
    let outcome = lifecycle
        .call_native_outcome("append-call")
        .expect("native outcome");
    assert_eq!(outcome.record.effect, NativeEffectKind::AtomicWrite);
    assert_eq!(outcome.record.status, NativeEffectStatus::Ok);
    assert_eq!(
        outcome.record.write.as_ref().map(|write| write.len),
        Some(b"written\n".len()),
        "the primary write identity must survive: {outcome:?}"
    );
    assert!(
        outcome
            .artifacts
            .iter()
            .any(|artifact| artifact.id == stored.id),
        "the later artifact must append to the same record: {outcome:?}"
    );
    let result = lifecycle
        .native_effect_result("append-call")
        .expect("typed result");
    assert!(result.ok);
    assert_eq!(result.data["publication"], json!("published"));
    assert_eq!(result.artifacts, vec![stored.id]);
}

#[test]
fn artifact_store_keeps_the_published_object_when_the_token_closes_before_registration() {
    let fixture = Fixture::new("r6-register-window");
    let owner = CapabilityOwner::new("sol-lifecycle", "session", "window").expect("owner");
    let durable = Arc::new(RecordingDurable::default());
    let lifecycle = CapabilityLifecycle::builder()
        .owner(owner.clone())
        .registry_identity("registry")
        .workspace(&fixture.root)
        .limits(LifecycleLimits {
            max_tool_calls: 8,
            max_output_bytes: 8192,
            max_summary_bytes: 256,
        })
        .deadline_ms(SystemClock.now_ms().saturating_add(60_000))
        .clock(Arc::new(SystemClock) as Arc<dyn LifecycleClock>)
        .tokens(Arc::new(UuidIssuer) as Arc<dyn TokenIssuer>)
        .durable(durable.clone() as Arc<dyn DurableToolLifecycle>)
        .approval(
            Arc::new(AllowAllApproval) as Arc<dyn rustscript_agent::capabilities::ApprovalGate>
        )
        .cancellation(Arc::new(NeverCancelled) as Arc<dyn CancellationFlag>)
        .build()
        .expect("lifecycle");
    let artifacts =
        ArtifactCapability::new(lifecycle.clone(), owner.clone(), ArtifactLimits::default())
            .expect("artifacts");
    let token = prepare_token(&lifecycle, &owner, "window-call", CapabilityRisk::Read);
    let gate = Arc::new(SeamGate::default());
    artifacts.inject_after_store_for_test({
        let gate = Arc::clone(&gate);
        Arc::new(move || gate.block())
    });
    let worker = {
        let artifacts = artifacts.clone();
        let token = token.clone();
        std::thread::spawn(move || artifacts.put_result(&token, b"published object\n", &json!({})))
    };
    gate.wait_started();
    // The object insertion already crossed the fence. Closing the token in
    // this exact window must settle the call, never retract the stored object.
    lifecycle
        .settle_call_with_receipt("window-call", Some(&success_receipt()))
        .expect("settle in the registration window");
    gate.release();
    let stored = worker.join().expect("worker").expect("stored artifact");
    assert_eq!(
        artifacts.stored_ids(),
        vec![stored.id.clone()],
        "the published artifact must survive the token-registration error path"
    );
    assert_eq!(artifacts.stored_len(), 1);
}

#[test]
fn managed_read_file_overflow_registration_survives_a_stop_in_the_first_publishing_permit() {
    let fixture = Fixture::new("r8-overflow-registration-stop");
    let cancel = Arc::new(AtomicBool::new(false));
    let (lifecycle, owner) = lifecycle_with_call_cancel(&fixture.root, cancel);
    let artifacts =
        ArtifactCapability::new(lifecycle.clone(), owner.clone(), ArtifactLimits::default())
            .expect("artifacts");
    // A read_file overflow publishes its oversized envelope through the Read
    // result-artifact primitive.
    let token = prepare_token(&lifecycle, &owner, "r8-overflow", CapabilityRisk::Read);
    let gate = Arc::new(SeamGate::default());
    artifacts.inject_before_publish({
        let gate = Arc::clone(&gate);
        Arc::new(move || gate.block())
    });
    let (tx, rx) = std::sync::mpsc::channel();
    let worker = {
        let artifacts = artifacts.clone();
        let token = token.clone();
        std::thread::spawn(move || {
            let payload = vec![b'x'; 4096];
            let _ = tx.send(artifacts.put_result(&token, &payload, &json!({})));
        })
    };
    gate.wait_started();
    // The first Publishing permit is active and has not registered its
    // artifact guard yet. The managed stop interrupts this token exactly as a
    // base abort would.
    drop(lifecycle.lease(&token).expect("stop lease"));
    let started = Instant::now();
    gate.release();
    let result = rx
        .recv_timeout(Duration::from_secs(5))
        .expect("managed overflow registration must finish instead of deadlocking");
    let elapsed = started.elapsed();
    let error = result.expect_err("an interrupted publication must not store an artifact");
    assert_eq!(error.code(), "interrupted", "{error:?}");
    assert!(
        elapsed < Duration::from_secs(2),
        "managed overflow registration exceeded its bounded completion: {elapsed:?}"
    );
    assert_eq!(lifecycle.interrupted_token_count(), 1);
    assert_eq!(artifacts.stored_len(), 0);
    worker.join().expect("worker");
}

#[test]
fn recovery_refuses_a_publishing_worker_and_settles_it_after_publication() {
    let fixture = Fixture::new("r6-publishing");
    let cancel = Arc::new(AtomicBool::new(false));
    let owner = CapabilityOwner::new("sol-lifecycle", "session", "publishing").expect("owner");
    let durable = Arc::new(RecordingDurable::default());
    let lifecycle = CapabilityLifecycle::builder()
        .owner(owner.clone())
        .registry_identity("registry")
        .workspace(&fixture.root)
        .limits(LifecycleLimits {
            max_tool_calls: 8,
            max_output_bytes: 8192,
            max_summary_bytes: 256,
        })
        .deadline_ms(SystemClock.now_ms().saturating_add(60_000))
        .clock(Arc::new(SystemClock) as Arc<dyn LifecycleClock>)
        .tokens(Arc::new(UuidIssuer) as Arc<dyn TokenIssuer>)
        .durable(durable.clone() as Arc<dyn DurableToolLifecycle>)
        .approval(
            Arc::new(AllowAllApproval) as Arc<dyn rustscript_agent::capabilities::ApprovalGate>
        )
        .cancellation(Arc::new(NeverCancelled) as Arc<dyn CancellationFlag>)
        .call_cancellation(Arc::new(ManualCall(cancel)) as Arc<dyn CallCancellationSource>)
        .published_token_policy(
            rustscript_agent::capabilities::PublishedTokenPolicy::RetainForSettlement,
        )
        .build()
        .expect("lifecycle");
    let filesystem = FilesystemCapability::new(
        lifecycle.clone(),
        owner.clone(),
        FilesystemLimits::default(),
    )
    .expect("filesystem");
    let token = prepare_token(&lifecycle, &owner, "publishing-call", CapabilityRisk::Write);
    let gate = Arc::new(SeamGate::default());
    filesystem.inject_before_publish({
        let gate = Arc::clone(&gate);
        Arc::new(move || gate.block())
    });
    let worker = {
        let filesystem = filesystem.clone();
        let token = token.clone();
        std::thread::spawn(move || {
            filesystem.write_atomic(&token, "publishing.txt", "*", b"published\n")
        })
    };
    gate.wait_started();
    // The effect worker is inside the publication fence. Recovery must not
    // guess an outcome or interrupt it; the call is left for its own thread.
    let recovered = lifecycle
        .recover_open_tokens()
        .expect("recovery must refuse a live publishing worker");
    assert!(
        recovered.is_empty(),
        "a publishing call must not be claimed while its worker is registered: {recovered:?}"
    );
    assert_eq!(
        lifecycle.open_token_count(),
        1,
        "the publishing token must stay open for its worker"
    );
    assert!(
        durable.result("publishing-call").is_none(),
        "recovery must not write a synthetic outcome for a live publisher"
    );
    gate.release();
    let write = worker
        .join()
        .expect("worker")
        .expect("the rename still completes");
    assert_eq!(write.len, b"published\n".len());
    assert_eq!(
        fs::read_to_string(fixture.root.join("publishing.txt")).expect("published file"),
        "published\n"
    );

    // Once the worker retired, the MCP retention mode settles the exact
    // published effect instead of inventing an indeterminate one.
    let recovered = lifecycle
        .recover_open_tokens()
        .expect("recovery must settle the retired publisher");
    assert_eq!(recovered, vec!["publishing-call".to_string()]);
    assert_eq!(lifecycle.open_token_count(), 0);
    let committed = durable.result("publishing-call").expect("durable outcome");
    assert_eq!(
        committed["ok"],
        json!(true),
        "the retired publisher's real success must settle: {committed}"
    );
    assert_eq!(
        committed["data"]["effect"],
        json!("atomic_write"),
        "the recovered receipt must carry the real native effect: {committed}"
    );
}

#[test]
fn recovery_settles_a_published_token_within_the_configured_byte_cap() {
    for cap in [256, 512] {
        assert_published_artifact_recovery_fits(cap);
    }
}

fn assert_published_artifact_recovery_fits(cap: usize) {
    let fixture = Fixture::new("published-cap");
    let owner = CapabilityOwner::new("sol-lifecycle", "session", "cap").expect("owner");
    let durable = Arc::new(RecordingDurable::default());
    let lifecycle = CapabilityLifecycle::builder()
        .owner(owner.clone())
        .registry_identity("registry")
        .workspace(&fixture.root)
        .limits(LifecycleLimits {
            max_tool_calls: 8,
            max_output_bytes: cap,
            max_summary_bytes: 128,
        })
        .deadline_ms(SystemClock.now_ms().saturating_add(60_000))
        .clock(Arc::new(SystemClock) as Arc<dyn LifecycleClock>)
        .tokens(Arc::new(UuidIssuer) as Arc<dyn TokenIssuer>)
        .durable(durable.clone() as Arc<dyn DurableToolLifecycle>)
        .approval(
            Arc::new(AllowAllApproval) as Arc<dyn rustscript_agent::capabilities::ApprovalGate>
        )
        .cancellation(Arc::new(NeverCancelled) as Arc<dyn CancellationFlag>)
        .published_token_policy(
            rustscript_agent::capabilities::PublishedTokenPolicy::RetainForSettlement,
        )
        .build()
        .expect("lifecycle");
    let artifacts =
        ArtifactCapability::new(lifecycle.clone(), owner.clone(), ArtifactLimits::default())
            .expect("artifacts");
    let token = prepare_token(&lifecycle, &owner, "cap-call", CapabilityRisk::Read);
    let stored = artifacts
        .put_result(&token, b"a published result artifact\n", &json!({}))
        .expect("published artifact");
    let recovered = lifecycle
        .recover_open_tokens()
        .expect("recovery must settle within the configured cap");
    assert_eq!(recovered, vec!["cap-call".to_string()]);
    assert_eq!(lifecycle.open_token_count(), 0);
    let committed = durable.result("cap-call").expect("durable outcome");
    let encoded = serde_json::to_vec(&committed).expect("serialize recovered receipt");
    assert!(
        encoded.len() <= cap,
        "the recovered receipt must fit the configured cap ({} bytes): {committed}",
        encoded.len()
    );
    assert_eq!(
        committed["ok"],
        json!(true),
        "the published artifact outcome must settle as its real success: {committed}"
    );
    assert_eq!(committed["artifacts"], json!([stored.id]));
    assert_eq!(committed["data"]["effect"], "artifact_store");
    assert_eq!(committed["data"]["artifact"], stored.id);
}

#[test]
fn artifact_only_ok_cannot_mask_a_failed_spawn_terminal() {
    let fixture = Fixture::new("p1-mask");
    let owner = CapabilityOwner::new("sol-lifecycle", "session", "mask").expect("owner");
    let durable = Arc::new(RecordingDurable::default());
    let lifecycle = CapabilityLifecycle::builder()
        .owner(owner.clone())
        .registry_identity("registry")
        .workspace(&fixture.root)
        .limits(LifecycleLimits {
            max_tool_calls: 8,
            max_output_bytes: 8192,
            max_summary_bytes: 256,
        })
        .deadline_ms(SystemClock.now_ms().saturating_add(60_000))
        .clock(Arc::new(SystemClock) as Arc<dyn LifecycleClock>)
        .tokens(Arc::new(UuidIssuer) as Arc<dyn TokenIssuer>)
        .durable(durable.clone() as Arc<dyn DurableToolLifecycle>)
        .approval(
            Arc::new(AllowAllApproval) as Arc<dyn rustscript_agent::capabilities::ApprovalGate>
        )
        .cancellation(Arc::new(NeverCancelled) as Arc<dyn CancellationFlag>)
        .build()
        .expect("lifecycle");
    let processes = Arc::new(
        ProcessCapability::new_with_table_limits(
            lifecycle.clone(),
            owner.clone(),
            ProcessLimits::default(),
            ProcessTableLimits::new(1, 1, Duration::from_millis(300)).expect("table limits"),
        )
        .expect("processes"),
    );
    let artifacts =
        ArtifactCapability::new(lifecycle.clone(), owner.clone(), ArtifactLimits::default())
            .expect("artifacts");
    let token = prepare_token(&lifecycle, &owner, "mask-call", CapabilityRisk::Execute);
    processes.withhold_cleanup_proof_for_test();
    let error = processes
        .spawn_with_post_spawn_failure_for_test(
            &token,
            &["/bin/sleep".to_string(), "30".to_string()],
            "",
            &[],
            ProcessLimits {
                timeout_ms: 5_000,
                close_after_initial: false,
                ..ProcessLimits::default()
            },
        )
        .expect_err("the real setup failure must surface");
    assert_eq!(error.code(), "process_failed", "{error:?}");
    assert_eq!(processes.table_len(), 1, "the child stays owned");
    let stored = artifacts
        .put_result(&token, b"overflow after failed terminal\n", &json!({}))
        .expect("a later artifact store still crosses the same fence");
    let outcome = lifecycle
        .call_native_outcome("mask-call")
        .expect("the call has a typed native outcome");
    assert_eq!(
        outcome.record.effect,
        NativeEffectKind::ProcessSpawn,
        "the failed spawn terminal must stay authoritative"
    );
    assert_eq!(outcome.record.status, NativeEffectStatus::Failed);
    assert_eq!(
        outcome
            .record
            .error
            .as_ref()
            .map(|error| error.code.as_str()),
        Some("process_failed")
    );
    assert!(
        outcome
            .artifacts
            .iter()
            .any(|artifact| artifact.id == stored.id),
        "the later artifact must still append to the same outcome"
    );

    // Finding 1 supersedes settlement-side re-derivation: settlement commits
    // the caller's snapshot verbatim, and the executor is the single decision
    // point. This test now computes the snapshot exactly as the executor does
    // (the typed ledger outcome) and proves that an artifact-only OK record
    // still cannot become the committed result.
    let ledger = lifecycle
        .native_effect_result("mask-call")
        .expect("the typed ledger snapshot");
    let snapshot = serde_json::to_value(&ledger).expect("serialize ledger snapshot");
    let settlement = lifecycle
        .settle_call_with_receipt("mask-call", Some(&snapshot))
        .expect("settle");
    assert_eq!(settlement.committed, 1);
    let committed = durable.result("mask-call").expect("durable result");
    assert_eq!(
        committed, snapshot,
        "settlement must commit the executor's failed snapshot verbatim: {committed}"
    );
    assert_eq!(
        committed["ok"],
        json!(false),
        "an artifact-only OK record must not become the committed result: {committed}"
    );
    assert_eq!(committed["error"]["code"], json!("process_failed"));
    assert_eq!(
        committed["artifacts"].as_array().map(Vec::len),
        Some(1),
        "the stored artifact identity must not disappear: {committed}"
    );

    processes.allow_cleanup_proof_for_test();
    assert_eq!(
        processes.shutdown_all_within(Instant::now() + Duration::from_secs(2)),
        ProcessCleanupProof::Clean
    );
}

#[test]
fn executor_cancellation_after_process_publication_commits_exactly_one_receipt() {
    let fixture = Fixture::new("p1-cancel");
    let executor = Arc::new(
        McpToolExecutor::new(McpToolExecutorConfig::new(&fixture.root)).expect("executor"),
    );
    let worker = {
        let executor = Arc::clone(&executor);
        std::thread::spawn(move || {
            executor.execute_tool(
                Some("sol-p1-cancel"),
                "terminal",
                &json!({
                    "argv": ["/bin/sh", "-c", "printf ready; exec sleep 30"],
                    "timeout_ms": 20_000
                }),
            )
        })
    };

    // The child exists in the owned table only after the OS-spawn publication
    // boundary was crossed and the record became visible.
    wait_until("published process record", || {
        executor.process_table_len() == 1
    });
    assert!(
        executor.cancel_call("sol-p1-cancel"),
        "the active call must accept cancellation"
    );

    let result = worker.join().expect("worker thread").expect("receipt");
    assert!(!result.ok, "a cancelled call must fail: {result:?}");
    let code = result
        .error
        .as_ref()
        .map(|error| error.code.as_str())
        .unwrap_or("");
    assert!(
        code == "cancelled" || code == "deadline_elapsed",
        "expected typed cancellation, got {code:?}: {result:?}"
    );
    assert_eq!(
        result.data["effect"],
        json!("process_spawn"),
        "a published spawn must settle with its complete typed effect: {result:?}"
    );
    assert!(
        result.data["pid"].as_u64().is_some_and(|pid| pid > 0),
        "the settled receipt must carry the real OS pid: {result:?}"
    );
    assert!(
        result.data["process_state"].is_string(),
        "the settled receipt must carry the observed process state: {result:?}"
    );
    assert_eq!(
        executor.open_token_count(),
        0,
        "the published call must be settled, not left open"
    );
    assert_eq!(
        executor.committed_token_count(),
        1,
        "an effect that crossed the publication boundary must commit exactly one canonical receipt"
    );
    assert_eq!(
        executor.interrupted_token_count(),
        0,
        "cancellation must not interrupt an already published effect"
    );
    executor.shutdown();
}

#[test]
fn committed_write_result_survives_a_vm_stop_after_tool_commit() {
    let fixture = Fixture::new("p1-committed-write");
    let executor = Arc::new(
        McpToolExecutor::new(
            McpToolExecutorConfig::new(&fixture.root).with_epoch_check_interval_for_test(1),
        )
        .expect("executor"),
    );
    let gate = Arc::new(SeamGate::default());
    executor.set_commit_observer_for_test({
        let gate = Arc::clone(&gate);
        Arc::new(move |_token| gate.block())
    });
    let worker = {
        let executor = Arc::clone(&executor);
        std::thread::spawn(move || {
            executor.execute_tool(
                Some("p1-committed-write"),
                "write_file",
                &json!({"path": "committed.txt", "content": "durable\n"}),
            )
        })
    };

    // The guest reached `tool_commit`; the durable payload already exists, but
    // the VM has not returned yet.
    gate.wait_started();
    assert!(
        executor.cancel_call("p1-committed-write"),
        "the active call must accept cancellation"
    );
    gate.release();

    let result = worker.join().expect("worker thread").expect("receipt");
    assert!(
        result.ok,
        "a committed write must return its committed payload, not a synthetic cancellation: {result:?}"
    );
    let committed = executor
        .committed_receipt_for_test("p1-committed-write")
        .expect("durable committed payload");
    assert_eq!(
        serde_json::to_value(&result).expect("serialize returned result"),
        serde_json::to_value(&committed).expect("serialize committed receipt"),
        "the returned result must equal the durable committed receipt"
    );
    assert_eq!(
        fs::read_to_string(fixture.root.join("committed.txt")).expect("committed file"),
        "durable\n"
    );
    assert_eq!(executor.open_token_count(), 0);
    assert_eq!(executor.committed_token_count(), 1);
    executor.shutdown();
}

#[test]
fn published_write_receipt_survives_a_vm_stop_before_tool_commit() {
    let fixture = Fixture::new("p1-published-write");
    let executor = Arc::new(
        McpToolExecutor::new(
            McpToolExecutorConfig::new(&fixture.root).with_epoch_check_interval_for_test(1),
        )
        .expect("executor"),
    );
    let gate = Arc::new(SeamGate::default());
    executor.filesystem_for_test().inject_before_publish({
        let gate = Arc::clone(&gate);
        Arc::new(move || gate.block())
    });
    let guest_commits = Arc::new(AtomicU64::new(0));
    executor.set_commit_observer_for_test({
        let guest_commits = Arc::clone(&guest_commits);
        Arc::new(move |_token| {
            guest_commits.fetch_add(1, Ordering::SeqCst);
        })
    });
    let worker = {
        let executor = Arc::clone(&executor);
        std::thread::spawn(move || {
            executor.execute_tool(
                Some("p1-published-write"),
                "write_file",
                &json!({"path": "published.txt", "content": "published\n"}),
            )
        })
    };

    gate.wait_started();
    let cancelled = executor.cancel_call("p1-published-write");
    // Keep the host call blocked until the watcher advances the VM epoch.
    // Release and join the worker even if cancellation or the wait fails.
    let deadline = Instant::now() + Duration::from_secs(10);
    let epoch_advanced = cancelled
        && loop {
            if executor.call_epoch_advanced_for_test("p1-published-write") == Some(true) {
                break true;
            }
            if Instant::now() >= deadline {
                break false;
            }
            std::thread::sleep(Duration::from_millis(10));
        };
    gate.release();

    let result = worker.join();
    assert!(cancelled, "the active write must accept cancellation");
    assert!(
        epoch_advanced,
        "timed out waiting for the write's VM epoch to advance"
    );
    let result = result.expect("worker thread").expect("receipt");
    assert_eq!(
        guest_commits.load(Ordering::SeqCst),
        0,
        "the guest must stop before tool_commit: {result:?}"
    );
    assert!(
        result.ok,
        "a rename that happened must not be reported as a cancellation: {result:?}"
    );
    assert_eq!(result.data["publication"], json!("published"));
    assert!(
        result.data["hash"]
            .as_str()
            .is_some_and(|hash| !hash.is_empty()),
        "the published write receipt must keep the effect identity: {result:?}"
    );
    let committed = executor
        .durable_committed_receipt_for_test("p1-published-write")
        .expect("the guard must durably commit the published write receipt");
    assert_eq!(
        serde_json::to_value(&result).expect("serialize returned result"),
        serde_json::to_value(&committed).expect("serialize committed receipt"),
        "the returned result must equal the settled published receipt"
    );
    assert_eq!(
        fs::read_to_string(fixture.root.join("published.txt")).expect("published file"),
        "published\n"
    );
    assert_eq!(executor.open_token_count(), 0);
    assert_eq!(executor.interrupted_token_count(), 0);
    assert_eq!(executor.committed_token_count(), 1);
    executor.shutdown();
}

#[test]
fn prepared_receipt_bytes_are_bound_to_their_one_read_version() {
    let fixture = Fixture::new("r10-receipt-binding");
    let owner = CapabilityOwner::new("sol-lifecycle", "session", "receipt-binding").expect("owner");
    let durable = Arc::new(RecordingDurable::default());
    let lifecycle = CapabilityLifecycle::builder()
        .owner(owner.clone())
        .registry_identity("registry")
        .workspace(&fixture.root)
        .limits(LifecycleLimits {
            max_tool_calls: 8,
            max_output_bytes: 8192,
            max_summary_bytes: 256,
        })
        .deadline_ms(SystemClock.now_ms().saturating_add(60_000))
        .clock(Arc::new(SystemClock) as Arc<dyn LifecycleClock>)
        .tokens(Arc::new(UuidIssuer) as Arc<dyn TokenIssuer>)
        .durable(durable.clone() as Arc<dyn DurableToolLifecycle>)
        .approval(
            Arc::new(AllowAllApproval) as Arc<dyn rustscript_agent::capabilities::ApprovalGate>
        )
        .cancellation(Arc::new(NeverCancelled) as Arc<dyn CancellationFlag>)
        .build()
        .expect("lifecycle");
    let token = prepare_token(
        &lifecycle,
        &owner,
        "r10-receipt-binding",
        CapabilityRisk::Write,
    );
    lifecycle
        .enter_publication(&token)
        .expect("first publication")
        .published_effect(
            rustscript_agent::capabilities::NativeEffectRecord::artifact_store(
                rustscript_agent::capabilities::NativeArtifactIdentity {
                    id: "first-artifact".to_string(),
                    len: 4,
                    hash: "hash".to_string(),
                },
            ),
        );
    // The executor's one read captures both the authoritative bytes and the
    // ledger version that produced them.
    let receipt = lifecycle
        .derive_call_receipt("r10-receipt-binding")
        .expect("derive receipt")
        .expect("published receipt");
    assert!(receipt.result().ok);
    assert_eq!(
        receipt.result().artifacts,
        vec!["first-artifact".to_string()]
    );
    // A later effect extends the ledger after that read.
    lifecycle
        .enter_publication(&token)
        .expect("later publication")
        .published_effect(
            rustscript_agent::capabilities::NativeEffectRecord::artifact_store(
                rustscript_agent::capabilities::NativeArtifactIdentity {
                    id: "late-artifact".to_string(),
                    len: 4,
                    hash: "hash".to_string(),
                },
            ),
        );
    let settlement = lifecycle
        .settle_call_with_call_receipt("r10-receipt-binding", &receipt)
        .expect("settlement");
    assert_eq!(
        settlement.committed, 0,
        "bytes derived from an older ledger version must not commit: {settlement:?}"
    );
    assert!(
        settlement.retained >= 1,
        "the stale receipt must stay open for a retry: {settlement:?}"
    );
    assert_eq!(lifecycle.open_token_count(), 1);
    assert!(
        durable.result("r10-receipt-binding").is_none(),
        "no durable receipt may be written from stale bytes"
    );
    // Re-deriving now binds the full ledger, including the later artifact, to
    // a fresh version; that exact pair commits once.
    let fresh = lifecycle
        .derive_call_receipt("r10-receipt-binding")
        .expect("derive fresh receipt")
        .expect("published receipt");
    assert!(
        fresh
            .result()
            .artifacts
            .iter()
            .any(|id| id == "late-artifact"),
        "the fresh receipt must describe the whole ledger: {fresh:?}"
    );
    let retried = lifecycle
        .settle_call_with_call_receipt("r10-receipt-binding", &fresh)
        .expect("retry settlement");
    assert_eq!(retried.committed, 1);
    assert_eq!(lifecycle.open_token_count(), 0);
    let committed = durable
        .result("r10-receipt-binding")
        .expect("durable committed payload");
    assert_eq!(
        committed,
        fresh.encoded().clone(),
        "the committed payload must be the exact bytes the fresh version describes"
    );
}

/// Holds the admitted prepare inside approval until the test has observed
/// that the duplicate prepare of the same call id was refused before the
/// approval gate. The call-id reservation now makes that refusal happen
/// before the gate is reached, so exactly one arrival is expected.
struct TwoPrepareGate {
    arrived: (Mutex<usize>, Condvar),
    released: (Mutex<bool>, Condvar),
}

impl TwoPrepareGate {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            arrived: (Mutex::new(0), Condvar::new()),
            released: (Mutex::new(false), Condvar::new()),
        })
    }

    fn wait_one_arrived(&self) {
        let mut arrived = self
            .arrived
            .0
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let deadline = Instant::now() + Duration::from_secs(10);
        while *arrived < 1 {
            let remaining = deadline.saturating_duration_since(Instant::now());
            assert!(
                !remaining.is_zero(),
                "the admitted prepare must reach approval"
            );
            let (guard, _) = self
                .arrived
                .1
                .wait_timeout(arrived, remaining)
                .unwrap_or_else(|error| error.into_inner());
            arrived = guard;
        }
    }

    fn arrived_count(&self) -> usize {
        *self
            .arrived
            .0
            .lock()
            .unwrap_or_else(|error| error.into_inner())
    }

    fn release(&self) {
        *self
            .released
            .0
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = true;
        self.released.1.notify_all();
    }
}

impl rustscript_agent::capabilities::ApprovalGate for TwoPrepareGate {
    fn authorize(&self, metadata: &PrepareMetadata) -> Result<CapabilityRisk, LifecycleError> {
        {
            let mut arrived = self
                .arrived
                .0
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            *arrived += 1;
            self.arrived.1.notify_all();
        }
        let mut released = self
            .released
            .0
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        while !*released {
            released = self
                .released
                .1
                .wait(released)
                .unwrap_or_else(|error| error.into_inner());
        }
        Ok(metadata.risk_class)
    }
}

#[test]
fn concurrent_prepares_of_one_call_id_admit_exactly_one_token() {
    let fixture = Fixture::new("r12-prepare-race");
    let owner = CapabilityOwner::new("sol-lifecycle", "session", "prepare-race").expect("owner");
    let durable = Arc::new(RecordingDurable::default());
    let gate = TwoPrepareGate::new();
    let lifecycle = CapabilityLifecycle::builder()
        .owner(owner.clone())
        .registry_identity("registry")
        .workspace(&fixture.root)
        .limits(LifecycleLimits {
            max_tool_calls: 8,
            max_output_bytes: 8192,
            max_summary_bytes: 256,
        })
        .deadline_ms(SystemClock.now_ms().saturating_add(60_000))
        .clock(Arc::new(SystemClock) as Arc<dyn LifecycleClock>)
        .tokens(Arc::new(UuidIssuer) as Arc<dyn TokenIssuer>)
        .durable(durable.clone() as Arc<dyn DurableToolLifecycle>)
        .approval(gate.clone() as Arc<dyn rustscript_agent::capabilities::ApprovalGate>)
        .cancellation(Arc::new(NeverCancelled) as Arc<dyn CancellationFlag>)
        .published_token_policy(
            rustscript_agent::capabilities::PublishedTokenPolicy::RetainForSettlement,
        )
        .build()
        .expect("lifecycle");
    let prepares: Vec<_> = (0..2)
        .map(|_| {
            let lifecycle = lifecycle.clone();
            let owner = owner.clone();
            std::thread::spawn(move || {
                lifecycle.prepare(
                    &owner,
                    PrepareMetadata {
                        run_id: owner.run().to_string(),
                        call_id: "r12-prepare-race".to_string(),
                        tool_name: "fixture_tool".to_string(),
                        argument_digest: "digest".to_string(),
                        registry_identity: "registry".to_string(),
                        risk_class: CapabilityRisk::Read,
                        summary: "fixture".to_string(),
                    },
                )
            })
        })
        .collect();
    gate.wait_one_arrived();
    // The duplicate prepare is refused by the call-id reservation before it
    // can reach approval or write a second durable start.
    assert_eq!(
        gate.arrived_count(),
        1,
        "a duplicate prepare of the same call id must be refused before approval"
    );
    gate.release();
    let mut token = None;
    let mut refused = 0usize;
    for prepare in prepares {
        match prepare.join().expect("prepare thread") {
            Ok(PrepareOutcome::Execute {
                execution_token, ..
            }) => {
                assert!(token.is_none(), "the race must admit exactly one token");
                token = Some(execution_token);
            }
            Err(LifecycleError::UnresolvedCall) => refused += 1,
            other => panic!("expected one admission and one refusal, got {other:?}"),
        }
    }
    assert_eq!(refused, 1, "the later prepare must be refused");
    assert_eq!(
        lifecycle.open_token_count(),
        1,
        "the refused prepare must never publish a second token"
    );
    assert_eq!(
        durable.start_count(),
        1,
        "each call id must produce exactly one durable start"
    );
    // The one admitted token settles the whole call with one receipt.
    let token = token.expect("one admitted token");
    lifecycle
        .enter_publication(&token)
        .expect("publication")
        .published_effect(
            rustscript_agent::capabilities::NativeEffectRecord::artifact_store(
                rustscript_agent::capabilities::NativeArtifactIdentity {
                    id: "r12-artifact".to_string(),
                    len: 3,
                    hash: "hash".to_string(),
                },
            ),
        );
    let settlement = lifecycle
        .settle_call_terminal(
            "r12-prepare-race",
            rustscript_agent::capabilities::CallTerminalRequest::Derived,
        )
        .expect("terminal settlement");
    assert_eq!(
        settlement.decision,
        rustscript_agent::capabilities::CallTerminalDecision::Committed
    );
    assert_eq!(settlement.committed, 1);
    assert_eq!(durable.commit_count(), 1);
    assert_eq!(lifecycle.open_token_count(), 0);
}

#[test]
fn synthetic_terminal_never_replaces_a_publication_that_landed_first() {
    let fixture = Fixture::new("r12-synthetic-published");
    let owner = CapabilityOwner::new("sol-lifecycle", "session", "synthetic").expect("owner");
    let durable = Arc::new(RecordingDurable::default());
    let lifecycle = CapabilityLifecycle::builder()
        .owner(owner.clone())
        .registry_identity("registry")
        .workspace(&fixture.root)
        .limits(LifecycleLimits {
            max_tool_calls: 8,
            max_output_bytes: 8192,
            max_summary_bytes: 256,
        })
        .deadline_ms(SystemClock.now_ms().saturating_add(60_000))
        .clock(Arc::new(SystemClock) as Arc<dyn LifecycleClock>)
        .tokens(Arc::new(UuidIssuer) as Arc<dyn TokenIssuer>)
        .durable(durable.clone() as Arc<dyn DurableToolLifecycle>)
        .approval(
            Arc::new(AllowAllApproval) as Arc<dyn rustscript_agent::capabilities::ApprovalGate>
        )
        .cancellation(Arc::new(NeverCancelled) as Arc<dyn CancellationFlag>)
        .published_token_policy(
            rustscript_agent::capabilities::PublishedTokenPolicy::RetainForSettlement,
        )
        .build()
        .expect("lifecycle");
    let token = prepare_token(
        &lifecycle,
        &owner,
        "r12-synthetic-published",
        CapabilityRisk::Write,
    );
    let published = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let gate = Arc::new(SeamGate::default());
    lifecycle.inject_settle_snapshot_observer_for_test({
        let lifecycle = lifecycle.clone();
        let published = Arc::clone(&published);
        let gate = Arc::clone(&gate);
        Arc::new(move || {
            if published.swap(true, Ordering::SeqCst) {
                return;
            }
            // The publication lands before the single terminal decision reads
            // the live call. Legacy two-read settlement bound the synthetic
            // bytes to this new version and committed them over the effect.
            lifecycle
                .enter_publication(&token)
                .expect("publication crossing the terminal window")
                .published_effect(
                    rustscript_agent::capabilities::NativeEffectRecord::artifact_store(
                        rustscript_agent::capabilities::NativeArtifactIdentity {
                            id: "r12-real-effect".to_string(),
                            len: 4,
                            hash: "hash".to_string(),
                        },
                    ),
                );
            assert!(lifecycle.request_call_cancellation("r12-synthetic-published"));
            gate.release();
        })
    });
    let synthetic = json!(ToolResult::failure("cancelled", "tool call was cancelled"));
    let settlement = lifecycle
        .settle_call_terminal(
            "r12-synthetic-published",
            rustscript_agent::capabilities::CallTerminalRequest::Synthetic(&synthetic),
        )
        .expect("terminal settlement");
    assert_eq!(
        settlement.decision,
        rustscript_agent::capabilities::CallTerminalDecision::Committed,
        "the published effect must decide the call: {settlement:?}"
    );
    assert_eq!(settlement.committed, 1);
    let committed = durable
        .result("r12-synthetic-published")
        .expect("durable receipt");
    let typed: ToolResult = serde_json::from_value(committed).expect("typed receipt");
    assert!(typed.ok, "the real effect must win: {typed:?}");
    assert_eq!(
        typed.artifacts,
        vec!["r12-real-effect".to_string()],
        "the committed receipt must describe the published artifact"
    );
    assert_ne!(
        typed.error.as_ref().map(|error| error.code.as_str()),
        Some("cancelled")
    );
}

#[test]
fn synthetic_receipt_is_bound_to_the_empty_ledger_it_was_derived_from() {
    let fixture = Fixture::new("r11-synthetic-binding");
    let owner = CapabilityOwner::new("sol-lifecycle", "session", "synthetic").expect("owner");
    let durable = Arc::new(RecordingDurable::default());
    let lifecycle = CapabilityLifecycle::builder()
        .owner(owner.clone())
        .registry_identity("registry")
        .workspace(&fixture.root)
        .limits(LifecycleLimits {
            max_tool_calls: 8,
            max_output_bytes: 8192,
            max_summary_bytes: 256,
        })
        .deadline_ms(SystemClock.now_ms().saturating_add(60_000))
        .clock(Arc::new(SystemClock) as Arc<dyn LifecycleClock>)
        .tokens(Arc::new(UuidIssuer) as Arc<dyn TokenIssuer>)
        .durable(durable.clone() as Arc<dyn DurableToolLifecycle>)
        .approval(
            Arc::new(AllowAllApproval) as Arc<dyn rustscript_agent::capabilities::ApprovalGate>
        )
        .cancellation(Arc::new(NeverCancelled) as Arc<dyn CancellationFlag>)
        .published_token_policy(
            rustscript_agent::capabilities::PublishedTokenPolicy::RetainForSettlement,
        )
        .build()
        .expect("lifecycle");
    let token = prepare_token(
        &lifecycle,
        &owner,
        "r11-synthetic-binding",
        CapabilityRisk::Write,
    );
    // Nothing has published yet: this is the empty read the executor turns
    // into a synthetic cancellation receipt.
    assert!(
        lifecycle
            .derive_call_receipt("r11-synthetic-binding")
            .expect("derive")
            .is_none()
    );
    let synthetic = lifecycle.bind_synthetic_result(
        "r11-synthetic-binding",
        ToolResult::failure("cancelled", "tool call was cancelled"),
    );
    // A publication finishes after that empty read.
    lifecycle
        .enter_publication(&token)
        .expect("publication")
        .published_effect(
            rustscript_agent::capabilities::NativeEffectRecord::artifact_store(
                rustscript_agent::capabilities::NativeArtifactIdentity {
                    id: "r11-synthetic-artifact".to_string(),
                    len: 3,
                    hash: "hash".to_string(),
                },
            ),
        );
    let settlement = lifecycle
        .settle_call_with_call_receipt("r11-synthetic-binding", &synthetic)
        .expect("settlement");
    assert_eq!(
        settlement.committed, 0,
        "synthetic bytes must not settle a publication that finished after the empty read: {settlement:?}"
    );
    assert!(settlement.retained >= 1);
    assert_eq!(
        durable.commit_count(),
        0,
        "no synthetic result may be written over a real published effect"
    );
    assert_eq!(lifecycle.open_token_count(), 1);
    // The owner re-derives the canonical receipt from the advanced ledger and
    // commits it once.
    let fresh = lifecycle
        .derive_call_receipt("r11-synthetic-binding")
        .expect("derive fresh receipt")
        .expect("published receipt");
    let retried = lifecycle
        .settle_call_with_call_receipt("r11-synthetic-binding", &fresh)
        .expect("retry settlement");
    assert_eq!(retried.committed, 1);
    assert_eq!(lifecycle.open_token_count(), 0);
    assert_eq!(durable.commit_count(), 1);
}

#[test]
fn executor_artifact_store_cannot_mask_a_timed_out_process_terminal() {
    let fixture = Fixture::new("p1-timeout-mask");
    let executor = Arc::new(
        McpToolExecutor::new(
            McpToolExecutorConfig::new(&fixture.root)
                .with_max_output_bytes(512)
                .with_epoch_check_interval_for_test(1),
        )
        .expect("executor"),
    );
    let gate = Arc::new(SeamGate::default());
    executor.artifacts_for_test().inject_before_publish({
        let gate = Arc::clone(&gate);
        Arc::new(move || gate.block())
    });
    let worker = {
        let executor = Arc::clone(&executor);
        std::thread::spawn(move || {
            executor.execute_tool(
                Some("p1-timeout-mask"),
                "terminal",
                &json!({
                    "argv": ["/bin/sh", "-c", "i=0; while [ $i -lt 1200 ]; do printf z; i=$((i+1)); done; exec sleep 30"],
                    "timeout_ms": 50
                }),
            )
        })
    };
    // The host process deadline already fired and the terminal record is a
    // typed failure; the subsequent overflow artifact store is where an
    // artifact-only OK fragment used to become the first receipt.
    gate.wait_started();
    assert!(executor.cancel_call("p1-timeout-mask"));
    gate.release();

    let result = worker.join().expect("worker").expect("receipt");
    assert!(
        !result.ok,
        "the timed-out terminal must not be masked by the artifact store: {result:?}"
    );
    assert_eq!(
        result.error.as_ref().map(|error| error.code.as_str()),
        Some("deadline_elapsed"),
        "the typed host deadline code must stay authoritative: {result:?}"
    );
    assert_eq!(
        result.artifacts.len(),
        1,
        "the artifact stored after the failed terminal must still be reported: {result:?}"
    );
    assert_eq!(
        result.data["effect"],
        json!("process_spawn"),
        "the authoritative record must stay the failed process terminal: {result:?}"
    );
    assert!(
        result.data["process_state"].is_string(),
        "the failed terminal must carry its observed process state: {result:?}"
    );
    assert_eq!(
        executor.committed_token_count(),
        1,
        "exactly one canonical receipt must be committed"
    );
    executor.shutdown();
}

#[test]
fn published_artifact_receipt_survives_a_vm_stop_before_tool_commit() {
    let fixture = Fixture::new("p1-published-artifact");
    let executor = Arc::new(
        McpToolExecutor::new(
            McpToolExecutorConfig::new(&fixture.root)
                .with_max_output_bytes(512)
                .with_epoch_check_interval_for_test(1),
        )
        .expect("executor"),
    );
    let gate = Arc::new(SeamGate::default());
    executor.artifacts_for_test().inject_before_publish({
        let gate = Arc::clone(&gate);
        Arc::new(move || gate.block())
    });
    let guest_commits = Arc::new(AtomicU64::new(0));
    executor.set_commit_observer_for_test({
        let guest_commits = Arc::clone(&guest_commits);
        Arc::new(move |_call_id| {
            guest_commits.fetch_add(1, Ordering::SeqCst);
        })
    });
    let stdout = "z".repeat(1024);
    let worker = {
        let executor = Arc::clone(&executor);
        std::thread::spawn(move || {
            executor.execute_tool(
                Some("p1-published-artifact"),
                "terminal",
                &json!({"argv": ["/usr/bin/printf", "%s", stdout]}),
            )
        })
    };

    gate.wait_started();
    assert!(executor.cancel_call("p1-published-artifact"));
    // The request alone does not stop the guest: a separate watcher thread
    // advances the VM epoch on its own schedule. Release the synchronous host
    // call only after that jump is acknowledged, so the next epoch check is
    // guaranteed to abort the guest before `tool_commit`.
    wait_until("the epoch watcher acknowledges the cancellation", || {
        executor.call_epoch_advanced_for_test("p1-published-artifact") == Some(true)
    });
    gate.release();

    let result = worker.join().expect("worker thread").expect("receipt");
    // Cancellation was armed while the artifact insertion was still blocked
    // inside its fence. With the VM epoch interval at one, the next VM
    // instruction after that host call observes the cancellation, so the guest
    // cannot reach `tool_commit`. The primary ledger record is therefore the
    // foreground spawn with its observed exit 0, and the artifact only appends
    // its exact UUID.
    assert_eq!(
        guest_commits.load(Ordering::SeqCst),
        0,
        "the pre-commit stop must be deterministic: {result:?}"
    );
    assert!(
        result.ok,
        "the exited foreground spawn keeps its success record: {result:?}"
    );
    assert_eq!(
        result.data["effect"],
        json!("process_spawn"),
        "the authoritative record must be the observed foreground spawn: {result:?}"
    );
    assert_eq!(
        result.data["process_state"],
        json!("exited"),
        "the spawn record must carry its observed terminal state: {result:?}"
    );
    assert_eq!(
        result.data["exit_code"],
        json!(0),
        "the spawn must report the observed exit 0: {result:?}"
    );
    assert!(
        result.data["pid"].as_u64().is_some_and(|pid| pid > 0),
        "the primary spawn record must keep its real pid: {result:?}"
    );
    assert_eq!(
        result.artifacts.len(),
        1,
        "exactly the appended artifact identity must survive: {result:?}"
    );
    assert_eq!(result.artifacts[0].len(), 36);
    let stored = executor.artifacts_for_test().stored_ids();
    assert_eq!(
        stored,
        vec![result.artifacts[0].clone()],
        "the receipt must carry the exact inserted artifact UUID: {result:?}"
    );
    let committed = executor
        .durable_committed_receipt_for_test("p1-published-artifact")
        .expect("the guard must durably commit the snapshot");
    assert_eq!(
        serde_json::to_value(&result).expect("serialize returned result"),
        serde_json::to_value(&committed).expect("serialize committed receipt"),
        "the returned result must equal the durably committed snapshot"
    );
    assert_eq!(executor.open_token_count(), 0);
    assert_eq!(executor.interrupted_token_count(), 0);
    assert_eq!(executor.committed_token_count(), 1);
    executor.shutdown();
}

#[test]
fn minimum_cap_compaction_keeps_the_canonical_error_and_terminal_facts() {
    let artifact = "01234567-89ab-cdef-0123-456789abcdef";
    let terminal = json!({"status": "signaled", "process_state": "signaled", "signal": 9});
    let mut data = terminal.clone();
    // The extra data can fit only by shortening the canonical error code.
    data["diagnostics"] = json!("x".repeat(315));
    let mut result = ToolResult::failure_with(
        "deadline_elapsed",
        "\0".repeat(96),
        "large output",
        data,
        false,
    );
    result.artifacts = vec![artifact.to_owned()];
    let compact = result.compact_to_bytes(512);
    let encoded = serde_json::to_vec(&compact).expect("encode compact receipt");
    assert!(encoded.len() <= 512);
    let replayed: ToolResult = serde_json::from_slice(&encoded).expect("decode compact receipt");
    assert_eq!(
        replayed.error.as_ref().expect("failure").code,
        "deadline_elapsed"
    );
    assert_eq!(replayed.data, terminal);
    assert_eq!(replayed.artifacts, [artifact]);
    assert!(!replayed.ok && replayed.truncated);
    assert_eq!(
        serde_json::to_vec(&replayed).expect("encode replay"),
        encoded
    );
}

#[test]
fn minimal_receipt_worst_case_bound_includes_json_escaping() {
    // Exact worst-case shape emitted by both RSS `minimal_canonical_receipt`
    // implementations: status + both i32 terminal values, a 48-JSON-byte code
    // (eight control characters escape to six bytes each), a 96-JSON-byte
    // message, and one canonical 36-byte artifact id.
    let receipt = json!({
        "ok": false,
        "content": "",
        "data": {
            "status": "signaled",
            "exit_code": -2147483648,
            "signal": -2147483648
        },
        "error": {
            "code": "\0".repeat(8),
            "message": "\0".repeat(16)
        },
        "truncated": true,
        "artifacts": ["01234567-89ab-cdef-0123-456789abcdef"]
    });
    let encoded = serde_json::to_vec(&receipt).expect("serialize worst-case receipt");
    assert_eq!(
        encoded.len(),
        346,
        "the real escaped worst-case bound must be measured exactly"
    );
    let typed: ToolResult =
        serde_json::from_value(receipt.clone()).expect("decode at the typed boundary");
    assert_eq!(
        typed.encoded_len(),
        346,
        "the typed serializer must reproduce the exact escaped worst-case bound"
    );
    assert!(
        typed.encoded_len() <= rustscript_agent::mcp::executor::MIN_EFFECT_TOOL_OUTPUT_BYTES,
        "the worst-case receipt must fit the 512-byte effect floor"
    );
}

#[test]
fn cancellation_during_file_staging_never_reaches_the_rename_boundary() {
    let fixture = Fixture::new("p2-file-staging");
    let cancel = Arc::new(AtomicBool::new(false));
    let (lifecycle, owner) = lifecycle_with_call_cancel(&fixture.root, Arc::clone(&cancel));
    let filesystem = FilesystemCapability::new(
        lifecycle.clone(),
        owner.clone(),
        FilesystemLimits::default(),
    )
    .expect("filesystem");
    let token = prepare_token(&lifecycle, &owner, "p2-file-staging", CapabilityRisk::Write);
    let gate = Arc::new(SeamGate::default());
    filesystem.inject_during_staging({
        let gate = Arc::clone(&gate);
        Arc::new(move || gate.block())
    });

    let publisher = {
        let filesystem = filesystem.clone();
        let token = token.clone();
        std::thread::spawn(move || filesystem.write_atomic(&token, "staged.txt", "*", b"durable\n"))
    };
    gate.wait_started();
    // The effect is still staging: the temporary exists, the destination does
    // not. Cancellation must win and refuse the rename.
    assert!(!cancel.load(Ordering::SeqCst), "fixture sanity");
    assert!(
        lifecycle.request_call_cancellation("p2-file-staging"),
        "the open token must accept the cancellation request"
    );
    gate.release();

    let error = publisher
        .join()
        .expect("publisher thread")
        .expect_err("a cancelled staging write must not publish");
    assert_eq!(
        error.code(),
        "cancelled",
        "cancellation before the rename must refuse the effect: {error:?}"
    );
    assert!(
        !fixture.root.join("staged.txt").exists(),
        "a cancelled staging write must leave no published destination"
    );
    let leftovers: Vec<String> = fs::read_dir(&fixture.root)
        .expect("read workspace")
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    assert!(
        leftovers
            .iter()
            .all(|name| !name.starts_with(".rustscript-tmp")),
        "the refused staging temporary must be removed: {leftovers:?}"
    );
    let commit = lifecycle
        .commit(&owner, &token, success_receipt())
        .expect_err("an unpublished refusal must not commit");
    assert_eq!(commit.code(), "cancelled");
    let settlement = lifecycle
        .settle_call_with_receipt("p2-file-staging", Some(&success_receipt()))
        .expect("settle");
    assert_eq!(
        settlement.interrupted, 1,
        "a call cancelled before publication must be interrupted, not committed"
    );
    assert_eq!(settlement.committed, 0);
}

#[test]
fn post_spawn_setup_failure_keeps_the_native_effect_published() {
    let fixture = Fixture::new("p2-post-spawn");
    let cancel = Arc::new(AtomicBool::new(false));
    let (lifecycle, owner) = lifecycle_with_call_cancel(&fixture.root, Arc::clone(&cancel));
    let processes = rustscript_agent::capabilities::ProcessCapability::new_with_table_limits(
        lifecycle.clone(),
        owner.clone(),
        rustscript_agent::capabilities::ProcessLimits::default(),
        rustscript_agent::capabilities::ProcessTableLimits::new(2, 2, Duration::from_millis(500))
            .expect("table limits"),
    )
    .expect("processes");
    let token = prepare_token(&lifecycle, &owner, "p2-post-spawn", CapabilityRisk::Execute);
    let argv = vec![
        "/bin/sh".to_string(),
        "-c".to_string(),
        "printf spawned".to_string(),
    ];
    // The child really spawned, so its ownership must stay visible until a
    // bounded reap is proven. Withholding the proof models a stalled reap.
    processes.withhold_cleanup_proof_for_test();
    let error = processes
        .spawn_with_post_spawn_failure_for_test(
            &token,
            &argv,
            "",
            &[],
            rustscript_agent::capabilities::ProcessLimits {
                timeout_ms: 5_000,
                close_after_initial: true,
                ..rustscript_agent::capabilities::ProcessLimits::default()
            },
        )
        .expect_err("the injected post-spawn setup failure must be reported");
    assert_ne!(error.code(), "process_limit", "error={error:?}");
    assert_eq!(
        processes.table_len(),
        1,
        "a post-spawn setup failure must retain the unproven child record"
    );
    let cutoff = Instant::now() + Duration::from_millis(150);
    let proof = processes.shutdown_all_within(cutoff);
    assert!(
        matches!(proof, ProcessCleanupProof::TimedOut { retained } if retained >= 1),
        "shutdown must not report Clean over an unproven setup failure: {proof:?}"
    );

    // The OS spawn did execute, so cancellation can no longer turn the call
    // into an unpublished refusal: the authoritative settlement commits the
    // canonical failure receipt exactly once.
    assert!(lifecycle.request_call_cancellation("p2-post-spawn"));
    let receipt = json!({
        "ok": false,
        "content": "",
        "data": {},
        "error": {"code": "spawn_failed", "message": "process spawn failed"},
        "truncated": false,
        "artifacts": []
    });
    let settlement = lifecycle
        .settle_call_with_receipt("p2-post-spawn", Some(&receipt))
        .expect("settle");
    assert_eq!(
        settlement.interrupted, 0,
        "a spawn that reached the OS boundary must never be interrupted as unpublished"
    );
    assert_eq!(
        settlement.committed, 1,
        "the published spawn must keep exactly one canonical receipt"
    );
    assert_eq!(lifecycle.open_token_count(), 0);

    // Once the real cleanup proof is available, the retained record is reaped
    // and only then released.
    processes.allow_cleanup_proof_for_test();
    let cutoff = Instant::now() + Duration::from_secs(2);
    let proof = processes.shutdown_all_within(cutoff);
    assert!(
        proof.is_clean(),
        "the retained spawn-abort record must be reaped under a proven cleanup: {proof:?}"
    );
    assert_eq!(processes.table_len(), 0);
}

#[test]
fn stderr_drainer_setup_failure_retains_the_child_and_started_drainer() {
    let fixture = Fixture::new("p3-stderr-drainer");
    let cancel = Arc::new(AtomicBool::new(false));
    let (lifecycle, owner) = lifecycle_with_call_cancel(&fixture.root, Arc::clone(&cancel));
    let processes = rustscript_agent::capabilities::ProcessCapability::new_with_table_limits(
        lifecycle.clone(),
        owner.clone(),
        rustscript_agent::capabilities::ProcessLimits::default(),
        rustscript_agent::capabilities::ProcessTableLimits::new(1, 1, Duration::from_millis(500))
            .expect("table limits"),
    )
    .expect("processes");
    let token = prepare_token(
        &lifecycle,
        &owner,
        "p3-stderr-drainer",
        CapabilityRisk::Execute,
    );
    processes.withhold_cleanup_proof_for_test();
    let error = processes
        .spawn_with_stderr_drainer_failure_for_test(
            &token,
            &["/bin/sleep".to_string(), "30".to_string()],
            "",
            &[],
            rustscript_agent::capabilities::ProcessLimits {
                timeout_ms: 5_000,
                close_after_initial: false,
                ..rustscript_agent::capabilities::ProcessLimits::default()
            },
        )
        .expect_err("the injected stderr-drainer failure must be reported");
    assert_eq!(
        processes.table_len(),
        1,
        "the spawned child and its started drainer must stay owned: {error:?}"
    );
    let cutoff = Instant::now() + Duration::from_millis(150);
    let proof = processes.shutdown_all_within(cutoff);
    assert!(
        matches!(proof, ProcessCleanupProof::TimedOut { retained } if retained >= 1),
        "an unproven drainer setup failure must not be reported Clean: {proof:?}"
    );
    processes.allow_cleanup_proof_for_test();
    let proof = processes.shutdown_all_within(Instant::now() + Duration::from_secs(2));
    assert!(
        proof.is_clean(),
        "the retained child and started drainer must be reaped and joined: {proof:?}"
    );
    assert_eq!(processes.table_len(), 0);
}

#[test]
fn process_fence_is_entered_only_at_the_os_spawn_boundary() {
    let fixture = Fixture::new("p2-spawn-fence");
    let cancel = Arc::new(AtomicBool::new(false));
    let (lifecycle, owner) = lifecycle_with_call_cancel(&fixture.root, Arc::clone(&cancel));
    let processes = Arc::new(
        rustscript_agent::capabilities::ProcessCapability::new_with_table_limits(
            lifecycle.clone(),
            owner.clone(),
            rustscript_agent::capabilities::ProcessLimits::default(),
            rustscript_agent::capabilities::ProcessTableLimits::new(
                1,
                1,
                Duration::from_millis(500),
            )
            .expect("table limits"),
        )
        .expect("processes"),
    );
    let gate = Arc::new(SeamGate::default());
    processes.set_before_publication_hook({
        let gate = Arc::clone(&gate);
        Arc::new(move || gate.block())
    });
    let token = prepare_token(
        &lifecycle,
        &owner,
        "p2-spawn-fence",
        CapabilityRisk::Execute,
    );
    let spawner = {
        let processes = Arc::clone(&processes);
        let token = token.clone();
        std::thread::spawn(move || {
            processes.spawn(
                &token,
                &["/bin/true".to_string()],
                "",
                &[],
                rustscript_agent::capabilities::ProcessLimits::default(),
            )
        })
    };
    gate.wait_started();
    assert_eq!(
        processes.table_len(),
        0,
        "no ownership record may exist before the OS spawn syscall"
    );
    // The fence has not been consumed yet: the request validation and cwd
    // setup completed, but the permit is entered only after this hook.
    assert!(lifecycle.request_call_cancellation("p2-spawn-fence"));
    let receipt = json!({
        "ok": false,
        "content": "",
        "data": {},
        "error": {"code": "cancelled", "message": "process was cancelled"},
        "truncated": false,
        "artifacts": []
    });
    let settlement = lifecycle
        .settle_call_with_receipt("p2-spawn-fence", Some(&receipt))
        .expect("settle");
    assert_eq!(
        settlement.interrupted, 1,
        "a fence that was never entered must be interrupted, not retained"
    );
    assert_eq!(settlement.retained, 0);
    gate.release();
    let error = spawner
        .join()
        .expect("spawner thread")
        .expect_err("the refused publication must prevent the spawn");
    assert!(
        error.code() == "cancelled" || error.code() == "interrupted",
        "the refusal must be typed: {error:?}"
    );
    assert_eq!(processes.table_len(), 0);
    assert!(
        !fixture.root.join("spawned.txt").exists(),
        "a refused spawn must not execute the program"
    );
}

#[test]
fn successful_spawn_publishes_only_after_the_syscall() {
    let fixture = Fixture::new("p2-spawn-success");
    let cancel = Arc::new(AtomicBool::new(false));
    let (lifecycle, owner) = lifecycle_with_call_cancel(&fixture.root, Arc::clone(&cancel));
    let processes = Arc::new(
        rustscript_agent::capabilities::ProcessCapability::new_with_table_limits(
            lifecycle.clone(),
            owner.clone(),
            rustscript_agent::capabilities::ProcessLimits::default(),
            rustscript_agent::capabilities::ProcessTableLimits::new(
                1,
                1,
                Duration::from_millis(500),
            )
            .expect("table limits"),
        )
        .expect("processes"),
    );
    let token = prepare_token(
        &lifecycle,
        &owner,
        "p2-spawn-success",
        CapabilityRisk::Execute,
    );
    let _spawned = processes
        .spawn(
            &token,
            &["/bin/sleep".to_string(), "30".to_string()],
            "",
            &[],
            rustscript_agent::capabilities::ProcessLimits {
                timeout_ms: 5_000,
                close_after_initial: false,
                ..rustscript_agent::capabilities::ProcessLimits::default()
            },
        )
        .expect("spawn");
    assert_eq!(processes.table_len(), 1);
    assert!(
        lifecycle
            .call_native_outcome("p2-spawn-success")
            .is_some_and(|outcome| outcome.record.process.is_some_and(|process| {
                process.pid == _spawned.pid
                    && process.state == rustscript_agent::capabilities::NativeProcessState::Running
            })),
        "an OS spawn must carry its complete pid/running record"
    );
    let settlement = lifecycle
        .settle_call_with_receipt(
            "p2-spawn-success",
            Some(&json!({
                "ok": false,
                "content": "",
                "data": {},
                "error": {"code": "cancelled", "message": "process was cancelled"},
                "truncated": false,
                "artifacts": []
            })),
        )
        .expect("settle");
    assert_eq!(settlement.interrupted, 0);
    assert_eq!(settlement.committed, 1);
    processes.shutdown_all();
}

#[test]
fn pidfd_failure_on_original_and_retry_still_proves_the_retained_child() {
    let fixture = Fixture::new("p3-pidfd");
    let cancel = Arc::new(AtomicBool::new(false));
    let (lifecycle, owner) = lifecycle_with_call_cancel(&fixture.root, Arc::clone(&cancel));
    let processes = Arc::new(
        ProcessCapability::new_with_table_limits(
            lifecycle.clone(),
            owner.clone(),
            ProcessLimits::default(),
            ProcessTableLimits::new(1, 1, Duration::from_millis(300)).expect("table limits"),
        )
        .expect("processes"),
    );
    let token = prepare_token(&lifecycle, &owner, "p3-pidfd", CapabilityRisk::Execute);
    // The original spawn acquisition and the retained handle's lazy retry both
    // fail. The owned Child's bounded wait status must still prove a real
    // terminal outcome.
    processes.fail_pidfd_opens_for_test(2);
    processes.withhold_cleanup_proof_for_test();
    let error = processes
        .spawn(
            &token,
            &["/bin/sleep".to_string(), "30".to_string()],
            "",
            &[],
            ProcessLimits {
                timeout_ms: 5_000,
                close_after_initial: false,
                ..ProcessLimits::default()
            },
        )
        .expect_err("a failed pidfd acquisition must retain the child and surface");
    assert_eq!(error.code(), "process_failed", "{error:?}");
    assert_eq!(
        processes.table_len(),
        1,
        "the retained child must stay owned until a real proof exists"
    );
    let pid = processes.live_pids()[0];
    assert!(
        pid_alive(pid),
        "the retained child is still a real OS process"
    );

    processes.allow_cleanup_proof_for_test();
    assert_eq!(
        processes.shutdown_all_within(Instant::now() + Duration::from_secs(2)),
        ProcessCleanupProof::Clean,
        "the wait-status fallback must produce a truthful bounded proof"
    );
    assert_eq!(processes.table_len(), 0);
    assert!(
        !pid_alive(pid),
        "the retained child must be killed and reaped"
    );
}

fn pid_alive(pid: u32) -> bool {
    std::path::Path::new(&format!("/proc/{pid}")).exists()
}

#[test]
fn shutdown_never_observes_an_empty_table_during_spawn_conversion() {
    let fixture = Fixture::new("p3-convert");
    let cancel = Arc::new(AtomicBool::new(false));
    let (lifecycle, owner) = lifecycle_with_call_cancel(&fixture.root, Arc::clone(&cancel));
    let processes = Arc::new(
        rustscript_agent::capabilities::ProcessCapability::new_with_table_limits(
            lifecycle.clone(),
            owner.clone(),
            rustscript_agent::capabilities::ProcessLimits::default(),
            rustscript_agent::capabilities::ProcessTableLimits::new(
                1,
                1,
                Duration::from_millis(200),
            )
            .expect("table limits"),
        )
        .expect("processes"),
    );
    let spawn_gate = Arc::new(SeamGate::default());
    processes.set_after_os_spawn_hook({
        let gate = Arc::clone(&spawn_gate);
        Arc::new(move || gate.block())
    });
    let conversion_gate = Arc::new(SeamGate::default());
    processes.set_after_closing_conversion_hook({
        let gate = Arc::clone(&conversion_gate);
        Arc::new(move || gate.block())
    });
    let token = prepare_token(&lifecycle, &owner, "p3-convert", CapabilityRisk::Execute);
    let spawner = {
        let processes = Arc::clone(&processes);
        let token = token.clone();
        std::thread::spawn(move || {
            processes.spawn(
                &token,
                &["/bin/sleep".to_string(), "30".to_string()],
                "",
                &[],
                rustscript_agent::capabilities::ProcessLimits {
                    timeout_ms: 10_000,
                    close_after_initial: false,
                    ..rustscript_agent::capabilities::ProcessLimits::default()
                },
            )
        })
    };
    spawn_gate.wait_started();

    // Shutdown starts while the spawn is between its reservation and its
    // record. Its own proof is deterministically withheld, so it can only
    // report Clean if ownership vanished; it must never observe 0/0/0 while
    // the converted child is still owned.
    processes.withhold_cleanup_proof_for_test();
    let shutdown = {
        let processes = Arc::clone(&processes);
        std::thread::spawn(move || {
            processes.shutdown_all_within(Instant::now() + Duration::from_millis(400))
        })
    };
    std::thread::sleep(Duration::from_millis(100));
    spawn_gate.release();
    conversion_gate.wait_started();
    assert_eq!(
        processes.table_len(),
        1,
        "the converted child must be visible while its cleanup is unproven"
    );
    let proof = shutdown.join().expect("shutdown thread");
    assert!(
        !proof.is_clean(),
        "shutdown must not report Clean while a converted child is still owned: {proof:?}"
    );
    assert!(
        proof.retained() >= 1,
        "the timed-out proof must retain ownership: {proof:?}"
    );
    conversion_gate.release();
    let error = spawner
        .join()
        .expect("spawn thread")
        .expect_err("a spawn racing shutdown must be refused");
    assert_eq!(error.code(), "capability_unavailable");
    assert_eq!(
        processes.table_len(),
        1,
        "the retained record must survive the refused spawn until its proof"
    );
    processes.allow_cleanup_proof_for_test();
    assert_eq!(
        processes.shutdown_all_within(Instant::now() + Duration::from_secs(2)),
        rustscript_agent::capabilities::ProcessCleanupProof::Clean,
        "a later cleanup must still prove the retained record"
    );
}

#[test]
fn terminal_foreground_retirement_keeps_ownership_until_the_bounded_proof() {
    let fixture = Fixture::new("p3-retire");
    let cancel = Arc::new(AtomicBool::new(false));
    let (lifecycle, owner) = lifecycle_with_call_cancel(&fixture.root, Arc::clone(&cancel));
    let processes = rustscript_agent::capabilities::ProcessCapability::new_with_table_limits(
        lifecycle.clone(),
        owner.clone(),
        rustscript_agent::capabilities::ProcessLimits::default(),
        rustscript_agent::capabilities::ProcessTableLimits::new(1, 1, Duration::from_millis(200))
            .expect("table limits"),
    )
    .expect("processes");
    let token = prepare_token(&lifecycle, &owner, "p3-retire", CapabilityRisk::Execute);
    let spawned = processes
        .spawn(
            &token,
            &[
                "/bin/sh".to_string(),
                "-c".to_string(),
                "printf done".to_string(),
            ],
            "",
            &[],
            rustscript_agent::capabilities::ProcessLimits {
                timeout_ms: 5_000,
                close_after_initial: true,
                ..rustscript_agent::capabilities::ProcessLimits::default()
            },
        )
        .expect("foreground spawn");
    processes.withhold_cleanup_proof_for_test();
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let snapshot = processes
            .poll(&token, &spawned.handle, 0, 4096)
            .expect("poll foreground child");
        if !snapshot.running {
            break;
        }
        assert!(Instant::now() < deadline, "child never reached terminal");
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(
        processes.table_len(),
        1,
        "retirement without a completed drain/stdin proof must keep the record owned"
    );
    let proof = processes.shutdown_all_within(Instant::now() + Duration::from_millis(150));
    assert!(
        !proof.is_clean(),
        "an unproven retirement must not let shutdown report Clean: {proof:?}"
    );
    assert!(proof.retained() >= 1);
    processes.allow_cleanup_proof_for_test();
    assert_eq!(
        processes.shutdown_all_within(Instant::now() + Duration::from_secs(2)),
        rustscript_agent::capabilities::ProcessCleanupProof::Clean
    );
    assert_eq!(processes.table_len(), 0);
}

#[test]
fn executor_shutdown_exposes_and_retries_its_typed_cleanup_outcome() {
    let fixture = Fixture::new("p4-outcome");
    let executor = McpToolExecutor::new(
        McpToolExecutorConfig::new(&fixture.root)
            .with_process_cleanup_timeout(Duration::from_millis(150)),
    )
    .expect("executor");
    let background = executor
        .execute_tool(
            Some("p4-background"),
            "terminal",
            &json!({"argv": ["/bin/sleep", "30"], "background": true}),
        )
        .expect("background dispatch");
    assert!(background.ok, "background receipt: {background:?}");
    assert_eq!(executor.process_table_len(), 1);

    executor.withhold_process_cleanup_proof_for_test();
    let started = Instant::now();
    let first = executor.shutdown();
    let elapsed = started.elapsed();
    assert!(
        !first.is_clean(),
        "a withheld proof must be a typed non-clean outcome: {first:?}"
    );
    assert!(
        elapsed < Duration::from_secs(2),
        "the teardown must stay inside its configured cleanup budget: {elapsed:?}"
    );
    assert_eq!(
        executor.cleanup_outcome(),
        Some(first),
        "the exact typed outcome must be observable after shutdown"
    );
    assert_eq!(
        executor.process_table_len(),
        1,
        "an unproven teardown must retain ownership"
    );

    executor.allow_process_cleanup_proof_for_test();
    let second = executor.shutdown();
    assert_eq!(
        second,
        ProcessCleanupProof::Clean,
        "a later shutdown must retry the retained record"
    );
    assert_eq!(executor.process_table_len(), 0);
    assert_eq!(executor.cleanup_outcome(), Some(ProcessCleanupProof::Clean));
}

#[test]
fn executor_teardown_lock_wait_is_inside_the_absolute_budget() {
    let fixture = Fixture::new("p4-lock");
    let executor = Arc::new(
        McpToolExecutor::new(
            McpToolExecutorConfig::new(&fixture.root)
                .with_process_cleanup_timeout(Duration::from_millis(150)),
        )
        .expect("executor"),
    );
    let background = executor
        .execute_tool(
            Some("p4-lock-background"),
            "terminal",
            &json!({"argv": ["/bin/sleep", "30"], "background": true}),
        )
        .expect("background dispatch");
    assert!(background.ok, "background receipt: {background:?}");

    // Hold the real teardown mutex and measure a concurrent shutdown: the lock
    // wait is part of the same absolute budget, not extra time on top of it.
    let guard = executor.hold_teardown_for_test();
    let worker = {
        let executor = Arc::clone(&executor);
        std::thread::spawn(move || {
            let started = Instant::now();
            let proof = executor.shutdown();
            (started.elapsed(), proof)
        })
    };
    std::thread::sleep(Duration::from_millis(400));
    drop(guard);
    let (elapsed, proof) = worker.join().expect("shutdown thread");
    assert!(
        elapsed < Duration::from_millis(300),
        "the teardown lock wait escaped the cleanup budget: {elapsed:?}"
    );
    assert!(
        !proof.is_clean(),
        "a shutdown that could not acquire the teardown lock must stay typed: {proof:?}"
    );
    executor.allow_process_cleanup_proof_for_test();
    let _ = executor.shutdown();
}

#[test]
fn shutdown_installs_one_cutoff_and_the_foreground_writer_joins_against_it() {
    let fixture = Fixture::new("p4-foreground-stdin-cutoff");
    let cancel = Arc::new(AtomicBool::new(false));
    let (lifecycle, owner) = lifecycle_with_call_cancel(&fixture.root, Arc::clone(&cancel));
    let processes = Arc::new(
        ProcessCapability::new_with_table_limits(
            lifecycle.clone(),
            owner.clone(),
            ProcessLimits {
                stdin_limit: 1024 * 1024,
                ..ProcessLimits::default()
            },
            ProcessTableLimits::new(1, 1, Duration::from_millis(600)).expect("table limits"),
        )
        .expect("processes"),
    );
    let token = prepare_token(
        &lifecycle,
        &owner,
        "p4-foreground-stdin",
        CapabilityRisk::Execute,
    );
    let spawned = processes
        .spawn(
            &token,
            &[
                "/bin/sh".to_string(),
                "-c".to_string(),
                "sleep 30".to_string(),
            ],
            "",
            &[],
            ProcessLimits {
                timeout_ms: 10_000,
                stdin_limit: 1024 * 1024,
                close_after_initial: false,
                ..ProcessLimits::default()
            },
        )
        .expect("background spawn");
    let writer = {
        let processes = Arc::clone(&processes);
        let token = token.clone();
        let handle = spawned.handle.clone();
        std::thread::spawn(move || {
            processes.write_stdin(&token, &handle, &vec![b's'; 512 * 1024], Some(30_000))
        })
    };
    wait_until(
        "the foreground stdin worker stalls on the child pipe",
        || processes.active_stdin_workers() >= 1,
    );

    // The supported 600 ms grace is above every former local 200 ms floor.
    let cutoff = Instant::now() + Duration::from_millis(600);
    processes.begin_shutdown_for_test(cutoff);
    assert_eq!(
        processes.cleanup_cutoff_for_test(),
        Some(cutoff),
        "the first declared grace must be the one stored cutoff"
    );
    cancel.store(true, Ordering::SeqCst);
    let started = Instant::now();
    let result = writer.join().expect("foreground writer thread");
    let elapsed = started.elapsed();
    assert_eq!(
        result
            .expect_err("cancellation must interrupt the writer")
            .code(),
        "cancelled"
    );
    assert!(
        elapsed < Duration::from_millis(400),
        "the foreground writer did not join inside the single stored cutoff: {elapsed:?}"
    );
    assert_eq!(
        processes.active_stdin_workers(),
        0,
        "the foreground writer must really be joined, not merely abandoned"
    );
    let observed = processes
        .stdin_close_cutoff_for_test(&spawned.handle)
        .expect("the foreground writer must record the cutoff it closed against");
    assert_eq!(
        observed, cutoff,
        "the foreground writer must close against the stored cutoff, never a 200 ms floor"
    );

    processes.cancel_all();
    let _ = processes.shutdown_all();
}

#[test]
fn shutdown_installs_one_cutoff_before_the_teardown_lock_and_the_stdin_writer_observes_it() {
    let fixture = Fixture::new("p4-stdin-cutoff");
    let executor = Arc::new(
        McpToolExecutor::new(
            McpToolExecutorConfig::new(&fixture.root)
                .with_max_output_bytes(512)
                .with_process_cleanup_timeout(Duration::from_millis(600)),
        )
        .expect("executor"),
    );
    let background = executor
        .execute_tool(
            Some("p4-stdin-background"),
            "terminal",
            &json!({
                "argv": ["/bin/sh", "-c", "sleep 30"],
                "background": true,
                "stdin": "s".repeat(512 * 1024)
            }),
        )
        .expect("background dispatch");
    assert!(background.ok, "background receipt: {background:?}");
    let stdin_handle = background.data["process_id"]
        .as_str()
        .expect("background process handle")
        .to_string();
    wait_until("a real stdin writer is stalled on the child pipe", || {
        executor.pending_initial_stdin_writers_for_test() >= 1
    });

    let guard = executor.hold_teardown_for_test();
    let shutdown = {
        let executor = Arc::clone(&executor);
        std::thread::spawn(move || {
            let started = Instant::now();
            let proof = executor.shutdown();
            (started.elapsed(), proof)
        })
    };
    wait_until("the absolute teardown cutoff is fixed", || {
        executor.executor_cleanup_cutoff_for_test().is_some()
    });
    let core_cutoff = executor
        .executor_cleanup_cutoff_for_test()
        .expect("core cutoff");
    assert_eq!(
        executor.process_cleanup_cutoff_for_test(),
        Some(core_cutoff),
        "the process table and every retained participant must receive the cutoff before the teardown lock"
    );
    drop(guard);
    let (elapsed, _proof) = shutdown.join().expect("shutdown thread");
    assert!(
        elapsed < Duration::from_millis(900),
        "the stalled stdin writer escaped the absolute shutdown budget: {elapsed:?}"
    );
    let worker_cutoff = executor
        .stdin_worker_cutoff_for_test(&stdin_handle)
        .expect("the interrupted stdin worker must record its close cutoff");
    assert_eq!(
        worker_cutoff, core_cutoff,
        "the interrupted stdin worker must close against the stored absolute cutoff"
    );

    let started = Instant::now();
    drop(executor);
    assert!(
        started.elapsed() < Duration::from_millis(500),
        "the destructor restarted an ordinary grace instead of reusing the installed cutoff"
    );
}

#[test]
fn spawn_converted_during_closing_uses_the_absolute_shutdown_cutoff() {
    let fixture = Fixture::new("p4-convert-cutoff");
    let cancel = Arc::new(AtomicBool::new(false));
    let (lifecycle, owner) = lifecycle_with_call_cancel(&fixture.root, Arc::clone(&cancel));
    let processes = Arc::new(
        ProcessCapability::new_with_table_limits(
            lifecycle.clone(),
            owner.clone(),
            ProcessLimits::default(),
            ProcessTableLimits::new(1, 1, Duration::from_millis(600)).expect("table limits"),
        )
        .expect("processes"),
    );
    processes.stall_tree_cleanup_for_test();
    let spawn_gate = Arc::new(SeamGate::default());
    processes.set_after_os_spawn_hook({
        let gate = Arc::clone(&spawn_gate);
        Arc::new(move || gate.block())
    });
    let conversion_gate = Arc::new(SeamGate::default());
    processes.set_after_closing_conversion_hook({
        let gate = Arc::clone(&conversion_gate);
        Arc::new(move || gate.block())
    });
    let token = prepare_token(
        &lifecycle,
        &owner,
        "p4-convert-cutoff",
        CapabilityRisk::Execute,
    );
    let spawner = {
        let processes = Arc::clone(&processes);
        let token = token.clone();
        std::thread::spawn(move || {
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
        })
    };
    spawn_gate.wait_started();
    let shutdown = {
        let processes = Arc::clone(&processes);
        std::thread::spawn(move || {
            processes.shutdown_all_within(Instant::now() + Duration::from_millis(150))
        })
    };
    std::thread::sleep(Duration::from_millis(100));
    spawn_gate.release();
    conversion_gate.wait_started();
    let released_at = Instant::now();
    conversion_gate.release();
    let spawner = spawner.join().expect("spawn thread");
    let conversion_elapsed = released_at.elapsed();
    assert!(
        conversion_elapsed < Duration::from_millis(350),
        "the child converted during closing started a fresh table grace instead of the absolute cutoff: {conversion_elapsed:?}"
    );
    assert_eq!(
        spawner
            .expect_err("closing must refuse the converted spawn")
            .code(),
        "capability_unavailable"
    );
    let _ = shutdown.join().expect("shutdown thread");
}

#[test]
fn round5_shutdown_reuses_the_stored_cutoff_for_the_interrupted_stdin_worker() {
    let fixture = Fixture::new("r5-stdin-cutoff");
    let cancel = Arc::new(AtomicBool::new(false));
    let (lifecycle, owner) = lifecycle_with_call_cancel(&fixture.root, Arc::clone(&cancel));
    let processes = Arc::new(
        ProcessCapability::new_with_table_limits(
            lifecycle.clone(),
            owner.clone(),
            ProcessLimits {
                stdin_limit: 1024 * 1024,
                ..ProcessLimits::default()
            },
            ProcessTableLimits::new(1, 1, Duration::from_millis(600)).expect("table limits"),
        )
        .expect("processes"),
    );
    let token = prepare_token(
        &lifecycle,
        &owner,
        "r5-stdin-cutoff",
        CapabilityRisk::Execute,
    );
    let spawned = processes
        .spawn_with(
            &token,
            &[
                "/bin/sh".to_string(),
                "-c".to_string(),
                "sleep 30".to_string(),
            ],
            "",
            &[],
            ProcessLimits {
                timeout_ms: 10_000,
                stdin_limit: 1024 * 1024,
                close_after_initial: false,
                ..ProcessLimits::default()
            },
            Some(&vec![b's'; 512 * 1024]),
        )
        .expect("background spawn");
    wait_until("the stdin writer stalls on the child pipe", || {
        processes.pending_initial_stdin_writers_for_test() >= 1
    });

    // Keep the record retained after the first bounded pass so the retry can
    // prove it reused the stored cutoff rather than the later argument.
    processes.withhold_cleanup_proof_for_test();
    let stored = Instant::now() + Duration::from_millis(600);
    let shutdown = {
        let processes = Arc::clone(&processes);
        std::thread::spawn(move || processes.shutdown_all_within(stored))
    };
    // Read the observation while the handle is still retained, before the
    // teardown can retire it.
    wait_until(
        "the first teardown observes the stdin worker cutoff",
        || {
            processes
                .stdin_close_cutoff_for_test(&spawned.handle)
                .is_some()
        },
    );
    let first_observation = processes
        .stdin_close_cutoff_for_test(&spawned.handle)
        .expect("the first teardown must observe the stdin worker cutoff");
    assert_eq!(
        first_observation, stored,
        "the first teardown must hand its absolute cutoff to the stdin worker"
    );
    let _ = shutdown.join().expect("shutdown thread");
    assert_eq!(
        processes.table_len(),
        1,
        "a withheld proof must retain the record for the retry"
    );

    // A later teardown argument must not replace the already stored cutoff.
    let later = stored + Duration::from_millis(800);
    let _ = processes.shutdown_all_within(later);
    let interrupted = processes
        .stdin_close_cutoff_for_test(&spawned.handle)
        .expect("the interrupted stdin worker cutoff");
    assert_eq!(
        interrupted, stored,
        "the later teardown must reuse the stored absolute cutoff, not its argument"
    );
    processes.allow_cleanup_proof_for_test();
    let _ = processes.shutdown_all_within(later);
}

#[test]
fn executor_drop_reuses_the_first_absolute_cutoff() {
    let fixture = Fixture::new("p4-drop-cutoff");
    let executor = McpToolExecutor::new(
        McpToolExecutorConfig::new(&fixture.root)
            .with_process_cleanup_timeout(Duration::from_millis(150)),
    )
    .expect("executor");
    let background = executor
        .execute_tool(
            Some("p4-drop-background"),
            "terminal",
            &json!({"argv": ["/bin/sleep", "30"], "background": true}),
        )
        .expect("background dispatch");
    assert!(background.ok, "background receipt: {background:?}");
    executor.withhold_process_cleanup_proof_for_test();
    let first = executor.shutdown();
    assert!(!first.is_clean(), "withheld proof: {first:?}");
    let started = Instant::now();
    drop(executor);
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_millis(120),
        "the destructor started a fresh cleanup budget instead of reusing the absolute cutoff: {elapsed:?}"
    );
}

#[test]
fn bounded_destructor_never_restarts_the_stored_cleanup_budget() {
    let fixture = Fixture::new("p4-destructor");
    let cancel = Arc::new(AtomicBool::new(false));
    let (lifecycle, owner) = lifecycle_with_call_cancel(&fixture.root, Arc::clone(&cancel));
    let processes = rustscript_agent::capabilities::ProcessCapability::new_with_table_limits(
        lifecycle.clone(),
        owner.clone(),
        rustscript_agent::capabilities::ProcessLimits::default(),
        rustscript_agent::capabilities::ProcessTableLimits::new(1, 1, Duration::from_millis(200))
            .expect("table limits"),
    )
    .expect("processes");
    processes.stall_tree_cleanup_for_test();
    let token = prepare_token(&lifecycle, &owner, "p4-destructor", CapabilityRisk::Execute);
    let spawned = processes
        .spawn(
            &token,
            &["/bin/sleep".to_string(), "30".to_string()],
            "",
            &[],
            rustscript_agent::capabilities::ProcessLimits {
                timeout_ms: 5_000,
                close_after_initial: false,
                ..rustscript_agent::capabilities::ProcessLimits::default()
            },
        )
        .expect("spawn");
    let cutoff = Instant::now() + Duration::from_millis(150);
    let started = Instant::now();
    let proof = processes.shutdown_all_within(cutoff);
    let elapsed = started.elapsed();
    assert!(
        matches!(proof, ProcessCleanupProof::TimedOut { retained } if retained >= 1),
        "the withheld tree proof must be a retained timeout: {proof:?}"
    );
    assert!(
        elapsed >= Duration::from_millis(140) && elapsed < Duration::from_secs(1),
        "the teardown must stop at its cutoff: {elapsed:?}"
    );

    let started = Instant::now();
    // The uncommitted call's token owns a process reaper, so the retained
    // handle is released when the lifecycle itself drops. Both drops still
    // belong to the same absolute cutoff.
    drop(processes);
    drop(lifecycle);
    drop(owner);
    let drop_elapsed = started.elapsed();
    assert!(
        drop_elapsed < Duration::from_millis(500),
        "the destructor restarted a fresh cleanup budget: {drop_elapsed:?}"
    );
    // The destructor keeps an unproven tree under its exit-sweep record and
    // hands it to the bounded reclaimer. Reclamation is asynchronous, so the
    // final disappearance is asserted within a bounded grace rather than at
    // the drop instant.
    let gone_deadline = Instant::now() + Duration::from_secs(5);
    while std::path::Path::new(&format!("/proc/{}", spawned.pid)).exists() {
        assert!(
            Instant::now() < gone_deadline,
            "the killed child must be reclaimed by the destructor path: pid={}",
            spawned.pid
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn bounded_shutdown_does_not_block_on_an_in_progress_ordinary_drain_join() {
    let fixture = Fixture::new("p4-join");
    let cancel = Arc::new(AtomicBool::new(false));
    let (lifecycle, owner) = lifecycle_with_call_cancel(&fixture.root, Arc::clone(&cancel));
    let processes = Arc::new(
        rustscript_agent::capabilities::ProcessCapability::new_with_table_limits(
            lifecycle.clone(),
            owner.clone(),
            rustscript_agent::capabilities::ProcessLimits::default(),
            rustscript_agent::capabilities::ProcessTableLimits::new(
                1,
                1,
                Duration::from_millis(200),
            )
            .expect("table limits"),
        )
        .expect("processes"),
    );
    let gate = Arc::new(SeamGate::default());
    processes.set_drain_join_observer_for_test({
        let gate = Arc::clone(&gate);
        Arc::new(move || gate.block())
    });
    let token = prepare_token(&lifecycle, &owner, "p4-join", CapabilityRisk::Execute);
    let spawned = processes
        .spawn(
            &token,
            &["/bin/sleep".to_string(), "30".to_string()],
            "",
            &[],
            rustscript_agent::capabilities::ProcessLimits {
                timeout_ms: 5_000,
                close_after_initial: false,
                ..rustscript_agent::capabilities::ProcessLimits::default()
            },
        )
        .expect("spawn");
    let killer = {
        let processes = Arc::clone(&processes);
        let token = token.clone();
        let handle = spawned.handle.clone();
        std::thread::spawn(move || {
            let _ = processes.kill(&token, &handle);
        })
    };
    gate.wait_started();

    let started = Instant::now();
    let proof = processes.shutdown_all_within(Instant::now() + Duration::from_millis(150));
    let elapsed = started.elapsed();
    assert!(
        !proof.is_clean(),
        "a bounded teardown cannot inherit another owner's pending join: {proof:?}"
    );
    assert!(
        elapsed < Duration::from_millis(700),
        "the bounded teardown waited for the ordinary join: {elapsed:?}"
    );

    gate.release();
    killer.join().expect("killer thread");
    let retry = processes.shutdown_all_within(Instant::now() + Duration::from_secs(2));
    assert_eq!(
        retry,
        ProcessCleanupProof::Clean,
        "the completed ordinary join must support a later clean proof"
    );
}

#[test]
fn minimum_cap_foreground_deadline_keeps_the_error_and_artifact_identity() {
    let fixture = Fixture::new("p5-cap");
    let executor =
        McpToolExecutor::new(McpToolExecutorConfig::new(&fixture.root).with_max_output_bytes(512))
            .expect("minimum safe cap constructs");
    let stdout = "x".repeat(256);
    let script = format!("printf '{stdout}'; exec sleep 30");
    let result = executor
        .execute_tool(
            Some("p5-deadline"),
            "terminal",
            &json!({"argv": ["/bin/sh", "-c", script], "timeout_ms": 250}),
        )
        .expect("terminal dispatch");
    assert!(
        !result.ok,
        "the foreground timeout must stay a typed failure: {result:?}"
    );
    let code = result
        .error
        .as_ref()
        .map(|error| error.code.as_str())
        .unwrap_or("");
    assert_eq!(
        code, "deadline_elapsed",
        "the canonical deadline semantics must survive the minimum cap: {result:?}"
    );
    assert_eq!(
        result.artifacts.len(),
        1,
        "the canonical artifact reference must survive: {result:?}"
    );
    assert_eq!(
        result.artifacts[0].len(),
        36,
        "the artifact identity must stay canonical: {result:?}"
    );
    assert!(
        result.truncated,
        "the bounded receipt must remain marked truncated: {result:?}"
    );
    let encoded = serde_json::to_vec(&result).expect("serialize canonical receipt");
    assert!(
        encoded.len() <= 512,
        "the canonical receipt must fit the configured minimum ({} bytes): {result:?}",
        encoded.len()
    );
    assert_eq!(
        executor.committed_token_count(),
        1,
        "the bounded deadline receipt must commit exactly once"
    );
    let outcome = executor.shutdown();
    assert!(
        outcome.is_clean() || matches!(outcome, ProcessCleanupProof::TimedOut { retained: 1 }),
        "the adapter cleanup must stay typed: {outcome:?}"
    );
}

#[test]
fn round5_per_call_deadline_commits_the_exact_returned_snapshot() {
    let fixture = Fixture::new("r5-snapshot");
    let executor = Arc::new(
        McpToolExecutor::new(
            McpToolExecutorConfig::new(&fixture.root)
                .with_max_output_bytes(512)
                .with_call_timeout(Duration::from_secs(2))
                .with_epoch_check_interval_for_test(1),
        )
        .expect("executor"),
    );
    // Hold the worker after the OS spawn record has crossed the publication
    // fence. The per-call VM deadline elapses while it is held, so the VM stops
    // after the effect published but before the guest can commit.
    let gate = Arc::new(SeamGate::default());
    executor.processes_for_test().set_after_os_spawn_hook({
        let gate = Arc::clone(&gate);
        Arc::new(move || gate.block())
    });
    let worker = {
        let executor = Arc::clone(&executor);
        std::thread::spawn(move || {
            executor.execute_tool(
                Some("r5-snapshot"),
                "terminal",
                &json!({"argv": ["/bin/sh", "-c", "sleep 5"]}),
            )
        })
    };
    gate.wait_started();
    std::thread::sleep(Duration::from_millis(2300));
    gate.release();

    let result = worker.join().expect("worker").expect("receipt");
    assert_eq!(
        result.error.as_ref().map(|error| error.code.as_str()),
        Some("deadline_elapsed"),
        "the per-call deadline must remain the returned outcome: {result:?}"
    );
    assert_eq!(
        result.data["effect"],
        json!("process_spawn"),
        "the returned result must be the typed ledger snapshot: {result:?}"
    );
    assert!(
        result.data["process_state"].is_string(),
        "the returned snapshot must carry the observed process state: {result:?}"
    );
    let committed = executor
        .durable_committed_receipt_for_test("r5-snapshot")
        .expect("the guard must commit the caller's snapshot");
    assert_eq!(
        serde_json::to_value(&result).expect("serialize returned result"),
        serde_json::to_value(&committed).expect("serialize committed snapshot"),
        "settlement must commit the exact snapshot the executor returned"
    );
    assert_eq!(
        committed.error.as_ref().map(|error| error.code.as_str()),
        Some("deadline_elapsed"),
        "the durable snapshot must not be recomputed to a success: {committed:?}"
    );
    assert_eq!(executor.open_token_count(), 0);
    assert_eq!(executor.committed_token_count(), 1);
    executor.shutdown();
}

#[test]
fn round5_published_token_checks_admission_at_the_effect_boundary() {
    let fixture = Fixture::new("r5-boundary");
    let cancel = Arc::new(AtomicBool::new(false));
    let owner = CapabilityOwner::new("sol-lifecycle", "session", "run").expect("owner");
    let lifecycle = CapabilityLifecycle::builder()
        .owner(owner.clone())
        .registry_identity("registry")
        .workspace(&fixture.root)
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
        .cancellation(Arc::new(FlagCancelled(Arc::clone(&cancel))) as Arc<dyn CancellationFlag>)
        .call_cancellation(Arc::new(ManualCall(Arc::new(AtomicBool::new(false))))
            as Arc<dyn CallCancellationSource>)
        .build()
        .expect("lifecycle");
    let filesystem = FilesystemCapability::new(
        lifecycle.clone(),
        owner.clone(),
        FilesystemLimits::default(),
    )
    .expect("filesystem");
    let token = prepare_token(&lifecycle, &owner, "r5-boundary", CapabilityRisk::Write);

    // The first effect publishes its own fence. A later effect must still pass
    // the admission checks at its own effect boundary, even though the token
    // has already published once.
    filesystem
        .write_atomic(&token, "r5-first.txt", "*", b"first\n")
        .expect("first published write");
    let gate = Arc::new(SeamGate::default());
    filesystem.inject_during_staging({
        let gate = Arc::clone(&gate);
        Arc::new(move || gate.block())
    });
    let second = {
        let filesystem = filesystem.clone();
        let token = token.clone();
        std::thread::spawn(move || {
            filesystem.write_atomic(&token, "r5-second.txt", "*", b"second\n")
        })
    };
    gate.wait_started();
    cancel.store(true, Ordering::SeqCst);
    gate.release();

    let error = second
        .join()
        .expect("second worker")
        .expect_err("a later effect must observe the run cancellation at its boundary");
    assert_eq!(
        error.code(),
        "cancelled",
        "the effect boundary must refuse the later write: {error:?}"
    );
    assert!(
        !fixture.root.join("r5-second.txt").exists(),
        "a refused later effect must not replace the destination"
    );
}

#[test]
fn settlement_commit_refuses_a_receipt_superseded_by_a_later_publisher() {
    let fixture = Fixture::new("r8-settle-race");
    let cancel = Arc::new(AtomicBool::new(false));
    let (lifecycle, owner) = lifecycle_with_call_cancel(&fixture.root, cancel);
    let artifacts =
        ArtifactCapability::new(lifecycle.clone(), owner.clone(), ArtifactLimits::default())
            .expect("artifacts");
    let token = prepare_token(&lifecycle, &owner, "r8-settle-race", CapabilityRisk::Write);
    lifecycle
        .enter_publication(&token)
        .expect("first publication")
        .published_effect(
            rustscript_agent::capabilities::NativeEffectRecord::artifact_store(
                rustscript_agent::capabilities::NativeArtifactIdentity {
                    id: "first-artifact".to_string(),
                    len: 4,
                    hash: "hash".to_string(),
                },
            ),
        );
    // The caller captured this receipt and its ledger versions before the
    // later publisher was admitted; the decision must refuse it as stale.
    let prepared = lifecycle.bind_caller_receipt(
        "r8-settle-race",
        serde_json::from_value(typed_success_receipt()).expect("typed receipt"),
    );
    let gate = Arc::new(SeamGate::default());
    lifecycle.inject_settle_snapshot_observer_for_test({
        let gate = Arc::clone(&gate);
        Arc::new(move || gate.block())
    });
    let (tx, rx) = std::sync::mpsc::channel();
    let settler = {
        let lifecycle = lifecycle.clone();
        let prepared = prepared.clone();
        std::thread::spawn(move || {
            let _ = tx.send(lifecycle.settle_call_with_call_receipt("r8-settle-race", &prepared));
        })
    };
    gate.wait_started();
    // The settlement already took its snapshot and released the fence. A
    // later effect of the same call is admitted and records itself before the
    // snapshot receipt reaches the final commit.
    artifacts
        .put_result(&token, b"late-artifact", &json!({}))
        .expect("later publisher must be admitted after the snapshot");
    gate.release();
    let settlement = rx
        .recv_timeout(Duration::from_secs(5))
        .expect("settlement must finish bounded")
        .expect("settlement");
    assert_eq!(
        settlement.committed, 0,
        "a receipt predating a later effect must not commit: {settlement:?}"
    );
    assert!(
        settlement.retained >= 1,
        "the superseded token must stay open for a retry: {settlement:?}"
    );
    assert_eq!(lifecycle.committed_token_count(), 0);
    assert_eq!(lifecycle.open_token_count(), 1);
    settler.join().expect("settler");

    // Once the later effect is part of the ledger, the owner's retry settles
    // the call exactly once.
    let retried = lifecycle
        .settle_call_with_receipt("r8-settle-race", Some(&success_receipt()))
        .expect("retry settlement");
    assert_eq!(retried.committed, 1);
    assert_eq!(lifecycle.open_token_count(), 0);
}

#[test]
fn settlement_receipt_is_bound_to_the_ledger_version_it_sampled() {
    let fixture = Fixture::new("r8-settle-version");
    let cancel = Arc::new(AtomicBool::new(false));
    let (lifecycle, owner) = lifecycle_with_call_cancel(&fixture.root, cancel);
    let token = prepare_token(
        &lifecycle,
        &owner,
        "r8-settle-version",
        CapabilityRisk::Write,
    );
    lifecycle
        .enter_publication(&token)
        .expect("first publication")
        .published_effect(
            rustscript_agent::capabilities::NativeEffectRecord::artifact_store(
                rustscript_agent::capabilities::NativeArtifactIdentity {
                    id: "version-artifact".to_string(),
                    len: 4,
                    hash: "hash".to_string(),
                },
            ),
        );
    let prepared = lifecycle.bind_caller_receipt(
        "r8-settle-version",
        serde_json::from_value(typed_success_receipt()).expect("typed receipt"),
    );
    let gate = Arc::new(SeamGate::default());
    lifecycle.inject_settle_snapshot_observer_for_test({
        let gate = Arc::clone(&gate);
        Arc::new(move || gate.block())
    });
    let (tx, rx) = std::sync::mpsc::channel();
    let settler = {
        let lifecycle = lifecycle.clone();
        let prepared = prepared.clone();
        std::thread::spawn(move || {
            let _ =
                tx.send(lifecycle.settle_call_with_call_receipt("r8-settle-version", &prepared));
        })
    };
    gate.wait_started();
    // A later publisher is admitted and retires without recording an effect.
    // The pending count is back to zero and the effect list is unchanged, so
    // only the ledger version proves the receipt's snapshot is stale.
    let later = lifecycle
        .enter_publication(&token)
        .expect("later admission after the snapshot");
    drop(later);
    gate.release();
    let settlement = rx
        .recv_timeout(Duration::from_secs(5))
        .expect("settlement must finish bounded")
        .expect("settlement");
    assert_eq!(
        settlement.committed, 0,
        "a receipt from an older ledger version must not commit: {settlement:?}"
    );
    assert!(
        settlement.retained >= 1,
        "the stale token must stay open for a retry: {settlement:?}"
    );
    assert_eq!(lifecycle.open_token_count(), 1);
    settler.join().expect("settler");

    let retried = lifecycle
        .settle_call_with_receipt("r8-settle-version", Some(&success_receipt()))
        .expect("retry settlement");
    assert_eq!(retried.committed, 1);
    assert_eq!(lifecycle.open_token_count(), 0);
}

#[test]
fn settlement_closure_is_atomic_with_admission() {
    let fixture = Fixture::new("r8-settle-atomic");
    let cancel = Arc::new(AtomicBool::new(false));
    let (lifecycle, owner) = lifecycle_with_call_cancel(&fixture.root, cancel);
    let token = prepare_token(
        &lifecycle,
        &owner,
        "r8-settle-atomic",
        CapabilityRisk::Write,
    );
    lifecycle
        .enter_publication(&token)
        .expect("first publication")
        .published_effect(
            rustscript_agent::capabilities::NativeEffectRecord::artifact_store(
                rustscript_agent::capabilities::NativeArtifactIdentity {
                    id: "atomic-artifact".to_string(),
                    len: 4,
                    hash: "hash".to_string(),
                },
            ),
        );
    // A later publisher copies the fence, passes its first admission check and
    // parks before re-locking the fence.
    let admission_gate = Arc::new(SeamGate::default());
    lifecycle.inject_admission_recheck_observer_for_test({
        let gate = Arc::clone(&admission_gate);
        Arc::new(move || gate.block())
    });
    let (tx_admission, rx_admission) = std::sync::mpsc::channel();
    let admission = {
        let lifecycle = lifecycle.clone();
        let token = token.clone();
        std::thread::spawn(move || {
            let _ = tx_admission.send(lifecycle.enter_publication(&token));
        })
    };
    admission_gate.wait_started();
    // The settlement validates its snapshot and parks while holding the fence.
    let commit_gate = Arc::new(SeamGate::default());
    lifecycle.inject_settle_commit_observer_for_test({
        let gate = Arc::clone(&commit_gate);
        Arc::new(move || gate.block())
    });
    let (tx_settlement, rx_settlement) = std::sync::mpsc::channel();
    let settler = {
        let lifecycle = lifecycle.clone();
        std::thread::spawn(move || {
            let _ = tx_settlement.send(
                lifecycle.settle_call_with_receipt("r8-settle-atomic", Some(&success_receipt())),
            );
        })
    };
    commit_gate.wait_started();
    admission_gate.release();
    // Give the copied-fence publisher time to reach the fence the settlement
    // still holds.
    std::thread::sleep(Duration::from_millis(50));
    commit_gate.release();
    let settlement = rx_settlement
        .recv_timeout(Duration::from_secs(5))
        .expect("settlement must finish bounded")
        .expect("settlement");
    let admission_result = rx_admission
        .recv_timeout(Duration::from_secs(5))
        .expect("admission must finish bounded");
    assert!(
        matches!(admission_result, Err(LifecycleError::Interrupted)),
        "admission must be refused by the closed fence, not race the receipt commit"
    );
    assert_eq!(
        settlement.committed, 1,
        "the settled receipt must commit exactly once: {settlement:?}"
    );
    assert_eq!(lifecycle.open_token_count(), 0);
    admission.join().expect("admission");
    settler.join().expect("settler");
}

#[test]
fn unpublished_settlement_never_lets_a_publisher_lose_its_token() {
    let fixture = Fixture::new("r10-unpublished-gap");
    let cancel = Arc::new(AtomicBool::new(false));
    let (lifecycle, owner) = lifecycle_with_call_cancel(&fixture.root, cancel);
    let token = prepare_token(
        &lifecycle,
        &owner,
        "r10-unpublished-gap",
        CapabilityRisk::Write,
    );
    // A publisher copies the fence and parks before locking it.
    let copy_gate = Arc::new(SeamGate::default());
    lifecycle.inject_publisher_copy_observer_for_test({
        let gate = Arc::clone(&copy_gate);
        Arc::new(move || gate.block())
    });
    // Settlement parks at its unpublished decision. The fix keeps the fence
    // held here, so the publisher cannot enter while the token closes.
    let settle_gate = Arc::new(SeamGate::default());
    lifecycle.inject_settle_unpublished_observer_for_test({
        let gate = Arc::clone(&settle_gate);
        Arc::new(move || gate.block())
    });
    let (tx_admission, rx_admission) = std::sync::mpsc::channel();
    let publisher = {
        let lifecycle = lifecycle.clone();
        let token = token.clone();
        std::thread::spawn(move || {
            let _ = tx_admission.send(lifecycle.enter_publication(&token));
        })
    };
    copy_gate.wait_started();
    let (tx_settlement, rx_settlement) = std::sync::mpsc::channel();
    let settler = {
        let lifecycle = lifecycle.clone();
        std::thread::spawn(move || {
            let _ =
                tx_settlement.send(lifecycle.settle_call_with_receipt("r10-unpublished-gap", None));
        })
    };
    settle_gate.wait_started();
    copy_gate.release();
    // Give the publisher the chance to take the fence the settlement is
    // holding. With the fence held continuously it blocks here.
    std::thread::sleep(Duration::from_millis(50));
    settle_gate.release();
    let settlement = rx_settlement
        .recv_timeout(Duration::from_secs(5))
        .expect("settlement must finish bounded")
        .expect("settlement");
    let admission_result = rx_admission
        .recv_timeout(Duration::from_secs(5))
        .expect("admission must finish bounded");
    match admission_result {
        Ok(permit) => {
            drop(permit);
            assert_eq!(
                settlement.interrupted, 0,
                "a publisher that entered the fence must keep its token, not lose it to interruption: {settlement:?}"
            );
        }
        Err(LifecycleError::Interrupted) => {
            assert_eq!(
                settlement.interrupted, 1,
                "the settlement owns the unpublished decision: {settlement:?}"
            );
            assert_eq!(lifecycle.open_token_count(), 0);
        }
        Err(other) => panic!("unexpected admission error: {other:?}"),
    }
    publisher.join().expect("publisher");
    settler.join().expect("settler");
}

#[test]
fn admission_rechecks_generation_after_a_cleared_recovery_claim() {
    let fixture = Fixture::new("r8-admission-recheck");
    let owner = CapabilityOwner::new("sol-lifecycle", "session", "admission").expect("owner");
    let cancel = Arc::new(AtomicBool::new(false));
    let lifecycle = CapabilityLifecycle::builder()
        .owner(owner.clone())
        .registry_identity("registry")
        .workspace(&fixture.root)
        .limits(LifecycleLimits {
            max_tool_calls: 8,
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
    let token = prepare_token(&lifecycle, &owner, "r8-admission", CapabilityRisk::Write);
    lifecycle
        .enter_publication(&token)
        .expect("first publication")
        .published_effect(
            rustscript_agent::capabilities::NativeEffectRecord::artifact_store(
                rustscript_agent::capabilities::NativeArtifactIdentity {
                    id: "admission-artifact".to_string(),
                    len: 4,
                    hash: "hash".to_string(),
                },
            ),
        );
    let gate = Arc::new(SeamGate::default());
    lifecycle.inject_admission_recheck_observer_for_test({
        let gate = Arc::clone(&gate);
        Arc::new(move || gate.block())
    });
    // Recovery is parked after it cleared its per-call claim but before it
    // advanced the generation: exactly the window the generation-only
    // revalidation could not cover.
    let recovery_gate = Arc::new(SeamGate::default());
    lifecycle.inject_recovery_pre_generation_observer_for_test({
        let gate = Arc::clone(&recovery_gate);
        Arc::new(move || gate.block())
    });
    let (tx, rx) = std::sync::mpsc::channel();
    let admission = {
        let lifecycle = lifecycle.clone();
        let token = token.clone();
        std::thread::spawn(move || {
            let _ = tx.send(lifecycle.enter_publication(&token));
        })
    };
    gate.wait_started();
    let recovered = {
        let lifecycle = lifecycle.clone();
        std::thread::spawn(move || lifecycle.recover_open_tokens())
    };
    recovery_gate.wait_started();
    // The recovery claim was released by its guard at the end of the call
    // iteration; the token is already interrupted and the generation has not
    // moved yet.
    assert_eq!(lifecycle.interrupted_token_count(), 1);
    gate.release();
    let result = rx
        .recv_timeout(Duration::from_secs(5))
        .expect("admission must finish bounded");
    assert!(
        matches!(result, Err(LifecycleError::Interrupted)),
        "a cleared claim on a settled fence must not resume admission before the generation bump"
    );
    recovery_gate.release();
    let recovered = recovered.join().expect("recovery");
    assert_eq!(
        recovered.expect("recovery"),
        vec!["r8-admission".to_string()]
    );
    admission.join().expect("admission");
    assert_eq!(lifecycle.interrupted_token_count(), 1);
}

#[test]
fn round5_abort_does_not_interrupt_or_retract_a_published_artifact() {
    let fixture = Fixture::new("r5-abort-published");
    let cancel = Arc::new(AtomicBool::new(false));
    let (lifecycle, owner) = lifecycle_with_call_cancel_and_policy(
        &fixture.root,
        Arc::clone(&cancel),
        rustscript_agent::capabilities::PublishedTokenPolicy::RetainForSettlement,
    );
    let artifacts =
        ArtifactCapability::new(lifecycle.clone(), owner.clone(), ArtifactLimits::default())
            .expect("artifacts");
    let token = prepare_token(
        &lifecycle,
        &owner,
        "r5-abort-published",
        CapabilityRisk::Read,
    );
    let published = artifacts
        .put_result(&token, b"published payload\n", &json!({}))
        .expect("publish artifact");

    // The shared guest lease is the abort path. A token that already crossed
    // the publication fence must keep its effect and its right to settle.
    drop(lifecycle.lease(&token).expect("abort lease"));
    assert_eq!(
        lifecycle.interrupted_token_count(),
        0,
        "an abort must not interrupt a published token"
    );
    assert_eq!(
        lifecycle.open_token_count(),
        1,
        "the published token must stay open for settlement"
    );
    assert!(
        artifacts.stored(&published.id).is_some(),
        "the already inserted artifact must not be retracted by abort"
    );
    assert_eq!(artifacts.stored_len(), 1);
    let settlement = lifecycle
        .settle_call_with_receipt("r5-abort-published", Some(&success_receipt()))
        .expect("settle published token");
    assert_eq!(settlement.committed, 1);
    assert_eq!(lifecycle.open_token_count(), 0);
}

struct FlakyInterruptDurable {
    calls: Mutex<Vec<String>>,
    fail_next: AtomicBool,
}

impl FlakyInterruptDurable {
    fn failing_once() -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
            fail_next: AtomicBool::new(true),
        }
    }

    fn calls(&self) -> Vec<String> {
        self.calls
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone()
    }
}

impl DurableToolLifecycle for FlakyInterruptDurable {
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

    fn interrupt(&self, call_id: &str) -> Result<(), LifecycleError> {
        self.calls
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .push(call_id.to_string());
        if self.fail_next.swap(false, Ordering::SeqCst) {
            Err(LifecycleError::ResultCommitFailed(
                "interrupt storage failed".to_string(),
            ))
        } else {
            Ok(())
        }
    }
}

#[test]
fn round5_recovery_retries_after_a_partial_interrupt_failure() {
    let fixture = Fixture::new("r5-recovery-retry");
    let owner = CapabilityOwner::new("sol-lifecycle", "session", "run").expect("owner");
    let durable = Arc::new(FlakyInterruptDurable::failing_once());
    let lifecycle = CapabilityLifecycle::builder()
        .owner(owner.clone())
        .registry_identity("registry")
        .workspace(&fixture.root)
        .limits(LifecycleLimits {
            max_tool_calls: 8,
            max_output_bytes: 8192,
            max_summary_bytes: 256,
        })
        .deadline_ms(SystemClock.now_ms().saturating_add(60_000))
        .clock(Arc::new(SystemClock) as Arc<dyn LifecycleClock>)
        .tokens(Arc::new(UuidIssuer) as Arc<dyn TokenIssuer>)
        .durable(Arc::clone(&durable) as Arc<dyn DurableToolLifecycle>)
        .approval(
            Arc::new(AllowAllApproval) as Arc<dyn rustscript_agent::capabilities::ApprovalGate>
        )
        .cancellation(Arc::new(NeverCancelled) as Arc<dyn CancellationFlag>)
        // Retry-after-interrupt-failure is the MCP retention contract. The
        // managed/default policy transitions before durable I/O and does not
        // retry, exactly as the base `e9da5dc` did.
        .published_token_policy(
            rustscript_agent::capabilities::PublishedTokenPolicy::RetainForSettlement,
        )
        .build()
        .expect("lifecycle");
    let _token = prepare_token(
        &lifecycle,
        &owner,
        "r5-recovery-retry",
        CapabilityRisk::Read,
    );
    let first = lifecycle
        .recover_open_tokens()
        .expect_err("the durable interrupt must fail once");
    assert!(matches!(first, LifecycleError::ResultCommitFailed(_)));
    assert_eq!(
        lifecycle.open_token_count(),
        1,
        "a failed durable interrupt must leave the token open and retryable"
    );
    assert_eq!(lifecycle.interrupted_token_count(), 0);
    assert_eq!(durable.calls(), vec!["r5-recovery-retry".to_string()]);

    let recovered = lifecycle
        .recover_open_tokens()
        .expect("the retry must succeed");
    assert_eq!(recovered, vec!["r5-recovery-retry".to_string()]);
    assert_eq!(lifecycle.open_token_count(), 0);
    assert_eq!(lifecycle.interrupted_token_count(), 1);
    assert_eq!(durable.calls().len(), 2);
}

#[test]
fn default_managed_recovery_transitions_before_durable_interrupt_io() {
    let fixture = Fixture::new("r10-managed-order");
    let owner = CapabilityOwner::new("sol-lifecycle", "session", "managed-order").expect("owner");
    let durable = Arc::new(FlakyInterruptDurable::failing_once());
    let lifecycle = CapabilityLifecycle::builder()
        .owner(owner.clone())
        .registry_identity("registry")
        .workspace(&fixture.root)
        .limits(LifecycleLimits {
            max_tool_calls: 8,
            max_output_bytes: 8192,
            max_summary_bytes: 256,
        })
        .deadline_ms(SystemClock.now_ms().saturating_add(60_000))
        .clock(Arc::new(SystemClock) as Arc<dyn LifecycleClock>)
        .tokens(Arc::new(UuidIssuer) as Arc<dyn TokenIssuer>)
        .durable(Arc::clone(&durable) as Arc<dyn DurableToolLifecycle>)
        .approval(
            Arc::new(AllowAllApproval) as Arc<dyn rustscript_agent::capabilities::ApprovalGate>
        )
        .cancellation(Arc::new(NeverCancelled) as Arc<dyn CancellationFlag>)
        .build()
        .expect("lifecycle");
    let _token = prepare_token(
        &lifecycle,
        &owner,
        "r10-managed-order",
        CapabilityRisk::Read,
    );
    let error = lifecycle
        .recover_open_tokens()
        .expect_err("the durable interrupt must fail once");
    assert!(matches!(error, LifecycleError::ResultCommitFailed(_)));
    assert_eq!(
        lifecycle.open_token_count(),
        0,
        "managed/base recovery transitions the token before the durable write"
    );
    assert_eq!(lifecycle.interrupted_token_count(), 1);
    assert_eq!(durable.calls(), vec!["r10-managed-order".to_string()]);
    let retried = lifecycle
        .recover_open_tokens()
        .expect("no token remains to retry");
    assert!(
        retried.is_empty(),
        "base recovery must not retry {retried:?}"
    );
    assert_eq!(
        durable.calls().len(),
        1,
        "a failed managed interrupt must not be retried by a later close"
    );
}

#[test]
fn published_token_retention_is_enabled_only_by_the_mcp_executor() {
    let fixture = Fixture::new("r6-retention-mode");
    let executor =
        McpToolExecutor::new(McpToolExecutorConfig::new(&fixture.root)).expect("executor");
    assert!(
        executor.retains_published_tokens_for_test(),
        "the standalone MCP executor must retain published tokens"
    );
    let cancel = Arc::new(AtomicBool::new(false));
    let (managed, _) = lifecycle_with_call_cancel(&fixture.root, cancel);
    assert!(
        !managed.retains_published_tokens(),
        "the managed/agent-run lifecycle must keep base abort semantics"
    );
    executor.shutdown();
}

#[test]
fn pending_commit_write_reports_retained_to_a_concurrent_settler() {
    let fixture = Fixture::new("r13-pending-commit");
    let durable = Arc::new(StallingDurable::new());
    let (lifecycle, owner) = lifecycle_with_durable(
        &fixture.root,
        Arc::clone(&durable) as Arc<dyn DurableToolLifecycle>,
        rustscript_agent::capabilities::PublishedTokenPolicy::RetainForSettlement,
    );
    let call_id = "r13-pending-commit";
    let token = prepare_token(&lifecycle, &owner, call_id, CapabilityRisk::Write);
    lifecycle
        .enter_publication(&token)
        .expect("publication")
        .published_effect(NativeEffectRecord::artifact_store(NativeArtifactIdentity {
            id: "r13-commit-effect".to_string(),
            len: 4,
            hash: "hash".to_string(),
        }));
    let gate = Arc::new(SeamGate::default());
    durable.stall_commit(Arc::clone(&gate));
    let settler = {
        let lifecycle = lifecycle.clone();
        std::thread::spawn(move || {
            lifecycle.settle_call_terminal(call_id, CallTerminalRequest::Derived)
        })
    };
    gate.wait_started();
    // The durable write is entered and not yet acknowledged. Publishers are
    // fenced, and a second settler must see retained ownership.
    let blocked = match lifecycle.enter_publication(&token) {
        Ok(_) => panic!("publishers must be fenced while the terminal write is pending"),
        Err(error) => error,
    };
    assert!(
        matches!(blocked, LifecycleError::Interrupted),
        "{blocked:?}"
    );
    let concurrent = lifecycle
        .settle_call_terminal(call_id, CallTerminalRequest::Derived)
        .expect("concurrent settlement");
    assert_eq!(
        concurrent.decision,
        CallTerminalDecision::Retained,
        "a pending durable write is not terminal: {concurrent:?}"
    );
    assert_eq!(
        concurrent.retained, 1,
        "the pending token must still count as retained ownership: {concurrent:?}"
    );
    assert!(
        concurrent.result.is_some(),
        "a retained decision must carry the pending receipt disposition: {concurrent:?}"
    );
    assert_eq!(durable.commit_count(), 1);
    gate.release();
    let first = settler.join().expect("settler").expect("first settlement");
    assert_eq!(first.decision, CallTerminalDecision::Committed);
    assert_eq!(first.committed, 1);
    assert_eq!(durable.commit_count(), 1);
    assert_eq!(lifecycle.open_token_count(), 0);
    assert_eq!(lifecycle.committed_token_count(), 1);
    let after = lifecycle
        .settle_call_terminal(call_id, CallTerminalRequest::Derived)
        .expect("post-acknowledgement settlement");
    assert_eq!(after.decision, CallTerminalDecision::NoOp);
    assert_eq!(after.retained, 0);
}

#[test]
fn pending_interrupt_write_reports_retained_to_a_concurrent_settler() {
    let fixture = Fixture::new("r13-pending-interrupt");
    let durable = Arc::new(StallingDurable::new());
    let (lifecycle, owner) = lifecycle_with_durable(
        &fixture.root,
        Arc::clone(&durable) as Arc<dyn DurableToolLifecycle>,
        rustscript_agent::capabilities::PublishedTokenPolicy::RetainForSettlement,
    );
    let call_id = "r13-pending-interrupt";
    let token = prepare_token(&lifecycle, &owner, call_id, CapabilityRisk::Read);
    let gate = Arc::new(SeamGate::default());
    durable.stall_interrupt(Arc::clone(&gate));
    let settler = {
        let lifecycle = lifecycle.clone();
        std::thread::spawn(move || {
            lifecycle.settle_call_terminal(call_id, CallTerminalRequest::Derived)
        })
    };
    gate.wait_started();
    let blocked = match lifecycle.enter_publication(&token) {
        Ok(_) => panic!("publishers must be fenced while the terminal write is pending"),
        Err(error) => error,
    };
    assert!(
        matches!(blocked, LifecycleError::Interrupted),
        "{blocked:?}"
    );
    let concurrent = lifecycle
        .settle_call_terminal(call_id, CallTerminalRequest::Derived)
        .expect("concurrent settlement");
    assert_eq!(
        concurrent.decision,
        CallTerminalDecision::Retained,
        "a pending durable interrupt is not terminal: {concurrent:?}"
    );
    assert_eq!(concurrent.retained, 1);
    assert_eq!(durable.interrupt_count(), 1);
    gate.release();
    let first = settler.join().expect("settler").expect("first settlement");
    assert_eq!(first.decision, CallTerminalDecision::Interrupted);
    assert_eq!(first.interrupted, 1);
    assert_eq!(durable.interrupt_count(), 1);
    assert_eq!(lifecycle.open_token_count(), 0);
    assert_eq!(lifecycle.interrupted_token_count(), 1);
    assert_eq!(durable.commit_count(), 0);
    let after = lifecycle
        .settle_call_terminal(call_id, CallTerminalRequest::Derived)
        .expect("post-acknowledgement settlement");
    assert_eq!(after.decision, CallTerminalDecision::NoOp);
    assert_eq!(after.retained, 0);
}

#[test]
fn retained_synthetic_disposition_is_bound_inside_the_decision() {
    let fixture = Fixture::new("r13-binding-window");
    let durable = Arc::new(RecordingDurable::default());
    let (lifecycle, owner) = lifecycle_with_durable(
        &fixture.root,
        Arc::clone(&durable) as Arc<dyn DurableToolLifecycle>,
        rustscript_agent::capabilities::PublishedTokenPolicy::RetainForSettlement,
    );
    let call_id = "r13-binding-window";
    let token = prepare_token(&lifecycle, &owner, call_id, CapabilityRisk::Write);
    // A publisher has entered the fence but has not recorded its effect yet.
    let publisher = lifecycle
        .enter_publication(&token)
        .expect("publisher permit");
    let synthetic = json!(ToolResult::failure(
        "internal_error",
        "tool call ended without a canonical result"
    ));
    let retained = lifecycle
        .settle_call_terminal(call_id, CallTerminalRequest::Synthetic(&synthetic))
        .expect("retained settlement");
    assert_eq!(retained.decision, CallTerminalDecision::Retained);
    assert_eq!(retained.retained, 1);
    let disposition = retained.result.expect(
        "the retained decision must bind its synthetic disposition inside the decision critical section",
    );
    // The publication lands after the decision, in the former external binding
    // window. The bound disposition must no longer describe the ledger.
    publisher.published_effect(NativeEffectRecord::artifact_store(NativeArtifactIdentity {
        id: "r13-late-effect".to_string(),
        len: 4,
        hash: "hash".to_string(),
    }));
    let stale = lifecycle
        .settle_call_with_call_receipt(call_id, &disposition)
        .expect("stale retry");
    assert_eq!(
        stale.retained, 1,
        "synthetic bytes must not settle a later publication: {stale:?}"
    );
    assert_eq!(stale.committed, 0);
    assert_eq!(durable.commit_count(), 0);
    let fresh = lifecycle
        .settle_call_terminal(call_id, CallTerminalRequest::Derived)
        .expect("fresh settlement");
    assert_eq!(fresh.decision, CallTerminalDecision::Committed);
    let committed = durable.result(call_id).expect("durable receipt");
    let typed: ToolResult = serde_json::from_value(committed).expect("typed receipt");
    assert!(typed.ok);
    assert_eq!(typed.artifacts, vec!["r13-late-effect".to_string()]);
    assert_ne!(
        typed.error.as_ref().map(|error| error.code.as_str()),
        Some("internal_error"),
        "a late publication must never be frozen with the fallback bytes"
    );
}

#[test]
fn retention_guest_commit_retains_while_a_later_publisher_holds_a_permit() {
    let fixture = Fixture::new("r13-guest-later");
    let durable = Arc::new(RecordingDurable::default());
    let (lifecycle, owner) = lifecycle_with_durable(
        &fixture.root,
        Arc::clone(&durable) as Arc<dyn DurableToolLifecycle>,
        rustscript_agent::capabilities::PublishedTokenPolicy::RetainForSettlement,
    );
    let call_id = "r13-guest-later";
    let token = prepare_token(&lifecycle, &owner, call_id, CapabilityRisk::Write);
    lifecycle
        .enter_publication(&token)
        .expect("first publication")
        .published_effect(NativeEffectRecord::artifact_store(NativeArtifactIdentity {
            id: "r13-guest-effect".to_string(),
            len: 4,
            hash: "hash".to_string(),
        }));
    let later = lifecycle
        .enter_publication(&token)
        .expect("later publisher permit");
    let error = lifecycle
        .commit(&owner, &token, success_receipt())
        .expect_err("a held publisher permit must block the guest commit");
    assert_eq!(error.code(), "commit_retained", "{error:?}");
    assert_eq!(
        durable.commit_count(),
        0,
        "the guest commit must not freeze a receipt while a publisher is in flight"
    );
    assert_eq!(lifecycle.open_token_count(), 1);
    drop(later);
    let settlement = lifecycle
        .settle_call_terminal(call_id, CallTerminalRequest::Derived)
        .expect("owner settlement");
    assert_eq!(settlement.decision, CallTerminalDecision::Committed);
    assert_eq!(settlement.committed, 1);
    assert_eq!(durable.commit_count(), 1);
    let committed = durable.result(call_id).expect("durable receipt");
    let typed: ToolResult = serde_json::from_value(committed).expect("typed receipt");
    assert!(typed.ok);
    assert_eq!(typed.artifacts, vec!["r13-guest-effect".to_string()]);
}

#[test]
fn retention_guest_commit_retains_while_the_first_publisher_is_in_flight() {
    let fixture = Fixture::new("r13-guest-first");
    let durable = Arc::new(RecordingDurable::default());
    let (lifecycle, owner) = lifecycle_with_durable(
        &fixture.root,
        Arc::clone(&durable) as Arc<dyn DurableToolLifecycle>,
        rustscript_agent::capabilities::PublishedTokenPolicy::RetainForSettlement,
    );
    let artifacts =
        ArtifactCapability::new(lifecycle.clone(), owner.clone(), ArtifactLimits::default())
            .expect("artifacts");
    let call_id = "r13-guest-first";
    let token = prepare_token(&lifecycle, &owner, call_id, CapabilityRisk::Read);
    let gate = Arc::new(SeamGate::default());
    artifacts.inject_before_publish({
        let gate = Arc::clone(&gate);
        Arc::new(move || gate.block())
    });
    let worker = {
        let artifacts = artifacts.clone();
        let token = token.clone();
        std::thread::spawn(move || artifacts.put_result(&token, b"published payload\n", &json!({})))
    };
    gate.wait_started();
    let error = lifecycle
        .commit(&owner, &token, success_receipt())
        .expect_err("an in-flight first publisher must block the guest commit");
    assert_eq!(error.code(), "commit_retained", "{error:?}");
    assert_eq!(durable.commit_count(), 0);
    gate.release();
    let published = worker.join().expect("worker").expect("published artifact");
    let settlement = lifecycle
        .settle_call_terminal(call_id, CallTerminalRequest::Derived)
        .expect("owner settlement");
    assert_eq!(settlement.decision, CallTerminalDecision::Committed);
    assert_eq!(durable.commit_count(), 1);
    let committed = durable.result(call_id).expect("durable receipt");
    let typed: ToolResult = serde_json::from_value(committed).expect("typed receipt");
    assert!(typed.ok);
    assert_eq!(typed.artifacts, vec![published.id]);
}

#[test]
fn raw_settlement_receipt_is_persisted_as_a_round_trippable_typed_result() {
    let fixture = Fixture::new("r13-raw-receipt");
    let durable = Arc::new(RecordingDurable::default());
    let (lifecycle, owner) = lifecycle_with_durable(
        &fixture.root,
        Arc::clone(&durable) as Arc<dyn DurableToolLifecycle>,
        rustscript_agent::capabilities::PublishedTokenPolicy::RetainForSettlement,
    );
    let call_id = "r13-raw-receipt";
    let token = prepare_token(&lifecycle, &owner, call_id, CapabilityRisk::Write);
    lifecycle
        .enter_publication(&token)
        .expect("publication")
        .published_effect(NativeEffectRecord::artifact_store(NativeArtifactIdentity {
            id: "r13-raw-effect".to_string(),
            len: 4,
            hash: "hash".to_string(),
        }));
    // This is canonical enough for `validate_canonical_result` but not a
    // complete typed `ToolResult`. The raw path used to persist it verbatim
    // while returning a typed internal_error.
    let raw = json!({"ok": true, "content": "accepted"});
    let settlement = lifecycle
        .settle_call_with_receipt(call_id, Some(&raw))
        .expect("raw settlement");
    assert_eq!(settlement.committed, 1);
    let committed = durable.result(call_id).expect("durable payload");
    let typed: ToolResult = serde_json::from_value(committed.clone())
        .expect("the persisted payload must round-trip through a strict typed replay");
    assert!(typed.ok, "{typed:?}");
    assert_eq!(typed.content, "accepted");
    let receipt = settlement.result.expect("settlement receipt");
    assert_eq!(
        receipt.encoded(),
        &committed,
        "the returned bytes and the persisted bytes must be identical"
    );
}

#[test]
fn recovery_cannot_settle_a_call_while_a_later_artifact_insertion_is_in_flight() {
    let fixture = Fixture::new("r7-pending-publisher");
    let owner = CapabilityOwner::new("sol-lifecycle", "session", "pending").expect("owner");
    let durable = Arc::new(RecordingDurable::default());
    let lifecycle = CapabilityLifecycle::builder()
        .owner(owner.clone())
        .registry_identity("registry")
        .workspace(&fixture.root)
        .limits(LifecycleLimits {
            max_tool_calls: 8,
            max_output_bytes: 8192,
            max_summary_bytes: 256,
        })
        .deadline_ms(SystemClock.now_ms().saturating_add(60_000))
        .clock(Arc::new(SystemClock) as Arc<dyn LifecycleClock>)
        .tokens(Arc::new(UuidIssuer) as Arc<dyn TokenIssuer>)
        .durable(durable.clone() as Arc<dyn DurableToolLifecycle>)
        .approval(
            Arc::new(AllowAllApproval) as Arc<dyn rustscript_agent::capabilities::ApprovalGate>
        )
        .cancellation(Arc::new(NeverCancelled) as Arc<dyn CancellationFlag>)
        .published_token_policy(
            rustscript_agent::capabilities::PublishedTokenPolicy::RetainForSettlement,
        )
        .build()
        .expect("lifecycle");
    let processes = Arc::new(
        ProcessCapability::new_with_table_limits(
            lifecycle.clone(),
            owner.clone(),
            ProcessLimits::default(),
            ProcessTableLimits::new(1, 1, Duration::from_millis(300)).expect("table limits"),
        )
        .expect("processes"),
    );
    let artifacts =
        ArtifactCapability::new(lifecycle.clone(), owner.clone(), ArtifactLimits::default())
            .expect("artifacts");
    let token = prepare_token(&lifecycle, &owner, "pending-call", CapabilityRisk::Execute);
    processes
        .spawn(
            &token,
            &[
                "/bin/sh".to_string(),
                "-c".to_string(),
                "exit 0".to_string(),
            ],
            "",
            &[],
            ProcessLimits {
                timeout_ms: 5_000,
                close_after_initial: true,
                ..ProcessLimits::default()
            },
        )
        .expect("spawned process record");

    // The process record is already published; the artifact insertion is a
    // later effect of the same call and is held inside its publication fence.
    let gate = Arc::new(SeamGate::default());
    artifacts.inject_before_publish({
        let gate = Arc::clone(&gate);
        Arc::new(move || gate.block())
    });
    let worker = {
        let artifacts = artifacts.clone();
        let token = token.clone();
        std::thread::spawn(move || artifacts.put_result(&token, b"late artifact\n", &json!({})))
    };
    gate.wait_started();

    let recovered = lifecycle
        .recover_open_tokens()
        .expect("recovery must leave an in-flight publisher alone");
    assert!(
        recovered.is_empty(),
        "recovery must not settle a stale ledger: {recovered:?}"
    );
    assert_eq!(
        lifecycle.pending_recovery_calls(),
        vec!["pending-call".to_string()],
        "the in-flight call must be reported as pending for the owner to retry"
    );
    assert_eq!(
        lifecycle.open_token_count(),
        1,
        "the call must stay open while its insertion is in flight"
    );
    assert!(
        durable.result("pending-call").is_none(),
        "recovery must not write a receipt that omits the in-flight artifact"
    );

    gate.release();
    let stored = worker
        .join()
        .expect("artifact worker")
        .expect("artifact insertion must complete");

    let recovered = lifecycle
        .recover_open_tokens()
        .expect("recovery must settle the retired publisher");
    assert_eq!(recovered, vec!["pending-call".to_string()]);
    assert_eq!(lifecycle.open_token_count(), 0);
    let committed = durable
        .result("pending-call")
        .expect("the settled receipt must include the inserted artifact");
    assert!(
        committed["artifacts"]
            .as_array()
            .is_some_and(|artifacts| artifacts.iter().any(|id| id == &json!(stored.id))),
        "the receipt must carry the artifact inserted after the process record: {committed}"
    );
}

/// Durable whose `commit_started` can park one call id, so a second call can
/// prove its own token operations do not wait behind that persistence.
#[derive(Default)]
struct PreparingDurable {
    starts: AtomicUsize,
    stalled_call: Mutex<Option<String>>,
    start_gate: Mutex<Option<Arc<SeamGate>>>,
}

impl PreparingDurable {
    fn stall_start(&self, call_id: &str, gate: Arc<SeamGate>) {
        *self
            .stalled_call
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = Some(call_id.to_string());
        *self
            .start_gate
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = Some(gate);
    }

    fn start_count(&self) -> usize {
        self.starts.load(Ordering::SeqCst)
    }
}

impl DurableToolLifecycle for PreparingDurable {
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

    fn commit_started(&self, record: &DurableStarted) -> Result<(), LifecycleError> {
        self.starts.fetch_add(1, Ordering::SeqCst);
        let stalled = self
            .stalled_call
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone();
        if stalled.as_deref() == Some(record.call_id.as_str()) {
            let gate = self
                .start_gate
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .clone();
            if let Some(gate) = gate {
                gate.block();
            }
        }
        Ok(())
    }

    fn commit_result(&self, _call_id: &str, result: &Value) -> Result<Value, LifecycleError> {
        Ok(result.clone())
    }

    fn interrupt(&self, _call_id: &str) -> Result<(), LifecycleError> {
        Ok(())
    }
}

#[test]
fn undecided_pending_interrupt_never_creates_an_authoritative_fallback() {
    let fixture = Fixture::new("r14-pending-authority");
    let durable = Arc::new(StallingDurable::new());
    let (lifecycle, owner) = lifecycle_with_durable(
        &fixture.root,
        Arc::clone(&durable) as Arc<dyn DurableToolLifecycle>,
        rustscript_agent::capabilities::PublishedTokenPolicy::RetainForSettlement,
    );
    let call_id = "r14-pending-authority";
    let token = prepare_token(&lifecycle, &owner, call_id, CapabilityRisk::Write);
    // A derived interrupt is in flight. It publishes nothing, so the pending
    // decision stored no retry receipt.
    let gate = Arc::new(SeamGate::default());
    durable.stall_interrupt(Arc::clone(&gate));
    durable.fail_interrupt_after_gate();
    let settler = {
        let lifecycle = lifecycle.clone();
        std::thread::spawn(move || {
            lifecycle.settle_call_terminal(call_id, CallTerminalRequest::Derived)
        })
    };
    gate.wait_started();

    let fallback = json!(ToolResult::failure(
        "internal_error",
        "tool call ended without a canonical result"
    ));
    let concurrent = lifecycle
        .settle_call_terminal(call_id, CallTerminalRequest::Synthetic(&fallback))
        .expect("concurrent settlement");
    assert_eq!(
        concurrent.decision,
        CallTerminalDecision::Retained,
        "a pending interrupt is retained ownership, not a decision: {concurrent:?}"
    );
    assert_eq!(concurrent.retained, 1);
    let disposition = concurrent.result.clone();

    // The pending interrupt fails and the fence reopens.
    gate.release();
    let interrupted = settler
        .join()
        .expect("settler")
        .expect_err("the injected interrupt failure must surface");
    assert!(matches!(interrupted, LifecycleError::ResultCommitFailed(_)));
    assert_eq!(lifecycle.open_token_count(), 1);

    // A publisher lands in the reopened window, after the concurrent settler
    // observed the pending write.
    lifecycle
        .enter_publication(&token)
        .expect("publication after the failed interrupt")
        .published_effect(NativeEffectRecord::artifact_store(NativeArtifactIdentity {
            id: "r14-authority-effect".to_string(),
            len: 4,
            hash: "hash".to_string(),
        }));

    // Whatever the retained decision handed out must not be able to settle the
    // later publication.
    if let Some(disposition) = disposition {
        let retried = lifecycle
            .settle_call_with_call_receipt(call_id, &disposition)
            .expect("retry with the retained disposition");
        assert_eq!(
            retried.committed, 0,
            "an undecided disposition must never commit over a later publication: {retried:?}"
        );
    }

    let settlement = lifecycle
        .settle_call_terminal(call_id, CallTerminalRequest::Derived)
        .expect("derived settlement");
    assert_eq!(settlement.decision, CallTerminalDecision::Committed);
    let committed = durable.result(call_id).expect("durable receipt");
    let typed: ToolResult = serde_json::from_value(committed).expect("typed receipt");
    assert!(
        typed.ok,
        "the native effect, not the synthetic fallback, must be the receipt: {typed:?}"
    );
    assert_eq!(typed.artifacts, vec!["r14-authority-effect".to_string()]);
}

/// Publisher that holds one dispatched call's permit across the guest
/// `tool_commit` and records a native effect in the decision window.
///
/// The first seam proves the host refuses the guest commit while a publisher
/// holds the permit. The second seam finishes the publication after the
/// refusal is decided but before the executor's own settlement, so the
/// executor observes a completed ledger rather than a pending write.
struct DispatchPublisher {
    permit_gate: Arc<SeamGate>,
    published_gate: Arc<SeamGate>,
    handle: Arc<Mutex<Option<std::thread::JoinHandle<()>>>>,
}

impl DispatchPublisher {
    fn install(lifecycle: &Arc<CapabilityLifecycle>, effect_id: &'static str) -> Self {
        Self::install_with(lifecycle, effect_id, true)
    }

    /// Variant that keeps the publisher inside its permit until [`Self::finish`],
    /// so the executor's own settlement observes a genuinely in-flight start.
    fn install_in_flight(lifecycle: &Arc<CapabilityLifecycle>, effect_id: &'static str) -> Self {
        Self::install_with(lifecycle, effect_id, false)
    }

    fn install_with(
        lifecycle: &Arc<CapabilityLifecycle>,
        effect_id: &'static str,
        release_at_decision: bool,
    ) -> Self {
        let permit_gate = Arc::new(SeamGate::default());
        let published_gate = Arc::new(SeamGate::default());
        let handle = Arc::new(Mutex::new(None::<std::thread::JoinHandle<()>>));
        lifecycle.inject_commit_attempt_observer_for_test({
            let lifecycle = Arc::clone(lifecycle);
            let permit_gate = Arc::clone(&permit_gate);
            let published_gate = Arc::clone(&published_gate);
            let handle = Arc::clone(&handle);
            Arc::new(move |token: &str| {
                let token = token.to_string();
                let worker = {
                    let lifecycle = Arc::clone(&lifecycle);
                    let permit_gate = Arc::clone(&permit_gate);
                    let published_gate = Arc::clone(&published_gate);
                    std::thread::spawn(move || {
                        let permit = lifecycle
                            .enter_publication(&token)
                            .expect("publisher permit");
                        // Held while the guest commit is decided.
                        permit_gate.block();
                        permit.published_effect(NativeEffectRecord::artifact_store(
                            NativeArtifactIdentity {
                                id: effect_id.to_string(),
                                len: 4,
                                hash: "hash".to_string(),
                            },
                        ));
                        published_gate.block();
                    })
                };
                *handle.lock().unwrap_or_else(|error| error.into_inner()) = Some(worker);
                permit_gate.wait_started();
            })
        });
        if release_at_decision {
            lifecycle.inject_commit_decision_observer_for_test({
                let permit_gate = Arc::clone(&permit_gate);
                let published_gate = Arc::clone(&published_gate);
                Arc::new(move |_token: &str| {
                    permit_gate.release();
                    published_gate.wait_started();
                })
            });
        }
        Self {
            permit_gate,
            published_gate,
            handle,
        }
    }

    fn finish(&self) {
        self.permit_gate.release();
        self.published_gate.release();
        self.handle
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .take()
            .expect("publisher")
            .join()
            .expect("publisher");
    }
}

fn dispatch_terminal(executor: &McpToolExecutor, call_id: &str) -> ToolResult {
    executor
        .execute_tool(
            Some(call_id),
            "terminal",
            &json!({"argv": ["/bin/sh", "-c", "printf ready"], "timeout_ms": 1000}),
        )
        .expect("terminal dispatch")
}

#[test]
fn terminal_dispatch_refusal_is_settled_by_the_native_receipt_once() {
    let fixture = Fixture::new("r14-rss-refusal");
    let executor =
        McpToolExecutor::new(McpToolExecutorConfig::new(&fixture.root)).expect("executor");
    let lifecycle = Arc::clone(executor.lifecycle_for_test());
    let call_id = "r14-rss-refusal";
    let publisher = DispatchPublisher::install(&lifecycle, "r14-native-effect");

    let result = dispatch_terminal(&executor, call_id);
    assert!(
        result.ok,
        "the native receipt, never the refused commit envelope, is the call result: {result:?}"
    );
    assert_eq!(
        result.artifacts,
        vec!["r14-native-effect".to_string()],
        "the committed receipt must be the live ledger derivation"
    );
    assert_eq!(
        executor.durable_commit_count_for_test(),
        1,
        "the call must write exactly one durable receipt"
    );
    let committed = executor
        .durable_committed_receipt_for_test(call_id)
        .expect("native receipt");
    assert!(committed.ok, "{committed:?}");
    assert_eq!(committed.artifacts, vec!["r14-native-effect".to_string()]);
    assert_ne!(
        committed.error.as_ref().map(|error| error.code.as_str()),
        Some("interrupted"),
        "the refused commit bytes must never become the durable receipt"
    );
    assert_eq!(executor.committed_token_count(), 1);

    publisher.finish();

    // A later teardown must not write a second receipt for the same call.
    let _ = executor.shutdown();
    assert_eq!(executor.durable_commit_count_for_test(), 1);
    assert_eq!(executor.open_token_count(), 0);
}

#[test]
fn settlement_failure_retries_the_native_receipt_not_dispatch_bytes() {
    let fixture = Fixture::new("r14-settlement-retry");
    let executor =
        McpToolExecutor::new(McpToolExecutorConfig::new(&fixture.root)).expect("executor");
    let lifecycle = Arc::clone(executor.lifecycle_for_test());
    let call_id = "r14-settlement-retry";
    let publisher = DispatchPublisher::install(&lifecycle, "r14-retry-effect");
    // The guest commit is refused before any durable write, so this injected
    // failure lands on the executor's own settlement.
    executor.fail_next_durable_commit_for_test();

    let error = executor
        .execute_tool(
            Some(call_id),
            "terminal",
            &json!({"argv": ["/bin/sh", "-c", "printf ready"], "timeout_ms": 1000}),
        )
        .expect_err("a deferred guest commit must not become the caller's terminal result");
    assert_eq!(
        error.code(),
        "retained",
        "the caller observes the retained disposition, not the refusal bytes: {error:?}"
    );

    publisher.finish();

    // The guard's retry owns the reopened token and must derive the native
    // receipt instead of rebinding the dispatch bytes through a second read.
    executor.settle_retained_for_test();
    let committed = executor
        .durable_committed_receipt_for_test(call_id)
        .expect("the retry must commit the native receipt");
    assert!(
        committed.ok,
        "dispatch bytes must not overwrite the published effect: {committed:?}"
    );
    assert_eq!(committed.artifacts, vec!["r14-retry-effect".to_string()]);
    assert_ne!(
        committed.error.as_ref().map(|error| error.code.as_str()),
        Some("commit_retained"),
        "the host refusal must never become the durable receipt"
    );
    assert_eq!(executor.durable_commit_count_for_test(), 1);
    let _ = executor.shutdown();
    assert_eq!(executor.durable_commit_count_for_test(), 1);
}

#[test]
fn terminal_dispatch_refusal_reports_retained_until_the_publisher_finishes() {
    let fixture = Fixture::new("r15-rss-retained");
    let executor =
        McpToolExecutor::new(McpToolExecutorConfig::new(&fixture.root)).expect("executor");
    let lifecycle = Arc::clone(executor.lifecycle_for_test());
    let call_id = "r15-rss-retained";
    let publisher = DispatchPublisher::install_in_flight(&lifecycle, "r15-retained-effect");

    let error = executor
        .execute_tool(
            Some(call_id),
            "terminal",
            &json!({"argv": ["/bin/sh", "-c", "printf ready"], "timeout_ms": 1000}),
        )
        .expect_err("a refused guest commit is never the caller's terminal result");
    assert_eq!(
        error.code(),
        "retained",
        "the caller sees the retained disposition while the publisher holds its permit: {error:?}"
    );
    assert_eq!(
        executor.open_token_count(),
        1,
        "the call must stay retained until its publisher settles"
    );
    assert_eq!(
        executor.durable_commit_count_for_test(),
        0,
        "no receipt may be written before the publisher finishes"
    );

    publisher.finish();

    // Once the publisher finishes, the retained disposition settles the native
    // ledger receipt for the call.
    executor.settle_retained_for_test();
    let committed = executor
        .durable_committed_receipt_for_test(call_id)
        .expect("the settled native receipt");
    assert!(committed.ok, "{committed:?}");
    assert_eq!(committed.artifacts, vec!["r15-retained-effect".to_string()]);
    assert_eq!(executor.durable_commit_count_for_test(), 1);
    let _ = executor.shutdown();
    assert_eq!(executor.durable_commit_count_for_test(), 1);
}

#[test]
fn prepare_persistence_does_not_block_another_calls_token_operation() {
    let fixture = Fixture::new("r14-prepare-split");
    let durable = Arc::new(PreparingDurable::default());
    let (lifecycle, owner) = lifecycle_with_durable(
        &fixture.root,
        Arc::clone(&durable) as Arc<dyn DurableToolLifecycle>,
        rustscript_agent::capabilities::PublishedTokenPolicy::RetainForSettlement,
    );
    let gate = Arc::new(SeamGate::default());
    durable.stall_start("call-a", Arc::clone(&gate));
    let first = {
        let lifecycle = lifecycle.clone();
        let owner = owner.clone();
        std::thread::spawn(move || {
            prepare_token(&lifecycle, &owner, "call-a", CapabilityRisk::Read)
        })
    };
    gate.wait_started();

    // A different call's prepare must complete while call-a's durable start is
    // still in flight.
    let completed = Arc::new(AtomicBool::new(false));
    let probe = {
        let lifecycle = lifecycle.clone();
        let owner = owner.clone();
        let completed = Arc::clone(&completed);
        std::thread::spawn(move || {
            let token = prepare_token(&lifecycle, &owner, "call-b", CapabilityRisk::Read);
            completed.store(true, Ordering::SeqCst);
            token
        })
    };
    let deadline = Instant::now() + Duration::from_secs(5);
    while !completed.load(Ordering::SeqCst) {
        assert!(
            Instant::now() < deadline,
            "a second call's prepare must not wait behind another call's durable start"
        );
        std::thread::sleep(Duration::from_millis(5));
    }

    gate.release();
    let token_a = first.join().expect("first prepare");
    let token_b = probe.join().expect("probe prepare");
    assert_ne!(token_a, token_b);
    assert_eq!(lifecycle.open_token_count(), 2);
    assert_eq!(
        durable.start_count(),
        2,
        "each admitted call persists exactly one durable start"
    );
}

#[test]
fn settlement_observes_an_in_flight_start_as_retained() {
    let fixture = Fixture::new("r15-start-settle");
    let durable = Arc::new(PreparingDurable::default());
    let (lifecycle, owner) = lifecycle_with_durable(
        &fixture.root,
        Arc::clone(&durable) as Arc<dyn DurableToolLifecycle>,
        rustscript_agent::capabilities::PublishedTokenPolicy::RetainForSettlement,
    );
    let call_id = "r15-start-settle";
    let gate = Arc::new(SeamGate::default());
    durable.stall_start(call_id, Arc::clone(&gate));
    let preparer = {
        let lifecycle = lifecycle.clone();
        let owner = owner.clone();
        std::thread::spawn(move || prepare_token(&lifecycle, &owner, call_id, CapabilityRisk::Read))
    };
    gate.wait_started();

    // The token does not exist yet, but the call is already owned by the
    // durable start. Settlement must report that retained ownership instead of
    // NoOp and must not hand out a receipt the start never bound.
    let settlement = lifecycle
        .settle_call_terminal(call_id, CallTerminalRequest::Derived)
        .expect("settlement while the durable start is in flight");
    assert_eq!(
        settlement.decision,
        CallTerminalDecision::Retained,
        "an in-flight start is retained ownership: {settlement:?}"
    );
    assert_eq!(settlement.retained, 1);
    assert!(settlement.result.is_none());
    assert_eq!(
        lifecycle.open_token_count(),
        1,
        "the start reservation counts as open ownership"
    );

    gate.release();
    let token = preparer.join().expect("prepare thread");
    assert!(!token.is_empty());

    let settled = lifecycle
        .settle_call_terminal(call_id, CallTerminalRequest::Derived)
        .expect("settlement after the start acknowledged");
    assert_eq!(settled.decision, CallTerminalDecision::Interrupted);
    assert_eq!(lifecycle.open_token_count(), 0);
}

#[test]
fn recovery_reports_an_in_flight_start_as_pending() {
    let fixture = Fixture::new("r15-start-recovery");
    let durable = Arc::new(PreparingDurable::default());
    let (lifecycle, owner) = lifecycle_with_durable(
        &fixture.root,
        Arc::clone(&durable) as Arc<dyn DurableToolLifecycle>,
        rustscript_agent::capabilities::PublishedTokenPolicy::RetainForSettlement,
    );
    let call_id = "r15-start-recovery";
    let gate = Arc::new(SeamGate::default());
    durable.stall_start(call_id, Arc::clone(&gate));
    let preparer = {
        let lifecycle = lifecycle.clone();
        let owner = owner.clone();
        std::thread::spawn(move || prepare_token(&lifecycle, &owner, call_id, CapabilityRisk::Read))
    };
    gate.wait_started();

    let recovered = lifecycle
        .recover_open_tokens()
        .expect("recovery must not fail while a start is in flight");
    assert!(
        recovered.is_empty(),
        "no token exists to settle yet: {recovered:?}"
    );
    assert_eq!(
        lifecycle.pending_recovery_calls(),
        vec![call_id.to_string()],
        "recovery must report the in-flight start as pending work"
    );

    gate.release();
    let token = preparer.join().expect("prepare thread");
    assert!(!token.is_empty());
    assert_eq!(
        lifecycle.open_token_count(),
        1,
        "the acknowledged start must remain visible for the next recovery"
    );

    let recovered = lifecycle
        .recover_open_tokens()
        .expect("the retried recovery settles the acknowledged token");
    assert_eq!(recovered, vec![call_id.to_string()]);
    assert!(lifecycle.pending_recovery_calls().is_empty());
    assert_eq!(lifecycle.open_token_count(), 0);
}

#[test]
fn malformed_raw_receipt_is_rejected_before_optional_defaults_are_filled() {
    let fixture = Fixture::new("r14-malformed-raw");
    let durable = Arc::new(RecordingDurable::default());
    let (lifecycle, owner) = lifecycle_with_durable(
        &fixture.root,
        Arc::clone(&durable) as Arc<dyn DurableToolLifecycle>,
        rustscript_agent::capabilities::PublishedTokenPolicy::RetainForSettlement,
    );
    let call_id = "r14-malformed-raw";
    let token = prepare_token(&lifecycle, &owner, call_id, CapabilityRisk::Write);
    lifecycle
        .enter_publication(&token)
        .expect("publication")
        .published_effect(NativeEffectRecord::artifact_store(NativeArtifactIdentity {
            id: "r14-malformed-effect".to_string(),
            len: 4,
            hash: "hash".to_string(),
        }));

    // A success without string `content` would normalize to an empty-content
    // success and then validate. It must be refused before normalization.
    let malformed = json!({"ok": true});
    let error = lifecycle
        .settle_call_with_receipt(call_id, Some(&malformed))
        .expect_err("a success without string content is not a canonical receipt");
    assert!(
        matches!(error, LifecycleError::InvalidMetadata(_)),
        "the rejection must be a typed metadata error: {error:?}"
    );
    assert_eq!(durable.commit_count(), 0);
    assert!(durable.result(call_id).is_none());
    assert_eq!(
        lifecycle.open_token_count(),
        1,
        "a rejected receipt must leave the call open for a valid retry"
    );

    // A success payload carrying a typed error is contradictory: the raw
    // validator must reject it instead of normalizing the error away and
    // committing a success.
    let contradictory = json!({
        "ok": true,
        "content": "accepted",
        "error": {"code": "injected_failure", "message": "must not ride a success"}
    });
    let error = lifecycle
        .settle_call_with_receipt(call_id, Some(&contradictory))
        .expect_err("a success carrying an error is not a canonical receipt");
    assert!(
        matches!(error, LifecycleError::InvalidMetadata(_)),
        "the contradiction must be a typed metadata error: {error:?}"
    );
    assert_eq!(durable.commit_count(), 0);
    assert!(durable.result(call_id).is_none());
    assert_eq!(
        lifecycle.open_token_count(),
        1,
        "a rejected receipt must leave the call open for a valid retry"
    );

    // The minimal valid canonical payload still settles and round-trips.
    let minimal = json!({"ok": true, "content": "accepted"});
    let settlement = lifecycle
        .settle_call_with_receipt(call_id, Some(&minimal))
        .expect("minimal valid receipt");
    assert_eq!(settlement.committed, 1);
    let committed = durable.result(call_id).expect("durable payload");
    let typed: ToolResult =
        serde_json::from_value(committed).expect("strict typed replay of the persisted payload");
    assert!(typed.ok);
    assert_eq!(typed.content, "accepted");
}
