//! Settlement ownership at the durable boundary.
//!
//! Every case drives the real call-wide terminal decision. The durable double
//! either panics or fails exactly at the acknowledged write, so the assertions
//! cover the state a concurrent settler and the lease owner observe after the
//! write did not complete.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use super::{CapabilityLifecycle, PublishedTokenPolicy, TokenOwnedResource};
use crate::ToolResult;
use crate::capabilities::{
    AllowAllApproval, CapabilityOwner, CapabilityRisk, DurableStarted, DurableToolLifecycle,
    LifecycleClock, LifecycleError, LifecycleLimits, NeverCancelled, PrepareMetadata,
    PrepareOutcome, SystemClock, TokenIssuer, UuidIssuer,
};

static NEXT_ROOT: AtomicU64 = AtomicU64::new(0);

fn workspace(label: &str) -> PathBuf {
    let sequence = NEXT_ROOT.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!(
        "lifecycle-settlement-{label}-{}-{sequence}",
        std::process::id()
    ));
    std::fs::create_dir_all(&root).expect("create workspace");
    root
}

fn owner() -> CapabilityOwner {
    CapabilityOwner::new("sol-lifecycle", "session", "run").expect("owner")
}

fn lifecycle(
    root: &std::path::Path,
    owner: &CapabilityOwner,
    durable: Arc<dyn DurableToolLifecycle>,
) -> CapabilityLifecycle {
    CapabilityLifecycle::builder()
        .owner(owner.clone())
        .registry_identity("registry")
        .workspace(root)
        .limits(LifecycleLimits {
            max_tool_calls: 8,
            max_output_bytes: 8192,
            max_summary_bytes: 256,
        })
        .deadline_ms(SystemClock.now_ms().saturating_add(60_000))
        .clock(Arc::new(SystemClock) as Arc<dyn LifecycleClock>)
        .tokens(Arc::new(UuidIssuer) as Arc<dyn TokenIssuer>)
        .durable(durable)
        .approval(Arc::new(AllowAllApproval) as Arc<dyn crate::capabilities::ApprovalGate>)
        .cancellation(Arc::new(NeverCancelled) as Arc<dyn crate::capabilities::CancellationFlag>)
        .published_token_policy(PublishedTokenPolicy::RetainForSettlement)
        .build()
        .expect("lifecycle")
}

fn prepare(lifecycle: &CapabilityLifecycle, owner: &CapabilityOwner, call_id: &str) -> String {
    match lifecycle
        .prepare(
            owner,
            PrepareMetadata {
                run_id: owner.run().to_string(),
                call_id: call_id.to_string(),
                tool_name: "fixture_tool".to_string(),
                argument_digest: "digest".to_string(),
                registry_identity: "registry".to_string(),
                risk_class: CapabilityRisk::Read,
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

#[cfg(target_os = "linux")]
#[test]
fn delegated_cancellation_at_the_first_publication_refuses_the_permit() {
    let root = workspace("delegated-first-publication");
    let owner = owner();
    let lifecycle = lifecycle(&root, &owner, Arc::new(BoundaryDurable::default()));
    let cancelled = Arc::new(AtomicBool::new(false));
    let call_id = "delegated-first";
    let _binding = lifecycle
        .bind_delegated_call(call_id, u64::MAX, {
            let cancelled = Arc::clone(&cancelled);
            Arc::new(move || cancelled.load(Ordering::SeqCst))
        })
        .expect("bind delegated call");
    let token = prepare(&lifecycle, &owner, call_id);
    lifecycle.inject_publisher_copy_observer_for_test(Arc::new(move || {
        cancelled.store(true, Ordering::SeqCst);
    }));
    let refusal = match lifecycle.enter_publication(&token) {
        Ok(_) => panic!("first publication admitted after delegated cancellation"),
        Err(error) => error,
    };
    assert_eq!(refusal.code(), "cancelled");
    std::fs::remove_dir_all(root).expect("remove fixture workspace");
}

fn success_receipt() -> Value {
    json!({"ok": true, "content": "receipt", "data": {}})
}

/// Blocking gate whose "started" signal fires at the durable seam under test.
#[derive(Default)]
struct Gate {
    started: (Mutex<bool>, Condvar),
    release: (Mutex<bool>, Condvar),
}

impl Gate {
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
            assert!(!remaining.is_zero(), "durable seam was never entered");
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

struct CountingResource(AtomicUsize);

impl TokenOwnedResource for CountingResource {
    fn release(&self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

#[derive(Default)]
struct BoundaryDurable {
    commits: AtomicUsize,
    interrupts: AtomicUsize,
    panic_next_commit: AtomicBool,
    fail_next_interrupt: AtomicBool,
    interrupt_gate: Mutex<Option<Arc<Gate>>>,
}

impl BoundaryDurable {
    fn panic_next_commit(&self) {
        self.panic_next_commit.store(true, Ordering::SeqCst);
    }

    fn fail_next_interrupt(&self) {
        self.fail_next_interrupt.store(true, Ordering::SeqCst);
    }

    fn stall_interrupt(&self, gate: Arc<Gate>) {
        *self
            .interrupt_gate
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = Some(gate);
    }

    fn commit_count(&self) -> usize {
        self.commits.load(Ordering::SeqCst)
    }

    fn interrupt_count(&self) -> usize {
        self.interrupts.load(Ordering::SeqCst)
    }
}

impl DurableToolLifecycle for BoundaryDurable {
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
        if self.panic_next_commit.swap(false, Ordering::SeqCst) {
            panic!("injected panic inside the durable commit callback");
        }
        self.commits.fetch_add(1, Ordering::SeqCst);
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
        if self.fail_next_interrupt.swap(false, Ordering::SeqCst) {
            return Err(LifecycleError::ResultCommitFailed(
                "injected interrupt storage failure".to_string(),
            ));
        }
        Ok(())
    }
}

#[test]
fn panicking_commit_callback_reopens_the_pending_write_with_its_resources() {
    let root = workspace("panic-commit");
    let owner = owner();
    let durable = Arc::new(BoundaryDurable::default());
    let lifecycle = lifecycle(
        &root,
        &owner,
        Arc::clone(&durable) as Arc<dyn DurableToolLifecycle>,
    );
    let token = prepare(&lifecycle, &owner, "panic-commit-call");
    lifecycle
        .enter_publication(&token)
        .expect("publication")
        .published_effect(super::NativeEffectRecord::artifact_store(
            super::NativeArtifactIdentity {
                id: "panic-commit-effect".to_string(),
                len: 4,
                hash: "hash".to_string(),
            },
        ));
    let resource = Arc::new(CountingResource(AtomicUsize::new(0)));
    lifecycle
        .register_resource(&token, Arc::clone(&resource) as Arc<dyn TokenOwnedResource>)
        .expect("register owned resource");
    durable.panic_next_commit();

    let unwound = catch_unwind(AssertUnwindSafe(|| {
        lifecycle.settle_call_with_receipt("panic-commit-call", Some(&success_receipt()))
    }));
    assert!(
        unwound.is_err(),
        "the injected durable panic must reach the caller"
    );
    assert_eq!(
        lifecycle.open_token_count(),
        1,
        "an unwound pending write must restore the open token, not strand it"
    );
    assert_eq!(lifecycle.committed_token_count(), 0);
    assert_eq!(lifecycle.interrupted_token_count(), 0);
    assert_eq!(
        resource.0.load(Ordering::SeqCst),
        0,
        "the reopened token must keep the resource the write never released"
    );
    assert_eq!(durable.commit_count(), 0);

    let retried = lifecycle
        .settle_call_with_receipt("panic-commit-call", Some(&success_receipt()))
        .expect("the reopened token must still be retryable");
    assert_eq!(retried.committed, 1);
    assert_eq!(retried.retained, 0);
    assert_eq!(lifecycle.open_token_count(), 0);
    assert_eq!(lifecycle.committed_token_count(), 1);
    assert_eq!(durable.commit_count(), 1);
    assert_eq!(
        resource.0.load(Ordering::SeqCst),
        0,
        "a published token keeps its resources with the native capability"
    );
}

#[test]
fn failed_interrupt_write_reopens_with_the_resources_its_retry_needs() {
    let root = workspace("failed-interrupt");
    let owner = owner();
    let durable = Arc::new(BoundaryDurable::default());
    let lifecycle = lifecycle(
        &root,
        &owner,
        Arc::clone(&durable) as Arc<dyn DurableToolLifecycle>,
    );
    let token = prepare(&lifecycle, &owner, "failed-interrupt-call");
    let resource = Arc::new(CountingResource(AtomicUsize::new(0)));
    lifecycle
        .register_resource(&token, Arc::clone(&resource) as Arc<dyn TokenOwnedResource>)
        .expect("register owned resource");
    durable.fail_next_interrupt();

    let error = lifecycle
        .settle_call_with_receipt("failed-interrupt-call", None)
        .expect_err("the injected interrupt failure must surface");
    assert!(matches!(error, LifecycleError::ResultCommitFailed(_)));
    assert_eq!(
        lifecycle.open_token_count(),
        1,
        "a failed durable interrupt must leave the token open and retryable"
    );
    assert_eq!(lifecycle.interrupted_token_count(), 0);
    assert_eq!(
        resource.0.load(Ordering::SeqCst),
        0,
        "resources may only be released after the durable interrupt acknowledges"
    );
    assert_eq!(durable.interrupt_count(), 1);

    let retried = lifecycle
        .settle_call_with_receipt("failed-interrupt-call", None)
        .expect("the reopened token must retry the interrupt");
    assert_eq!(retried.interrupted, 1);
    assert_eq!(lifecycle.open_token_count(), 0);
    assert_eq!(lifecycle.interrupted_token_count(), 1);
    assert_eq!(durable.interrupt_count(), 2);
    assert_eq!(
        resource.0.load(Ordering::SeqCst),
        1,
        "the successful retry releases the resource exactly once"
    );
}

#[test]
fn lease_abort_is_a_pending_write_not_a_premature_terminal_state() {
    let root = workspace("lease-abort");
    let owner = owner();
    let durable = Arc::new(BoundaryDurable::default());
    let lifecycle = lifecycle(
        &root,
        &owner,
        Arc::clone(&durable) as Arc<dyn DurableToolLifecycle>,
    );
    let token = prepare(&lifecycle, &owner, "lease-abort-call");
    let gate = Arc::new(Gate::default());
    durable.stall_interrupt(Arc::clone(&gate));
    let aborter = {
        let lifecycle = lifecycle.clone();
        let token = token.clone();
        std::thread::spawn(move || lifecycle.interrupt_token(&token))
    };
    gate.wait_started();

    let concurrent = lifecycle
        .settle_call_terminal("lease-abort-call", super::CallTerminalRequest::Derived)
        .expect("concurrent settlement during the abort");
    assert_eq!(
        concurrent.decision,
        super::CallTerminalDecision::Retained,
        "an abort whose durable interrupt is in flight is not terminal: {concurrent:?}"
    );
    assert_eq!(concurrent.retained, 1);
    assert_eq!(
        lifecycle.interrupted_token_count(),
        0,
        "the token must not be marked interrupted before the durable write acknowledges"
    );
    let blocked = match lifecycle.enter_publication(&token) {
        Ok(_) => panic!("publishers must be fenced while the abort write is pending"),
        Err(error) => error,
    };
    assert!(
        matches!(blocked, LifecycleError::Interrupted),
        "{blocked:?}"
    );

    gate.release();
    aborter
        .join()
        .expect("aborter")
        .expect("the abort must succeed");
    assert_eq!(lifecycle.open_token_count(), 0);
    assert_eq!(lifecycle.interrupted_token_count(), 1);
    let after = lifecycle
        .settle_call_terminal("lease-abort-call", super::CallTerminalRequest::Derived)
        .expect("post-acknowledgement settlement");
    assert_eq!(after.decision, super::CallTerminalDecision::NoOp);
    assert_eq!(after.retained, 0);
}

#[test]
fn prepared_receipt_without_a_ledger_version_cannot_bind_a_live_publisher() {
    let root = workspace("prepared-authority");
    let owner = owner();
    let durable = Arc::new(BoundaryDurable::default());
    let lifecycle = lifecycle(
        &root,
        &owner,
        Arc::clone(&durable) as Arc<dyn DurableToolLifecycle>,
    );
    let token = prepare(&lifecycle, &owner, "prepared-authority-call");
    lifecycle
        .enter_publication(&token)
        .expect("publication")
        .published_effect(super::NativeEffectRecord::artifact_store(
            super::NativeArtifactIdentity {
                id: "prepared-authority-effect".to_string(),
                len: 4,
                hash: "hash".to_string(),
            },
        ));
    // Bytes that were never read from the ledger carry no ledger version. A
    // prepared settlement must not use them to close a live published token.
    let receipt = super::CallReceipt::new(
        ToolResult::success("forged", json!({})),
        super::ReceiptBinding::Authoritative,
    );

    let settlement = lifecycle
        .settle_call_with_call_receipt("prepared-authority-call", &receipt)
        .expect("prepared settlement");
    assert_eq!(
        settlement.decision,
        super::CallTerminalDecision::Retained,
        "an unbound receipt must never settle a live publisher: {settlement:?}"
    );
    assert_eq!(
        durable.commit_count(),
        0,
        "nothing may be written from bytes that the ledger never produced"
    );
    assert_eq!(lifecycle.open_token_count(), 1);
}
