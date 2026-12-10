use super::*;
use crate::AgentGatewayState;

struct Fixture {
    state: AgentGatewayState,
    root: PathBuf,
}
impl Fixture {
    fn new() -> Self {
        let root = PathBuf::from(
            std::env::var_os("RUSTSCRIPT_AGENT_TEST_TMP").expect("assigned test temp"),
        )
        .join(format!("preflight-result-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let state = AgentGatewayState::with_sqlite_path(
            AgentGatewayConfig::default(),
            root.join("agent.sqlite"),
        )
        .unwrap();
        Self { state, root }
    }
    async fn run(&self) -> AdmittedRun {
        self.state
            .service()
            .admit(AdmitRunRequest {
                input: json!("bounded tool validation"),
                ..Default::default()
            })
            .await
            .unwrap()
    }
    fn parent(&self, run: &AdmittedRun, ids: &[&str]) {
        let blocks: Vec<_> = ids
            .iter()
            .map(|id| LlmContentBlock {
                block_type: "tool_call".into(),
                tool_call_id: Some((*id).into()),
                name: Some("search_files".into()),
                arguments_json: Some("{\"pattern\":\"*\",\"path\":\".\"}".into()),
                ..Default::default()
            })
            .collect();
        self.state
            .service()
            .commit_provider_step(
                &run.run_id,
                1,
                &blocks,
                None,
                Some("tool_calls"),
                None,
                None,
                None,
            )
            .unwrap();
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}
fn context(id: &str, name: &str, is_error: bool) -> JsonValue {
    json!({"messages":[{"role":"user","content":[{"type":"tool_result","tool_call_id":id,"name":name,"is_error":is_error,"content":"","error":{"code":"path_denied","message":"dot components are rejected"}}]}]})
}
#[tokio::test]
async fn preflight_failure_is_idempotent_and_never_persists_unstarted_success() {
    let f = Fixture::new();
    let run = f.run().await;
    f.parent(&run, &["failed", "success"]);
    let s = f.state.service();
    let ctx = context("failed", "search_files", true);
    s.persist_unstarted_tool_failures(&run.run_id, &ctx)
        .unwrap();
    s.persist_unstarted_tool_failures(&run.run_id, &ctx)
        .unwrap();
    s.persist_unstarted_tool_failures(&run.run_id, &context("success", "search_files", false))
        .unwrap();
    assert_eq!(
        s.session_messages(&run.session_id)
            .iter()
            .filter(|m| m["tool_call_id"] == "failed")
            .count(),
        1
    );
    assert_eq!(
        s.session_messages(&run.session_id)
            .iter()
            .filter(|m| m["tool_call_id"] == "success")
            .count(),
        0
    );
    assert!(
        !s.run_events(&run.run_id)
            .iter()
            .any(|e| e["event"] == "tool.started")
    );
    assert!(
        s.commit_tool_step(
            &run.run_id,
            "tool.failed",
            json!({"tool_call_id":"success","name":"search_files","validation_only":true}),
            Some(&ToolResult::success("forged", json!({})))
        )
        .is_err()
    );
}
#[tokio::test]
async fn preflight_failure_rejects_missing_wrong_name_cross_run_and_started_effect() {
    let f = Fixture::new();
    let a = f.run().await;
    f.parent(&a, &["name", "started", "cross"]);
    let b = f.run().await;
    let s = f.state.service();
    for (run, id, name) in [
        (&a, "missing", "search_files"),
        (&a, "name", "write_file"),
        (&b, "cross", "search_files"),
    ] {
        assert!(
            s.persist_unstarted_tool_failures(&run.run_id, &context(id, name, true))
                .is_err()
        );
    }
    s.commit_tool_step(
        &a.run_id,
        "tool.started",
        json!({"tool_call_id":"started","name":"search_files"}),
        None,
    )
    .unwrap();
    assert!(
        s.persist_unstarted_tool_failures(&a.run_id, &context("started", "search_files", true))
            .is_err()
    );
    assert!(
        !s.run_events(&a.run_id)
            .iter()
            .any(|e| e["event"] == "tool.failed")
    );
}
#[tokio::test]
async fn preflight_failure_cannot_claim_a_parent_from_another_run_in_the_same_session() {
    let f = Fixture::new();
    let run = f.run().await;
    f.parent(&run, &["cross"]);
    let s = f.state.service();
    {
        let mut store = s.inner.store.write();
        let session = store.sessions.get_mut(&run.session_id).unwrap();
        session
            .messages
            .iter_mut()
            .find(|m| m.role == "assistant")
            .unwrap()
            .run_id = Some("other-run".into());
    }
    assert!(
        s.persist_unstarted_tool_failures(&run.run_id, &context("cross", "search_files", true))
            .is_err()
    );
    assert!(
        !s.run_events(&run.run_id)
            .iter()
            .any(|e| e["event"] == "tool.failed")
    );
}
#[tokio::test]
async fn preflight_failure_persist_failure_stops_context_refresh_and_cancellation_denies_commit() {
    let f = Fixture::new();
    let run = f.run().await;
    f.parent(&run, &["persist", "cancel"]);
    let s = f.state.service();
    s.inner
        .persistence
        .as_ref()
        .unwrap()
        .inject_fail_after_partial_write();
    let mut ctx = context("persist", "search_files", true);
    ctx["session_id"] = json!(run.session_id);
    // Write-scoped failpoint: the failure must surface at the tool.failed
    // record write. The broad next-command failpoint would fail the guard's
    // own control reads first (fail-closed pin_required on unreadable
    // control state), before the record seam under test is reached.
    // Positive path drives the admitted run's own cancellation root: the
    // strict native guard rejects deadline-less callers before the
    // persist-failure seam is reached.
    let admitted_cancel = s
        .handle(&run.run_id)
        .expect("admitted run handle")
        .cancel
        .clone();
    let refreshed = s.refresh_provider_context(&run.run_id, &ctx, &admitted_cancel);
    assert_eq!(refreshed["ok"], false);
    assert_eq!(refreshed["error"]["code"], "tool_failure_persist_failed");
    // Strict-guard precedence: an elapsed caller deadline refuses with
    // deadline_elapsed (checked first), not the legacy cancelled mapping.
    let expired = s.refresh_provider_context(
        &run.run_id,
        &ctx,
        &RunCancellation::with_timeout(Duration::ZERO),
    );
    assert_eq!(expired["ok"], false);
    assert_eq!(expired["error"]["code"], "deadline_elapsed");
    assert!(
        !s.run_events(&run.run_id)
            .iter()
            .any(|e| e["event"] == "tool.failed")
    );
    s.handle(&run.run_id)
        .unwrap()
        .cancel
        .request(CancellationReason::Requested);
    assert!(
        s.persist_unstarted_tool_failures(&run.run_id, &context("cancel", "search_files", true))
            .is_err()
    );
}

/// P1-1 step-path regression: `commit_step`'s own final recheck must refuse a
/// successful tool step when a stop is accepted after its early recheck and
/// before the durable write. This is the single-event path, distinct from the
/// atomic result pair exercised by the integration races.
#[tokio::test]
async fn stop_in_the_step_prepublish_window_refuses_a_successful_tool_step() {
    let f = Fixture::new();
    let run = f.run().await;
    f.parent(&run, &["step-race"]);
    let s = f.state.service();
    let fired = Arc::new(AtomicBool::new(false));
    let stop_outcome = Arc::new(Mutex::new(None));
    let stop_service = Arc::clone(&s);
    let stop_run = run.run_id.clone();
    let fired_for_observer = Arc::clone(&fired);
    let outcome_for_observer = Arc::clone(&stop_outcome);
    s.inject_commit_prepublish_observer_for_test(Arc::new(move || {
        if !fired_for_observer.swap(true, Ordering::SeqCst) {
            *outcome_for_observer.lock().expect("stop outcome") = stop_service.stop(&stop_run);
        }
    }));
    let result = ToolResult::success("published", json!({ "length": 7 }));
    let committed = s.commit_tool_step(
        &run.run_id,
        "tool.completed",
        json!({
            "tool_call_id": "step-race",
            "name": "search_files",
            "ok": true
        }),
        Some(&result),
    );
    assert!(
        fired.load(Ordering::SeqCst),
        "the stop must be accepted in the step prepublish window"
    );
    assert_eq!(
        stop_outcome.lock().expect("stop outcome").as_deref(),
        Some("stopping"),
        "the stop must be accepted while the step is not yet durable"
    );
    assert!(
        committed.is_err(),
        "a stop accepted before the final durable write must refuse the step: {committed:?}"
    );
    assert!(
        !s.run_events(&run.run_id).iter().any(|event| {
            event["event"] == "tool.completed"
                && event["data"]["tool_call_id"].as_str() == Some("step-race")
        }),
        "the refused step must publish no tool.completed"
    );
    assert!(
        s.session_messages(&run.session_id)
            .iter()
            .all(|message| message["tool_call_id"].as_str() != Some("step-race")),
        "the refused step must write no tool_result message"
    );
}

/// Blocker 1: an elapsed absolute deadline that no one has recorded yet must be
/// frozen into the shared first-reason record before a late stop can take it.
/// The publication gate reads the clock first (as it does before a result
/// commit), then a stop arrives; the call settlement and the run terminal must
/// still report `deadline`. The pre-fix implementation let the stop rewrite the
/// open decision to `Requested`.
#[tokio::test]
async fn elapsed_deadline_is_frozen_before_a_late_stop_for_gate_settlement_and_terminal() {
    let f = Fixture::new();
    let run = f.run().await;
    let s = f.state.service();
    let handle = s.handle(&run.run_id).expect("admitted run handle");
    // The publication gate's winning-reason read, after the deadline elapsed.
    handle
        .cancel
        .set_deadline_for_test(Instant::now() - Duration::from_millis(1));
    assert_eq!(
        handle.cancel.settled_reason(),
        Some(CancellationReason::Deadline),
        "the publication gate must read the elapsed deadline"
    );
    // A stop accepted afterwards may flip the durable status but must not
    // rewrite the already frozen reason.
    assert_eq!(
        s.stop(&run.run_id).as_deref(),
        Some("stopping"),
        "the late stop is still accepted as a status transition"
    );
    assert_eq!(
        handle.cancel.requested(),
        Some(CancellationReason::Deadline),
        "a stop after an elapsed deadline must not become the recorded reason"
    );
    // Call settlement and run terminal project the same recorded decision.
    let settlement = handle_cancel_reason(&handle, "requested");
    assert_eq!(
        settlement, "deadline",
        "the call settlement must keep the frozen deadline reason"
    );
    s.finish_cancelled(&run.run_id, settlement).await;
    let terminal = s
        .run_events(&run.run_id)
        .into_iter()
        .find(|event| event["event"] == "run.cancelled")
        .expect("run.cancelled terminal");
    assert_eq!(
        terminal["data"]["reason"], "deadline",
        "the run terminal must commit the same frozen deadline reason"
    );
}

/// Cross-boundary deadline agreement: one frozen absolute deadline must be the
/// value the publication gate refuses a successful result on, the reason the
/// extension boundary settles a live call with, and the durable
/// `run.cancelled` reason. The earlier case above asserted the gate, the
/// settlement and the terminal through direct getter calls; this case drives
/// the real `commit_tool_step` gate, a prepared capability call settled through
/// `settle_call_terminal`, and the durable terminal event.
#[tokio::test]
async fn one_frozen_deadline_crosses_publication_gate_extension_call_terminal_and_terminal() {
    let f = Fixture::new();
    let run = f.run().await;
    f.parent(&run, &["deadline-cross"]);
    let s = f.state.service();
    let handle = s.handle(&run.run_id).expect("admitted run handle");
    let registry_identity = s
        .run_context(&run.run_id)
        .expect("admitted run context")
        .metadata["registry_identity"]
        .as_str()
        .expect("registry identity in the admitted context")
        .to_string();

    // Prepare a live call while the original clock is still open, exactly as
    // an extension call in flight would have been admitted.
    let (lifecycle, owner) = s
        .capability_lifecycle(&run.run_id)
        .expect("capability host must initialize for the live call");
    let prepared = lifecycle
        .prepare(
            &owner,
            crate::capabilities::PrepareMetadata {
                run_id: run.run_id.clone(),
                call_id: "deadline-cross".to_string(),
                tool_name: "search_files".to_string(),
                argument_digest: "digest".to_string(),
                registry_identity,
                risk_class: crate::capabilities::CapabilityRisk::Read,
                summary: "cross-boundary deadline".to_string(),
            },
        )
        .expect("open-clock prepare must succeed");
    assert!(
        matches!(
            prepared,
            crate::capabilities::PrepareOutcome::Execute { .. }
        ),
        "the call must really be open before the deadline: {prepared:?}"
    );

    // The absolute deadline elapses while that call is open. This records the
    // one first reason every boundary below must project.
    handle
        .cancel
        .set_deadline_for_test(Instant::now() - Duration::from_millis(1));

    // 1. Publication gate: the real successful-result commit reads the frozen
    //    decision and refuses; the getter is not the assertion.
    let refused = s.commit_tool_step(
        &run.run_id,
        "tool.completed",
        json!({
            "tool_call_id": "deadline-cross",
            "name": "search_files",
            "ok": true
        }),
        Some(&ToolResult::success("cross-boundary", json!({}))),
    );
    assert!(
        matches!(refused, Err(EventCommitError::Cancelled)),
        "the publication gate must refuse a successful result on the frozen deadline: {refused:?}"
    );

    // 2. Extension call-terminal settlement: the boundary converts the same
    //    recorded decision to `Deadline`, and the synthetic terminal receipt
    //    that settles the open call carries the deadline failure.
    let extension_reason =
        crate::runtime::extension_exec::settle_reason(handle.cancel.settled_reason());
    assert_eq!(
        extension_reason,
        Some(crate::runtime::extension_exec::ExtensionSettleReason::Deadline),
        "the extension boundary must settle from the same frozen deadline"
    );
    let deadline_result = json!(ToolResult::failure(
        "deadline_elapsed",
        "tool call deadline elapsed"
    ));
    let settlement = lifecycle
        .settle_call_terminal(
            "deadline-cross",
            crate::capabilities::CallTerminalRequest::Synthetic(&deadline_result),
        )
        .expect("the open call must settle at the terminal boundary");
    assert_eq!(
        settlement.decision,
        crate::capabilities::CallTerminalDecision::Interrupted,
        "an unpublished live call settles as an interrupt on its deadline: {settlement:?}"
    );
    let receipt = settlement.result.expect("synthetic deadline receipt");
    assert_eq!(
        receipt
            .result()
            .error
            .as_ref()
            .map(|error| error.code.as_str()),
        Some("deadline_elapsed"),
        "the call-terminal receipt must carry the deadline failure"
    );

    // 3. Durable run terminal: the same recorded decision names the event.
    let reason = handle_cancel_reason(&handle, "requested");
    assert_eq!(
        reason, "deadline",
        "the run terminal settlement must keep the frozen deadline"
    );
    s.finish_cancelled(&run.run_id, reason).await;
    let terminal = s
        .run_events(&run.run_id)
        .into_iter()
        .find(|event| event["event"] == "run.cancelled")
        .expect("run.cancelled terminal");
    assert_eq!(
        terminal["data"]["reason"], "deadline",
        "the durable terminal must commit the same deadline: {terminal}"
    );
    assert_eq!(
        handle.cancel.settled_reason(),
        Some(CancellationReason::Deadline),
        "all three boundaries must keep the one recorded deadline"
    );
}

/// Blocker 2: halt must publish its `ResourceClosed` request and its gateway
/// label in one atomic section. A reader that owns the label slot is exactly a
/// reader that arrived after the wake but before the label write in the old
/// order; in the fixed order halt cannot publish the request until the label
/// section is free.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn halt_publishes_the_resource_closed_request_and_label_together() {
    let f = Fixture::new();
    let run = f.run().await;
    let s = f.state.service();
    let handle = s.handle(&run.run_id).expect("admitted run handle");

    let wake_without_label = std::thread::scope(|scope| {
        let label = handle.cancel_reason.lock().expect("cancel reason lock");
        assert!(label.is_none(), "no cancellation label before halt");
        let halt = scope.spawn(|| s.halt());
        // In the old order halt requests the reason first, so the requested
        // record becomes visible while the label write is still blocked here.
        let deadline = Instant::now() + Duration::from_millis(500);
        let mut unlabelled = false;
        while Instant::now() < deadline {
            if handle.cancel.requested().is_some() {
                unlabelled = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        drop(label);
        halt.join().expect("halt thread");
        unlabelled
    });
    assert!(
        !wake_without_label,
        "halt must not publish the cancellation before its label exists"
    );
    let settlement = handle_cancel_reason(&handle, "requested");
    assert_eq!(
        settlement, "resource_closed",
        "the terminal reason must be resource_closed"
    );
    s.finish_cancelled(&run.run_id, settlement).await;
    let terminal = s
        .run_events(&run.run_id)
        .into_iter()
        .find(|event| event["event"] == "run.cancelled")
        .expect("run.cancelled terminal");
    assert_eq!(terminal["data"]["reason"], "resource_closed");
}
