//! Late original-clock close during cold recovery must settle as the original
//! typed cancellation, not as `tool_pin_unavailable`.
//!
//! The late cases admit a run, evict its handle and cached context, then enter
//! `run_worker`. The clock is still open when registry installation or the
//! managed binding read is entered. Only then does the fixture request the
//! original token. Already-stopped and already-expired cases are separate.

use super::*;
use crate::AgentGatewayState;
use crate::plugins::InstallAuthorization;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Condvar, Mutex};
use std::time::Duration;

const EMBEDDING_PACKAGE: &str = "org.rustscript.embedding.tools";
const WORDCOUNT_ID: &str = "org.example.tools.wordcount";

struct ColdExtensionRun {
    state: AgentGatewayState,
    service: Arc<AgentService>,
    provider: crate::ScriptedProvider,
    run_id: String,
}

fn phase_root(label: &str) -> PathBuf {
    let root =
        PathBuf::from(std::env::var_os("RUSTSCRIPT_AGENT_TEST_TMP").expect("assigned test temp"))
            .join(format!(
                "late-recovery-cancel-{label}-{}",
                Uuid::new_v4().simple()
            ));
    std::fs::create_dir_all(&root).expect("phase fixture dir");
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

fn write_package(dir: &Path) {
    std::fs::create_dir_all(dir).expect("package dir");
    let manifest = format!(
        "format: rustscript.plugin/v1\n\
id: {WORDCOUNT_ID}\n\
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
    std::fs::write(dir.join("manifest.yaml"), manifest).expect("manifest");
    std::fs::write(dir.join("run.rss"), wordcount_source()).expect("source");
    std::fs::write(
        dir.join("tool.yaml"),
        "name: wordcount\n\
description: graph A descriptor\n\
parameters:\n  \
type: object\n  \
additionalProperties: false\n  \
properties:\n    \
text:\n      \
type: string\n  \
required:\n    \
- text\n",
    )
    .expect("tool descriptor");
}

fn stop_turn() -> JsonValue {
    json!({
        "text": "done",
        "tool_calls": [],
        "usage": {"input_tokens": 1, "output_tokens": 1, "total_tokens": 2},
        "reasoning": "",
        "stop_reason": "stop"
    })
}

/// Admits one extension run and leaves the live handle in place. Callers
/// evict what the case under test must restore.
async fn cold_extension_run(label: &str) -> ColdExtensionRun {
    extension_run_at(phase_root(label)).await
}

fn ownership_phase_root(phase: &str) -> PathBuf {
    let root =
        PathBuf::from(std::env::var_os("RUSTSCRIPT_AGENT_TEST_TMP").expect("assigned test temp"))
            .join("restore-cache-ownership-fixtures")
            .join(phase)
            .join(Uuid::new_v4().simple().to_string());
    std::fs::create_dir_all(&root).expect("ownership phase fixture");
    root
}

async fn ownership_extension_run(phase: &str) -> ColdExtensionRun {
    extension_run_at(ownership_phase_root(phase)).await
}

async fn extension_run_at(root: PathBuf) -> ColdExtensionRun {
    let home = root.join("workspace-home");
    let workspace = root.join("workspace");
    let source = root.join("controlled-source");
    let dev = source.join("dev");
    let package = dev.join("wordcount");
    std::fs::create_dir_all(&home).expect("home");
    std::fs::create_dir_all(&workspace).expect("workspace");
    write_package(&package);
    let config_text = format!(
        "version: 1\n\
model:\n  \
provider: local-test\n  \
model: synthetic\n\
providers:\n  \
local-test:\n    \
protocol: codex-responses\n    \
base_url: https://127.0.0.1:1\n\
workspaces:\n  \
allowed_roots:\n    \
- '{}'\n  \
default: '{}'\n  \
named:\n    \
lifecycle: '{}'\n",
        workspace.display(),
        workspace.display(),
        workspace.display()
    );
    std::fs::write(home.join("config.yaml"), config_text).expect("workspace config");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for path in [&root, &home, &workspace, &source, &dev, &package] {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
                .expect("private fixture mode");
        }
    }
    let mut config = AgentGatewayConfig {
        bearer_token: Some("owner-control-token".into()),
        ..AgentGatewayConfig::default()
    };
    config.approvals.write = "allow".into();
    let auth = InstallAuthorization {
        admin: true,
        accepted_publishers: Vec::new(),
        unsigned_dev_space: Some(dev),
    };
    let state = AgentGatewayState::with_sqlite_path(config, root.join("gateway.sqlite"))
        .expect("sqlite state")
        .with_workspace_home(&home)
        .with_plugin_control(auth, source, "owner-space")
        .expect("plugin control");
    let service = state.service();
    let provider = crate::ScriptedProvider::new();
    provider.push_ok(stop_turn());
    service.inject_provider_host(Arc::new(provider.clone()));
    service
        .install_controlled_plugin(&json!({
            "package": "dev/wordcount",
            "deployment_space": "owner-space"
        }))
        .expect("install extension");
    let resolved = service
        .resolve_controlled_graph(&json!({
            "roots": [
                {"id": EMBEDDING_PACKAGE, "version": "1.0.0"},
                {"id": WORDCOUNT_ID, "version": "1.0.0"}
            ],
            "tool_package": EMBEDDING_PACKAGE,
            "extensions": [WORDCOUNT_ID],
            "deployment_space": "owner-space"
        }))
        .expect("resolve extension graph");
    let graph_id = resolved["graph_id"].as_str().expect("graph id").to_string();
    let prepared = service
        .prepare_controlled_graph(&graph_id)
        .expect("prepare extension graph");
    assert_eq!(prepared["executable"], true, "{prepared}");
    service
        .activate_controlled_graph(&json!({
            "graph_id": graph_id,
            "deployment_space": "owner-space",
            "expected_generation": 0
        }))
        .expect("activate extension graph");
    let admitted = service
        .admit_external_with_workspace_selector(
            AdmitRunRequest {
                input: json!({"message": "count restore"}),
                session_id: None,
                platform: "late-recovery-cancel".to_string(),
                ..AdmitRunRequest::default()
            },
            Some("name:lifecycle".to_string()),
        )
        .await
        .expect("admit original extension run");
    let run_id = admitted.run_id.clone();
    assert!(
        service.run_registry_snapshot(&run_id).is_some(),
        "admission must publish the original executable snapshot"
    );
    ColdExtensionRun {
        state,
        service,
        provider,
        run_id,
    }
}

fn evict_for_cold_restore(service: &AgentService, run_id: &str) {
    service.evict_run_handle(run_id);
    service.evict_cached_run_context(run_id);
    assert!(
        service.run_registry_snapshot(run_id).is_none(),
        "the worker must rebuild the snapshot; a warm cache would not exercise restore"
    );
}

fn clock_still_open(cancel: &RunCancellation) -> bool {
    cancel.requested().is_none() && !cancel.deadline_passed() && !cancel.has_deadline_overflow()
}

fn assert_requested_cancellation_without_pin(
    service: &AgentService,
    provider: &crate::ScriptedProvider,
    run_id: &str,
) {
    assert_cancellation_without_pin(service, provider, run_id, "requested");
}

fn assert_cancellation_without_pin(
    service: &AgentService,
    provider: &crate::ScriptedProvider,
    run_id: &str,
    reason: &str,
) {
    let events = service.run_events(run_id);
    let terminal = events.iter().rev().find(|event| {
        matches!(
            event["event"].as_str(),
            Some("run.cancelled" | "run.failed" | "run.completed")
        )
    });
    assert_eq!(
        terminal.and_then(|event| event["event"].as_str()),
        Some("run.cancelled"),
        "a closed original clock must settle cancelled, not tool_pin_unavailable: {events:?}"
    );
    assert_eq!(
        terminal.unwrap()["data"]["reason"],
        reason,
        "the first reason must be the original clock, not a pin fault: {events:?}"
    );
    assert!(
        events.iter().all(|event| event["event"] != "run.failed"),
        "pin, artifact, and binding faults must not be recorded after the clock closed: {events:?}"
    );
    assert_eq!(
        provider.call_count(),
        0,
        "a closed original clock must not publish a provider request"
    );
    if let Some(handle) = service.handle(run_id) {
        assert!(
            handle.pinned_tool.is_none(),
            "the restored handle must not keep an executable pin"
        );
    }
    assert!(
        service.run_registry_snapshot(run_id).is_none(),
        "restore must not install or leave a registry after the original clock closed"
    );
    let status = service
        .inner
        .store
        .read()
        .runs
        .get(run_id)
        .map(|run| run.status.clone());
    assert_eq!(status.as_deref(), Some("cancelled"));
}

#[tokio::test]
async fn late_original_cancel_at_registry_restore_settles_requested() {
    let fixture = cold_extension_run("registry").await;
    evict_for_cold_restore(&fixture.service, &fixture.run_id);
    let entered = Arc::new(AtomicBool::new(false));
    let open = Arc::new(AtomicBool::new(false));
    let entered_flag = Arc::clone(&entered);
    let open_flag = Arc::clone(&open);
    fixture
        .service
        .set_executable_registry_restore_observer_for_test(Some(Arc::new(move |cancel| {
            open_flag.store(clock_still_open(cancel), Ordering::SeqCst);
            entered_flag.store(true, Ordering::SeqCst);
            cancel.request(CancellationReason::Requested);
        })));
    Arc::clone(&fixture.service)
        .run_worker(fixture.run_id.clone(), String::new())
        .await;
    assert!(
        entered.load(Ordering::SeqCst),
        "restore must enter registry installation on the cold original run"
    );
    assert!(
        open.load(Ordering::SeqCst),
        "the original clock must still be open at registry entry; do not reuse an already-stopped fixture"
    );
    assert_requested_cancellation_without_pin(&fixture.service, &fixture.provider, &fixture.run_id);
    fixture.service.shutdown().await.expect("shutdown");
    drop(fixture.state);
}

#[tokio::test]
async fn late_original_cancel_at_binding_read_drops_registry() {
    let fixture = cold_extension_run("binding").await;
    evict_for_cold_restore(&fixture.service, &fixture.run_id);
    let entered = Arc::new(AtomicBool::new(false));
    let open = Arc::new(AtomicBool::new(false));
    let entered_flag = Arc::clone(&entered);
    let open_flag = Arc::clone(&open);
    let persistence = fixture
        .state
        .persistence()
        .expect("typed persistence for the original run");
    *persistence.managed_request_hook.lock().expect("hook") =
        Some(Arc::new(move |op, cancel, enqueue| {
            if op == "effect.run_binding" && !enqueue {
                open_flag.store(clock_still_open(cancel), Ordering::SeqCst);
                entered_flag.store(true, Ordering::SeqCst);
                cancel.request(CancellationReason::Requested);
            }
        }));
    Arc::clone(&fixture.service)
        .run_worker(fixture.run_id.clone(), String::new())
        .await;
    *persistence.managed_request_hook.lock().expect("hook") = None;
    assert!(
        entered.load(Ordering::SeqCst),
        "restore must enter the managed binding read on the cold original run"
    );
    assert!(
        open.load(Ordering::SeqCst),
        "the original clock must still be open at the binding read; do not reuse an already-stopped fixture"
    );
    assert_requested_cancellation_without_pin(&fixture.service, &fixture.provider, &fixture.run_id);
    fixture.service.shutdown().await.expect("shutdown");
    drop(fixture.state);
}

fn drop_admission_registry(service: &AgentService, run_id: &str) {
    // The deadline seam only rewrites the cached context. Drop the admission
    // snapshot in memory so restore cannot reuse it, without touching sqlite.
    service
        .inner
        .context_registries
        .lock()
        .expect("context registries lock")
        .remove(run_id);
}

// `revoke_graph` rejects this unsigned extension lock, so revocation is not
// forced through a store mutation.

#[tokio::test]
async fn already_expired_original_restores_as_deadline() {
    let fixture = cold_extension_run("expired").await;
    fixture
        .service
        .set_context_deadline_at_ms(&fixture.run_id, 1);
    drop_admission_registry(&fixture.service, &fixture.run_id);
    fixture.service.evict_run_handle(&fixture.run_id);
    Arc::clone(&fixture.service)
        .run_worker(fixture.run_id.clone(), String::new())
        .await;
    assert_cancellation_without_pin(
        &fixture.service,
        &fixture.provider,
        &fixture.run_id,
        "deadline",
    );
    fixture.service.shutdown().await.expect("shutdown");
    drop(fixture.state);
}

#[tokio::test]
async fn already_stopped_original_wins_over_elapsed_deadline() {
    let fixture = cold_extension_run("stopped").await;
    fixture
        .service
        .set_context_deadline_at_ms(&fixture.run_id, 1);
    assert_eq!(
        fixture.service.stop(&fixture.run_id).as_deref(),
        Some("stopping")
    );
    drop_admission_registry(&fixture.service, &fixture.run_id);
    fixture.service.evict_run_handle(&fixture.run_id);
    Arc::clone(&fixture.service)
        .run_worker(fixture.run_id.clone(), String::new())
        .await;
    assert_cancellation_without_pin(
        &fixture.service,
        &fixture.provider,
        &fixture.run_id,
        "requested",
    );
    fixture.service.shutdown().await.expect("shutdown");
    drop(fixture.state);
}

struct PublishGate {
    arrived: usize,
    release: bool,
}

struct ReleaseOnDrop(Arc<(Mutex<PublishGate>, Condvar)>);

impl Drop for ReleaseOnDrop {
    fn drop(&mut self) {
        let (lock, cv) = &*self.0;
        if let Ok(mut guard) = lock.lock() {
            guard.release = true;
            cv.notify_all();
        }
    }
}

fn wait_until_arrived(gate: &Arc<(Mutex<PublishGate>, Condvar)>, needed: usize) {
    let (lock, cv) = &**gate;
    let mut guard = lock.lock().expect("publish gate");
    while guard.arrived < needed {
        let (next, wait) = cv
            .wait_timeout(guard, Duration::from_secs(20))
            .expect("publish gate");
        guard = next;
        if wait.timed_out() && guard.arrived < needed {
            panic!(
                "restore candidates did not reach the publish barrier: arrived {} of {needed}",
                guard.arrived
            );
        }
    }
}

fn drop_published_registry(service: &AgentService, run_id: &str) {
    service
        .inner
        .context_registries
        .lock()
        .expect("context registries lock")
        .remove(run_id);
    assert!(
        service.run_registry_snapshot(run_id).is_none(),
        "the case must start from an evicted executable snapshot"
    );
}

fn assert_same_snapshot(
    service: &AgentService,
    run_id: &str,
    original: &crate::registry::ToolRegistrySnapshot,
) {
    let published = service
        .run_registry_snapshot(run_id)
        .expect("the winner snapshot must still be published");
    assert_eq!(
        published, *original,
        "only the winner's complete original snapshot may be published"
    );
    assert!(
        published.names().iter().any(|name| name == "wordcount"),
        "the winner snapshot must still carry the admitted extension"
    );
}

#[tokio::test]
async fn restore_cache_ownership_clock_close_before_publish_leaves_no_executable_snapshot() {
    let fixture = ownership_extension_run("clock-close-before-publish").await;
    evict_for_cold_restore(&fixture.service, &fixture.run_id);
    let entered = Arc::new(AtomicBool::new(false));
    let entered_flag = Arc::clone(&entered);
    fixture
        .service
        .set_restore_candidate_observer_for_test(Some(Arc::new(move |cancel| {
            assert!(
                clock_still_open(cancel),
                "the original clock must still be open when the candidate is prepared"
            );
            entered_flag.store(true, Ordering::SeqCst);
            cancel.request(CancellationReason::Requested);
        })));
    Arc::clone(&fixture.service)
        .run_worker(fixture.run_id.clone(), String::new())
        .await;
    assert!(
        entered.load(Ordering::SeqCst),
        "the production restore entry must reach the publish barrier"
    );
    assert_requested_cancellation_without_pin(&fixture.service, &fixture.provider, &fixture.run_id);
    if let Some(handle) = fixture.service.handle(&fixture.run_id) {
        assert!(
            handle.workspace_authority.is_none(),
            "a closed clock at publication must not publish workspace authority"
        );
        assert!(
            handle.native_disposition.is_none(),
            "a closed clock at publication must not publish a native pin"
        );
    }
    fixture.service.shutdown().await.expect("shutdown");
    drop(fixture.state);
}

#[tokio::test]
async fn restore_cache_ownership_binding_failure_leaves_no_candidate_registry() {
    let fixture = ownership_extension_run("binding-failure").await;
    evict_for_cold_restore(&fixture.service, &fixture.run_id);
    let entered = Arc::new(AtomicBool::new(false));
    let entered_flag = Arc::clone(&entered);
    let persistence = fixture
        .state
        .persistence()
        .expect("typed persistence for the original run");
    let fault = Arc::clone(&persistence);
    *persistence.managed_request_hook.lock().expect("hook") =
        Some(Arc::new(move |op, cancel, enqueue| {
            if op == "effect.run_binding" && !enqueue {
                assert!(
                    clock_still_open(cancel),
                    "the binding fault must happen while the original clock is still open"
                );
                entered_flag.store(true, Ordering::SeqCst);
                fault.inject_persist_failure();
            }
        }));
    Arc::clone(&fixture.service)
        .run_worker(fixture.run_id.clone(), String::new())
        .await;
    *persistence.managed_request_hook.lock().expect("hook") = None;
    assert!(
        entered.load(Ordering::SeqCst),
        "restore must reach the original binding read"
    );
    let events = fixture.service.run_events(&fixture.run_id);
    let terminal = events.iter().rev().find(|event| {
        matches!(
            event["event"].as_str(),
            Some("run.cancelled" | "run.failed" | "run.completed")
        )
    });
    assert_eq!(
        terminal.and_then(|event| event["event"].as_str()),
        Some("run.failed"),
        "an open-clock binding fault must fail closed: {events:?}"
    );
    assert_eq!(
        terminal.unwrap()["data"]["error_code"],
        "tool_pin_unavailable",
        "the binding fault must stay a pin rejection: {events:?}"
    );
    assert!(
        events.iter().all(|event| event["event"] != "run.cancelled"),
        "an open-clock binding fault must not be rewritten as cancellation: {events:?}"
    );
    assert_eq!(fixture.provider.call_count(), 0);
    assert!(
        fixture.service.handle(&fixture.run_id).is_none(),
        "a failed candidate must not publish a handle"
    );
    assert!(
        fixture
            .service
            .run_registry_snapshot(&fixture.run_id)
            .is_none(),
        "a failed candidate must not leave its executable registry behind"
    );
    fixture.service.shutdown().await.expect("shutdown");
    drop(fixture.state);
}

#[tokio::test]
async fn restore_cache_ownership_concurrent_restore_keeps_winner_snapshot() {
    let fixture = ownership_extension_run("concurrent-winner").await;
    let original = fixture
        .service
        .run_registry_snapshot(&fixture.run_id)
        .expect("admission snapshot");
    assert!(original.names().iter().any(|name| name == "wordcount"));
    evict_for_cold_restore(&fixture.service, &fixture.run_id);
    let gate = Arc::new((
        Mutex::new(PublishGate {
            arrived: 0,
            release: false,
        }),
        Condvar::new(),
    ));
    let _release = ReleaseOnDrop(Arc::clone(&gate));
    let observer_gate = Arc::clone(&gate);
    fixture
        .service
        .set_restore_candidate_observer_for_test(Some(Arc::new(move |cancel| {
            assert!(
                clock_still_open(cancel),
                "both candidates must still have an open original clock at the barrier"
            );
            let (lock, cv) = &*observer_gate;
            let mut guard = lock.lock().expect("publish gate");
            guard.arrived += 1;
            cv.notify_all();
            while !guard.release {
                guard = cv.wait(guard).expect("publish gate");
            }
        })));
    let spawn_restore = |service: Arc<AgentService>, run_id: String| {
        std::thread::spawn(move || {
            service
                .restore_handle_from_frozen_context(&run_id)
                .expect("production restore")
                .expect("restored handle")
        })
    };
    let first = spawn_restore(Arc::clone(&fixture.service), fixture.run_id.clone());
    let second = spawn_restore(Arc::clone(&fixture.service), fixture.run_id.clone());
    wait_until_arrived(&gate, 2);
    assert!(
        fixture
            .service
            .run_registry_snapshot(&fixture.run_id)
            .is_none(),
        "neither candidate may publish a registry before one wins the handle"
    );
    {
        let (lock, cv) = &*gate;
        let mut guard = lock.lock().expect("publish gate");
        guard.release = true;
        cv.notify_all();
    }
    let left = first.join().expect("first restore");
    let right = second.join().expect("second restore");
    assert!(
        Arc::ptr_eq(&left, &right),
        "concurrent restores of one run must retain a single handle"
    );
    assert!(
        left.pinned_tool.is_some(),
        "the winner must stay executable"
    );
    assert_same_snapshot(&fixture.service, &fixture.run_id, &original);
    let resumed = fixture
        .service
        .resume_context(&fixture.run_id)
        .expect("read-only resume");
    assert_eq!(resumed.run_id, fixture.run_id);
    assert_same_snapshot(&fixture.service, &fixture.run_id, &original);
    fixture.service.shutdown().await.expect("shutdown");
    drop(fixture.state);
}

#[tokio::test]
async fn restore_cache_ownership_loser_and_resume_do_not_replace_winner_snapshot() {
    let fixture = ownership_extension_run("loser-resume").await;
    let original = fixture
        .service
        .run_registry_snapshot(&fixture.run_id)
        .expect("admission snapshot");
    fixture.service.evict_run_handle(&fixture.run_id);
    drop_published_registry(&fixture.service, &fixture.run_id);
    assert!(
        fixture.service.run_context(&fixture.run_id).is_some(),
        "keep the cached context so the losing restore does not re-enter resume"
    );
    let winner = fixture
        .service
        .restore_handle_from_frozen_context(&fixture.run_id)
        .expect("winning restore")
        .expect("winning handle");
    assert!(winner.pinned_tool.is_some());
    assert_same_snapshot(&fixture.service, &fixture.run_id, &original);

    fixture
        .service
        .set_executable_registry_restore_observer_for_test(Some(Arc::new(|cancel| {
            assert!(clock_still_open(cancel));
            cancel.request(CancellationReason::Requested);
        })));
    let retained = fixture
        .service
        .restore_handle_from_frozen_context(&fixture.run_id)
        .expect("losing restore")
        .expect("retained winner");
    assert!(
        Arc::ptr_eq(&winner, &retained),
        "a losing candidate must not replace the winner handle"
    );
    assert!(
        retained.pinned_tool.is_some(),
        "a losing candidate must not strip the winner pin"
    );
    assert_same_snapshot(&fixture.service, &fixture.run_id, &original);

    drop_published_registry(&fixture.service, &fixture.run_id);
    fixture.service.evict_run_handle(&fixture.run_id);
    assert!(
        fixture.service.run_context(&fixture.run_id).is_some(),
        "keep the cached context so republish does not re-enter resume"
    );
    let entered = Arc::new(AtomicBool::new(false));
    let entered_flag = Arc::clone(&entered);
    let resume_gate = Arc::new((Mutex::new(false), Condvar::new()));
    let wait_gate = Arc::clone(&resume_gate);
    fixture
        .service
        .set_resume_context_observer_for_test(Some(Arc::new(move || {
            entered_flag.store(true, Ordering::SeqCst);
            let (lock, cv) = &*wait_gate;
            let mut guard = lock.lock().expect("resume gate");
            *guard = true;
            cv.notify_all();
            while *guard {
                guard = cv.wait(guard).expect("resume gate");
            }
        })));
    let service = Arc::clone(&fixture.service);
    let run_id = fixture.run_id.clone();
    let resume_thread = std::thread::spawn(move || {
        service.resume_context(&run_id).expect("read-only resume");
    });
    {
        let (lock, cv) = &*resume_gate;
        let mut guard = lock.lock().expect("resume gate");
        while !entered.load(Ordering::SeqCst) {
            let (next, wait) = cv
                .wait_timeout(guard, Duration::from_secs(20))
                .expect("resume gate");
            guard = next;
            if wait.timed_out() && !entered.load(Ordering::SeqCst) {
                *guard = false;
                cv.notify_all();
                drop(guard);
                resume_thread.join().ok();
                panic!("resume did not reach the read-only observation point");
            }
        }
    }
    let republished = fixture
        .service
        .restore_handle_from_frozen_context(&fixture.run_id)
        .expect("republish winner")
        .expect("winner handle");
    assert!(republished.pinned_tool.is_some());
    assert_same_snapshot(&fixture.service, &fixture.run_id, &original);
    {
        let (lock, cv) = &*resume_gate;
        let mut guard = lock.lock().expect("resume gate");
        *guard = false;
        cv.notify_all();
    }
    resume_thread.join().expect("resume thread");
    assert_same_snapshot(&fixture.service, &fixture.run_id, &original);
    assert!(
        fixture
            .service
            .handle(&fixture.run_id)
            .is_some_and(|handle| handle.pinned_tool.is_some()),
        "resume must not delete the winner handle"
    );
    fixture.service.shutdown().await.expect("shutdown");
    drop(fixture.state);
}
