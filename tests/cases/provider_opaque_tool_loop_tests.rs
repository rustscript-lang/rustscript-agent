//! Authenticated real RSS tool follow-up and retry without re-execution.
#![cfg(feature = "config-fixture")]
use super::provider_opaque_fixture;
use parking_lot::Mutex;
use provider_opaque_fixture::{FixtureHome, json_to_vm_value, vm_value_to_json};
use rustscript_agent::auth::oauth::ScriptedHttpsTransport;
use rustscript_agent::capabilities::{
    AllowAllApproval, ArtifactCapability, ArtifactLimits, CapabilityLifecycle, CapabilityOwner,
    DurableStarted, DurableToolLifecycle, FilesystemCapability, FilesystemLimits, LifecycleClock,
    LifecycleError, LifecycleLimits, NeverCancelled, ProcessCapability, ProcessLimits, SystemClock,
    TokenIssuer, UuidIssuer,
};
use rustscript_agent::gateway::AgentGatewayState;
use rustscript_agent::{
    AgentConfig, AgentGatewayConfig, AgentHostBridges, AgentRunner, RunCancellation,
    bundled_tool_registry,
};
use serde_json::{Value as JsonValue, json};
use std::{
    collections::HashMap,
    fs,
    path::PathBuf,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
const ID: &str = "synthetic-openai";
const ACCESS: &str = "SYNTHETIC_TOOL_LOOP_ACCESS";
const NOTE: &str = "actual filesystem result through authenticated followup";
const RUN_BUDGET: Duration = Duration::from_secs(30);
static TOOL_LOOP_MAIN_TEMPLATE_BUILDS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
static TOOL_LOOP_DISPATCH_TEMPLATE_BUILDS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

fn tool_loop_main_runner_template() -> &'static AgentRunner {
    static TEMPLATE: OnceLock<AgentRunner> = OnceLock::new();
    TEMPLATE.get_or_init(|| {
        TOOL_LOOP_MAIN_TEMPLATE_BUILDS.fetch_add(1, Ordering::SeqCst);
        let entry = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("rss/agent/main.rss");
        AgentRunner::from_file(&entry, AgentConfig::default()).expect("compile real main")
    })
}

fn tool_loop_dispatch_runner_template() -> &'static AgentRunner {
    static TEMPLATE: OnceLock<AgentRunner> = OnceLock::new();
    TEMPLATE.get_or_init(|| {
        TOOL_LOOP_DISPATCH_TEMPLATE_BUILDS.fetch_add(1, Ordering::SeqCst);
        AgentRunner::from_bundled_named(
            "rss/llm/provider_dispatch.rss",
            "dispatch",
            AgentConfig::default(),
        )
        .expect("compile real provider dispatcher")
    })
}

fn prepare_stateless_tools(entry: &std::path::Path) {
    static PREPARED: OnceLock<()> = OnceLock::new();
    PREPARED.get_or_init(|| {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("setup runtime for the in-memory embedding");
        let _entered = runtime.enter();
        // Prepare the same stateless dispatcher without admitting a run or
        // minting a tool pin. The embedding itself is not used for execution.
        AgentGatewayState::with_agent_file(AgentGatewayConfig::default(), entry)
            .expect("prepare real stateless tool dispatcher");
    });
}
#[derive(Default)]
struct ReadLifecycle {
    starts: AtomicU64,
    commits: AtomicU64,
    results: Mutex<HashMap<String, JsonValue>>,
}
impl DurableToolLifecycle for ReadLifecycle {
    fn assert_active_run(&self, _: &str) -> Result<(), LifecycleError> {
        Ok(())
    }
    fn prepare_parent(&self, _: &str, _: &str, _: &str) -> Result<(), LifecycleError> {
        Ok(())
    }
    fn replay_result(
        &self,
        _: &str,
        call_id: &str,
        _: &str,
    ) -> Result<Option<JsonValue>, LifecycleError> {
        Ok(self.results.lock().get(call_id).cloned())
    }
    fn commit_started(&self, record: &DurableStarted) -> Result<(), LifecycleError> {
        assert_eq!(record.tool_name, "read_file");
        self.starts.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
    fn commit_result(
        &self,
        call_id: &str,
        result: &JsonValue,
    ) -> Result<JsonValue, LifecycleError> {
        self.commits.fetch_add(1, Ordering::SeqCst);
        self.results
            .lock()
            .insert(call_id.to_string(), result.clone());
        Ok(result.clone())
    }
    fn interrupt(&self, _: &str) -> Result<(), LifecycleError> {
        Ok(())
    }
}
struct Workspace(PathBuf);
impl Workspace {
    fn new() -> Self {
        let root = PathBuf::from(
            std::env::var_os("RUSTSCRIPT_AGENT_TEST_TMP").expect("assigned test temp"),
        )
        .join(format!("authenticated-tool-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&root).expect("confined test workspace");
        fs::write(root.join("note.txt"), NOTE).expect("seed real file");
        Self(root)
    }
}
impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn tool_host(
    workspace: &Workspace,
    durable: Arc<ReadLifecycle>,
    identity: String,
) -> AgentHostBridges {
    let owner = CapabilityOwner::new("profile-loop", "session-loop", "run-loop").expect("owner");
    let clock = Arc::new(SystemClock);
    let deadline_ms = clock.now_ms() + RUN_BUDGET.as_millis() as u64;
    let lifecycle = Arc::new(
        CapabilityLifecycle::builder()
            .owner(owner.clone())
            .registry_identity(identity)
            .workspace(&workspace.0)
            .limits(LifecycleLimits {
                max_tool_calls: 8,
                max_output_bytes: 64 * 1024,
                max_summary_bytes: 256,
            })
            .deadline_ms(deadline_ms)
            .clock(clock)
            .tokens(Arc::new(UuidIssuer) as Arc<dyn TokenIssuer>)
            .durable(durable)
            .approval(Arc::new(AllowAllApproval))
            .cancellation(Arc::new(NeverCancelled))
            .build()
            .expect("native capability lifecycle"),
    );
    let filesystem = Arc::new(
        FilesystemCapability::new(
            lifecycle.as_ref().clone(),
            owner.clone(),
            FilesystemLimits::default(),
        )
        .expect("real filesystem"),
    );
    let processes = Arc::new(
        ProcessCapability::new(
            lifecycle.as_ref().clone(),
            owner.clone(),
            ProcessLimits::default(),
        )
        .expect("real process capability"),
    );
    let artifacts = Arc::new(
        ArtifactCapability::new(
            lifecycle.as_ref().clone(),
            owner.clone(),
            ArtifactLimits {
                max_object_bytes: 8 * 1024 * 1024,
                max_total_bytes: 64 * 1024 * 1024,
                max_objects: 64,
            },
        )
        .expect("real artifact capability"),
    );
    AgentHostBridges {
        lifecycle: Some(lifecycle),
        capability_owner: Some(owner),
        filesystem: Some(filesystem),
        processes: Some(processes),
        artifacts: Some(artifacts),
        // Standalone SDK fixture: there is no service admission/persistent pin.
        allow_stateless_pin: true,
        ..AgentHostBridges::default()
    }
}
fn run_tool_followup(retry: bool) {
    run_tool_followup_with_mode(retry, true);
}

fn run_tool_followup_with_mode(retry: bool, stateless: bool) {
    run_tool_followup_with_content(retry, stateless, false);
}

fn run_tool_followup_with_content(retry: bool, stateless: bool, omit_content: bool) {
    let home = FixtureHome::for_profile(
        "tool-followup",
        "openai",
        "https://api.openai.com/v1",
        ID,
        ACCESS,
    );
    let workspace = Workspace::new();
    let durable = Arc::new(ReadLifecycle::default());
    let transport = Arc::new(ScriptedHttpsTransport::new());
    let mut tool_response = json!({"id": "tool-model", "choices": [{"finish_reason": "tool_calls", "message": {
        "role": "assistant", "content": null, "tool_calls": [{"id": "read-1", "type": "function",
            "function": {"name": "read_file", "arguments": "{\"path\":\"note.txt\"}"}}]
    }}]});
    if omit_content {
        let removed = tool_response["choices"][0]["message"]
            .as_object_mut()
            .expect("assistant message")
            .remove("content");
        assert_eq!(removed, Some(JsonValue::Null));
    }
    transport.push_json(200, tool_response);
    if retry {
        transport.push_json(429, json!({"error": {"message": "rate limit", "type": "rate_limit_error", "code": "rate_limit_exceeded"}}));
    }
    transport.push_json(
        200,
        json!({"id": "done-model", "choices": [{"finish_reason": "stop", "message": {
            "role": "assistant", "content": "tool-followup answer"
        }}]}),
    );
    let entry = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("rss/agent/main.rss");
    let runner = tool_loop_main_runner_template().clone();
    let _dispatcher = tool_loop_dispatch_runner_template();
    if stateless {
        prepare_stateless_tools(&entry);
    }
    let factory = home.auth_factory(transport.clone());
    let registry = bundled_tool_registry().expect("real admitted tool registry");
    let context = json_to_vm_value(&json!({
        "profile_id": "profile-loop", "session_id": "session-loop", "run_id": "run-loop",
        "metadata": {"registry_identity": registry.identity()},
        "credential_id": ID, "provider": "openai", "model": "request-model", "tools": registry.snapshot().schemas(),
        "input": {"message": "read note.txt"}, "config": {"max_retries": 2},
        "limits": {"max_turns": 8, "max_tool_calls": 8}
    }));
    let mut bridges = tool_host(&workspace, durable.clone(), registry.identity().to_string());
    bridges.allow_stateless_pin = stateless;
    bridges.auth_host_factory = Some(factory);
    let runner = runner
        .with_host(bridges)
        .with_skip_sleep(true)
        .with_cancellation(RunCancellation::with_timeout(RUN_BUDGET));
    let decision = vm_value_to_json(&runner.run_with_context(context).unwrap_or_else(|error| {
        panic!(
            "actual tool loop decision: {error:?}; native sends={}, tool starts={}, tool commits={}",
            transport.take_sent().len(),
            durable.starts.load(Ordering::SeqCst),
            durable.commits.load(Ordering::SeqCst),
        )
    }));
    if !stateless {
        assert_eq!(decision["kind"], "run.failed");
        assert_eq!(decision["error"]["code"], "pinned_tool_missing");
        assert_eq!(durable.starts.load(Ordering::SeqCst), 0);
        assert_eq!(durable.commits.load(Ordering::SeqCst), 0);
        let sent = transport.take_sent();
        assert_eq!(
            sent.len(),
            1,
            "no provider followup after missing-pin denial"
        );
        assert_eq!(sent[0].url, "https://api.openai.com/v1/chat/completions");
        assert_eq!(
            sent[0].headers.get("authorization"),
            Some(&format!("Bearer {ACCESS}"))
        );
        assert_eq!(
            TOOL_LOOP_MAIN_TEMPLATE_BUILDS.load(Ordering::SeqCst),
            1,
            "stateless denial receives a fresh case runner from one fixed main template"
        );
        assert_eq!(
            TOOL_LOOP_DISPATCH_TEMPLATE_BUILDS.load(Ordering::SeqCst),
            1,
            "bundled dispatcher preparation is shared"
        );
        return;
    }
    assert_eq!(
        decision["kind"],
        json!("run.completed"),
        "public decision: {decision}"
    );
    assert_eq!(decision["answer"], json!("tool-followup answer"));
    assert_eq!(
        durable.starts.load(Ordering::SeqCst),
        1,
        "one actual admitted tool start; public decision: {decision}"
    );
    assert_eq!(
        durable.commits.load(Ordering::SeqCst),
        1,
        "one actual tool result committed"
    );
    let sent = transport.take_sent();
    assert_eq!(sent.len(), if retry { 3 } else { 2 });
    for request in &sent {
        assert_eq!(request.url, "https://api.openai.com/v1/chat/completions");
        assert_eq!(request.method, "POST");
        assert!(
            request
                .headers
                .get("authorization")
                .is_some_and(|v| v == &format!("Bearer {ACCESS}")),
            "native auth on every request"
        );
        assert!(
            !request.body.contains(ACCESS),
            "public wire must not contain access token"
        );
    }
    let followup: JsonValue = serde_json::from_str(&sent[1].body).expect("public followup JSON");
    let messages = followup["messages"].as_array().expect("followup messages");
    let results: Vec<_> = messages.iter().filter(|m| m["role"] == "tool").collect();
    assert_eq!(results.len(), 1, "one tool result in followup history");
    assert_eq!(results[0]["tool_call_id"], json!("read-1"));
    assert!(
        results[0]["content"]
            .as_str()
            .is_some_and(|v| v.contains(NOTE)),
        "real filesystem output forwarded"
    );
    let assistants: Vec<_> = messages
        .iter()
        .filter(|m| m["tool_calls"].is_array())
        .collect();
    assert_eq!(
        assistants.len(),
        1,
        "exactly one assistant tool-call entry in followup history"
    );
    let assistant = assistants[0];
    assert_eq!(assistant["role"], json!("assistant"));
    assert_eq!(
        assistant["tool_calls"]
            .as_array()
            .expect("tool calls array")
            .len(),
        1,
        "single tool call preserved"
    );
    assert_eq!(assistant["tool_calls"][0]["id"], json!("read-1"));
    assert_eq!(
        assistant["tool_calls"][0]["function"]["name"],
        json!("read_file")
    );
    for request in &sent {
        let wire: JsonValue = serde_json::from_str(&request.body).expect("public request JSON");
        assert_eq!(
            wire["model"],
            json!("request-model"),
            "requested model intent retained on every send"
        );
    }
    assert_ne!(
        sent[0].body, sent[1].body,
        "completed tool updates provider history"
    );
    if retry {
        assert_eq!(
            sent[1].body, sent[2].body,
            "retry retains exact completed tool history"
        );
    }
    for secret in [ACCESS, "SYNTHETIC_REFRESH_TOKEN", "host_home"] {
        assert!(
            !decision.to_string().contains(secret),
            "public decision must be sanitized"
        );
    }
    assert_eq!(
        TOOL_LOOP_MAIN_TEMPLATE_BUILDS.load(Ordering::SeqCst),
        1,
        "each follow-up case clones the same immutable main runner template"
    );
    assert_eq!(
        TOOL_LOOP_DISPATCH_TEMPLATE_BUILDS.load(Ordering::SeqCst),
        1,
        "fixed bundled dispatcher registration is prepared once"
    );
}
#[test]
fn authenticated_tool_read_reaches_real_provider_followup() {
    run_tool_followup(false);
}

#[test]
fn tool_call_without_content_reaches_real_provider_followup() {
    run_tool_followup_with_content(false, true, true);
}
#[test]
fn rate_limited_followup_keeps_tool_result_without_reexecution() {
    run_tool_followup(true);
}

#[test]
fn missing_pin_without_native_stateless_opt_in_fails_before_tool() {
    run_tool_followup_with_mode(false, false);
}
