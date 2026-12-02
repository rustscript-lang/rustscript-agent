//! ACP delegation policy contract: launch table, approval binding, durable
//! session pinning, cancellation and call settlement.
//!
//! Every test drives the real [`AcpDelegationPolicy`] against the real gateway
//! durable store, a real admitted RSS run, the production manual approval
//! endpoint and the independent `tests/fixtures/acp_policy` stdio harness. No
//! approval row is resolved through storage directly: the fixture waits for the
//! pending row, then calls the same `resolve_pending_approval` entry point the
//! HTTP and Telegram decision endpoints use, with an authenticated resolver.
//! Spawn counts come from the harness' own append-only spawn log.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rustscript_agent::acp::AcpStopReason;
use rustscript_agent::config::AgentGatewayConfig;
use rustscript_agent::config_file::ConfigFile;
use rustscript_agent::gateway::AgentGatewayState;
use rustscript_agent::gateway::build_agent_gateway_app;
use rustscript_agent::gateway::store::GatewayPersistence;
use rustscript_agent::service::acp_session_pins::{
    AcpApprovalWitness, AcpDelegationPolicy, AcpDelegationRequest, AcpDelegationResult,
    AcpDelegationScope, AcpDelegationStatus,
};
use rustscript_agent::service::{AgentService, TelegramApprovalPicker};
use rustscript_agent::{AdmitRunRequest, AdmittedRun, CancellationReason};
use serde_json::{Value, json};

#[path = "fixtures/acp_policy/build.rs"]
mod fixture_build;

static NEXT_TEST: AtomicU64 = AtomicU64::new(0);

struct Env {
    root: PathBuf,
    workspace: PathBuf,
    home: PathBuf,
    binary: PathBuf,
}

impl Env {
    fn new(label: &str) -> Self {
        let sequence = NEXT_TEST.fetch_add(1, Ordering::Relaxed);
        let base = std::env::var_os("RUSTSCRIPT_AGENT_TEST_TMP")
            .or_else(|| std::env::var_os("RUSTSCRIPT_AGENT_TEST_TMPDIR"))
            .or_else(|| std::env::var_os("TMPDIR"))
            .map(PathBuf::from)
            .expect("policy tests require an assigned temporary directory");
        let root = base.join(format!(
            "acp-policy-{label}-{}-{sequence}",
            std::process::id()
        ));
        fs::create_dir_all(&root).expect("create policy test root");
        let workspace = root.join("workspace");
        let home = root.join("home");
        fs::create_dir_all(&workspace).expect("create policy workspace");
        fs::create_dir_all(&home).expect("create policy home");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for path in [&root, &workspace, &home] {
                fs::set_permissions(path, fs::Permissions::from_mode(0o700))
                    .expect("restrict policy fixture directory");
            }
        }
        let workspace = fs::canonicalize(&workspace).expect("canonical workspace");
        let binary = binary_path();
        Self {
            root,
            workspace,
            home,
            binary,
        }
    }

    fn spawn_log(&self) -> PathBuf {
        self.root.join("spawn.log")
    }

    fn events(&self) -> PathBuf {
        self.root.join("events.jsonl")
    }

    fn store(&self) -> PathBuf {
        self.root.join("sessions.txt")
    }

    fn caps(&self) -> PathBuf {
        self.root.join("caps.txt")
    }

    fn db(&self) -> PathBuf {
        self.root.join("gateway.sqlite")
    }

    fn spawn_count(&self) -> usize {
        fs::read_to_string(self.spawn_log())
            .map(|contents| contents.lines().filter(|line| *line == "spawn").count())
            .unwrap_or(0)
    }

    fn set_caps(&self, caps: &str) {
        fs::write(self.caps(), caps).expect("write caps file");
    }

    fn recorded(&self, event: &str) -> usize {
        fs::read_to_string(self.events())
            .map(|contents| {
                contents
                    .lines()
                    .filter_map(|line| serde_json::from_str::<Value>(line).ok())
                    .filter(|value| value.get("event").and_then(Value::as_str) == Some(event))
                    .count()
            })
            .unwrap_or(0)
    }

    fn config(&self, harness_id: &str, extra_args: &[&str]) -> ConfigFile {
        self.config_multi(&[(harness_id, extra_args)])
    }

    fn config_limited(
        &self,
        output_bytes: usize,
        harness_id: &str,
        extra_args: &[&str],
    ) -> ConfigFile {
        let mut yaml = String::from("version: 1\n");
        yaml.push_str(&format!(
            "agent:\n  max_tool_output_bytes: {output_bytes}\n"
        ));
        yaml.push_str("workspaces:\n  allowed_roots:\n");
        yaml.push_str(&format!("    - '{}'\n", self.workspace.display()));
        yaml.push_str("acp_harnesses:\n");
        yaml.push_str(&format!("  - id: {harness_id}\n"));
        yaml.push_str(&format!("    command: '{}'\n", self.binary.display()));
        yaml.push_str("    args:\n");
        let base_args = [
            "--spawn-log".to_string(),
            self.spawn_log().display().to_string(),
            "--events".to_string(),
            self.events().display().to_string(),
            "--store".to_string(),
            self.store().display().to_string(),
            "--caps".to_string(),
            self.caps().display().to_string(),
        ];
        for arg in base_args
            .iter()
            .cloned()
            .chain(extra_args.iter().map(|arg| arg.to_string()))
        {
            yaml.push_str(&format!("      - '{arg}'\n"));
        }
        ConfigFile::from_str(&yaml).expect("limited policy config parses")
    }

    fn config_multi(&self, entries: &[(&str, &[&str])]) -> ConfigFile {
        let base_args = [
            "--spawn-log".to_string(),
            self.spawn_log().display().to_string(),
            "--events".to_string(),
            self.events().display().to_string(),
            "--store".to_string(),
            self.store().display().to_string(),
            "--caps".to_string(),
            self.caps().display().to_string(),
        ];
        let mut yaml = String::from("version: 1\n");
        yaml.push_str("workspaces:\n  allowed_roots:\n");
        yaml.push_str(&format!("    - '{}'\n", self.workspace.display()));
        yaml.push_str("acp_harnesses:\n");
        for (harness_id, extra_args) in entries {
            yaml.push_str(&format!("  - id: {harness_id}\n"));
            yaml.push_str(&format!("    command: '{}'\n", self.binary.display()));
            yaml.push_str("    args:\n");
            for arg in base_args
                .iter()
                .cloned()
                .chain(extra_args.iter().map(|arg| arg.to_string()))
            {
                yaml.push_str(&format!("      - '{arg}'\n"));
            }
        }
        ConfigFile::from_str(&yaml).expect("policy config parses")
    }
}

fn assigned_tmp_binary() -> PathBuf {
    let base = std::env::var_os("RUSTSCRIPT_AGENT_TEST_TMP")
        .or_else(|| std::env::var_os("RUSTSCRIPT_AGENT_TEST_TMPDIR"))
        .or_else(|| std::env::var_os("TMPDIR"))
        .map(PathBuf::from)
        .expect("policy tests require an assigned temporary directory");
    base.join(format!("acp-policy-agent-{}", std::process::id()))
}

fn binary_path() -> PathBuf {
    static BINARY: OnceLock<PathBuf> = OnceLock::new();
    BINARY
        .get_or_init(|| {
            let path = assigned_tmp_binary();
            fixture_build::compile_policy_agent(&path);
            path
        })
        .clone()
}

fn write_policy_home(env: &Env, reviewer: &str) {
    fs::write(
            env.home.join("config.yaml"),
            format!(
                "version: 1\nmodel:\n  provider: local-test\n  model: synthetic\nproviders:\n  local-test:\n    protocol: codex-responses\n    base_url: https://127.0.0.1:1\nworkspaces:\n  allowed_roots:\n    - '{}'\n  default: '{}'\napprovals:\n  reviewer: {reviewer}\n",
                env.workspace.display(),
                env.workspace.display()
            ),
        )
        .expect("write policy home config");
}

/// One real gateway, one admitted-run factory and the installed policy.
struct Runtime<'a> {
    #[allow(dead_code)]
    env: &'a Env,
    state: AgentGatewayState,
    service: Arc<AgentService>,
    policy: AcpDelegationPolicy,
}

impl<'a> Runtime<'a> {
    fn open(env: &'a Env) -> Self {
        Self::open_with(env, env.config("fixture", &[]), "user")
    }

    fn open_with(env: &'a Env, config: ConfigFile, reviewer: &str) -> Self {
        write_policy_home(env, reviewer);
        let mut gateway_config = AgentGatewayConfig::default();
        gateway_config.approvals.reviewer = Some(reviewer.to_string());
        let state = AgentGatewayState::with_sqlite_path(gateway_config, env.db())
            .expect("open isolated gateway state")
            .with_workspace_home(&env.home);
        let service = state.service();
        let persistence = state.persistence().expect("persistence");
        let policy = AcpDelegationPolicy::install(&config, persistence, service.clone())
            .expect("install policy")
            .expect("configured policy");
        Self {
            env,
            state,
            service,
            policy,
        }
    }

    async fn open_run(&self, session: Option<&str>) -> AdmittedRun {
        self.service
            .admit_external_with_workspace_selector(
                AdmitRunRequest {
                    input: json!({"message": "delegation policy fixture"}),
                    session_id: session.map(str::to_string),
                    ..Default::default()
                },
                None,
            )
            .await
            .expect("admit live fixture run")
    }

    fn persistence(&self) -> Arc<GatewayPersistence> {
        self.state.persistence().expect("persistence")
    }

    /// A state that also exposes the real bearer-authenticated HTTP API.
    fn open_http(env: &'a Env, reviewer: &str, token: &str) -> (Self, String) {
        write_policy_home(env, reviewer);
        let mut gateway_config = AgentGatewayConfig::default();
        gateway_config.approvals.reviewer = Some(reviewer.to_string());
        gateway_config.bearer_token = Some(token.to_string());
        let state = AgentGatewayState::with_sqlite_path(gateway_config, env.db())
            .expect("open isolated gateway state")
            .with_workspace_home(&env.home);
        let service = state.service();
        let persistence = state.persistence().expect("persistence");
        let policy =
            AcpDelegationPolicy::install(&env.config("fixture", &[]), persistence, service.clone())
                .expect("install policy")
                .expect("configured policy");
        let app = build_agent_gateway_app(state.clone());
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("http listener");
        listener
            .set_nonblocking(true)
            .expect("nonblocking listener");
        let address = listener.local_addr().expect("http address");
        let runtime = tokio::runtime::Handle::current();
        std::thread::spawn(move || {
            runtime.block_on(async move {
                let listener = tokio::net::TcpListener::from_std(listener).expect("tokio listener");
                axum::serve(listener, app).await.expect("serve policy api");
            });
        });
        (
            Self {
                env,
                state,
                service,
                policy,
            },
            address.to_string(),
        )
    }

    async fn finish(&self, run: &AdmittedRun) {
        self.persistence()
            .run_transition(&json!({
                "run_id": run.run_id,
                "from_status": "running",
                "to_status": "completed",
                "error_code": "",
                "error_message": "",
                "recovery_reason": "",
                "now_ms": now_ms(),
            }))
            .expect("settle fixture run");
        self.service.mark_terminal(&run.run_id);
    }

    async fn challenge(
        &self,
        run: &AdmittedRun,
        scope: &AcpDelegationScope,
        request: &AcpDelegationRequest,
    ) -> rustscript_agent::service::acp_session_pins::AcpApprovalChallenge {
        let challenge = self
            .policy
            .request_approval(scope, request)
            .await
            .expect("approval challenge");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
        loop {
            let rows = self
                .service
                .pending_approvals(&run.run_id, Some(&run.session_id))
                .expect("pending approvals");
            if rows
                .iter()
                .any(|row| row["approval_id"].as_str() == Some(challenge.approval_id.as_str()))
            {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "the manual approval surface never published the pending row"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        challenge
    }

    async fn approve(
        &self,
        run: &AdmittedRun,
        scope: &AcpDelegationScope,
        request: &AcpDelegationRequest,
    ) -> AcpApprovalWitness {
        let challenge = self.challenge(run, scope, request).await;
        self.service
            .resolve_pending_approval(
                &run.run_id,
                &challenge.approval_id,
                "approved",
                "http-bearer",
                Some(&run.session_id),
            )
            .expect("real manual approval entry");
        AcpApprovalWitness::new(challenge.approval_id)
    }

    async fn delegate_approved(
        &self,
        run: &AdmittedRun,
        call_id: &str,
        task: &str,
    ) -> AcpDelegationResult {
        let scope = scope(run, call_id);
        let request = request("fixture", task);
        let witness = self.approve(run, &scope, &request).await;
        self.policy.delegate(&scope, &request, &witness).await
    }
}

// Run only fixture-owned SQL against the gateway's actual SQLite database,
// through the same SQLite host used by storage.rss.
#[cfg(feature = "workspace-io-fault")]
fn fixture_sql(env: &Env, sql: &str) {
    fixture_sql_at(&env.root, sql);
}

#[cfg(feature = "workspace-io-fault")]
fn fixture_sql_at(root: &std::path::Path, sql: &str) {
    use rustscript_agent::runtime::{AgentConfig, AgentRunner};
    let source = format!(
        r#"
use sqlite;
pub fn run(input: int) -> bool {{
    let opts: SqliteOpenOptions = {{ path: Some("gateway.sqlite"), mode: Some("read_write") }};
    let db = sqlite::open(opts);
    sqlite::execute(&db, {}, []);
    sqlite::close(db);
    true
}}
"#,
        serde_json::to_string(sql).expect("quote fixture SQL")
    );
    let runner = AgentRunner::from_source(&source, AgentConfig::default().with_sqlite_root(root))
        .expect("fixture SQL compiles");
    runner
        .run_with_context(rustscript_vm::Value::Int(0))
        .expect("fixture SQL succeeds");
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as i64)
        .unwrap_or_default()
}

fn scope(run: &AdmittedRun, call_id: &str) -> AcpDelegationScope {
    AcpDelegationScope {
        run_id: run.run_id.clone(),
        session_id: run.session_id.clone(),
        tool_call_id: call_id.to_string(),
    }
}

fn request(harness_id: &str, task: &str) -> AcpDelegationRequest {
    AcpDelegationRequest {
        harness_id: harness_id.to_string(),
        task: task.to_string(),
    }
}

fn pin_document(persistence: &GatewayPersistence, session_id: &str) -> Value {
    let rows = persistence.session_get(session_id).expect("session read");
    let row = rows["rows"][0].as_array().expect("session row");
    let metadata = row
        .get(13)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    serde_json::from_str::<Value>(&metadata)
        .ok()
        .and_then(|value| value.get("acp_delegation").cloned())
        .unwrap_or(Value::Null)
}

fn approval_row(persistence: &GatewayPersistence, approval_id: &str) -> Vec<Value> {
    persistence
        .approval_get(approval_id)
        .expect("approval row read")
        .get("rows")
        .and_then(Value::as_array)
        .and_then(|rows| rows.first())
        .and_then(Value::as_array)
        .cloned()
        .expect("approval row")
}

async fn wait_for(mut condition: impl FnMut() -> bool, label: &str) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    while !condition() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {label}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn session_row(persistence: &GatewayPersistence, session_id: &str) -> Vec<Value> {
    persistence
        .session_get(session_id)
        .expect("session read")
        .get("rows")
        .and_then(Value::as_array)
        .and_then(|rows| rows.first())
        .and_then(Value::as_array)
        .cloned()
        .expect("session row")
}

fn edit_fixture_pin(
    persistence: &GatewayPersistence,
    session_id: &str,
    edit: impl FnOnce(&mut Value),
) {
    let row = session_row(persistence, session_id);
    let mut doc = pin_document(persistence, session_id);
    let expected_version = doc["version"].as_i64().expect("document version");
    let pin = &mut doc["pins"]["fixture"];
    assert_eq!(pin["phase"], "bound");
    assert!(pin["active"].is_null());
    edit(pin);
    doc["version"] = json!(expected_version + 1);
    let cas = persistence
        .session_acp_delegation_cas(&json!({
            "session_id": session_id,
            "owner": row[6],
            "created_at_ms": row[15],
            "expected_version": expected_version,
            "lease_path": "",
            "lease_call": "",
            "document_json": serde_json::to_string(&doc).expect("document"),
            "now_ms": now_ms(),
        }))
        .expect("edit fixture pin through the durable store");
    assert_eq!(cas["applied"], true);
}

/// Delete and recreate the same session id with the same owner but a new
/// durable creation identity.
fn replace_session(persistence: &GatewayPersistence, session_id: &str) {
    let row = session_row(persistence, session_id);
    let text = |index: usize| row[index].as_str().unwrap_or_default().to_string();
    let created_at_ms = row[15].as_i64().unwrap_or_default();
    persistence
        .session_delete(session_id)
        .expect("delete original session");
    persistence
        .session_create(&json!({
            "id": session_id,
            "profile": text(1),
            "platform": text(2),
            "account_id": text(3),
            "chat_id": text(4),
            "thread_id": text(5),
            "user_id": text(6),
            "generation": 1,
            "system_prompt": "",
            "model": "",
            "provider": "",
            "toolset_hash": "",
            "metadata_json": "{}",
            "title": "",
            "end_reason": "",
            "now_ms": created_at_ms + 1,
        }))
        .expect("recreate session with a new identity");
}

/// Change the durable owner of an already admitted session without changing its
/// id, so the in-memory admission state still knows the session.
fn reown_session(persistence: &GatewayPersistence, session_id: &str, owner: &str) {
    let row = session_row(persistence, session_id);
    let text = |index: usize| row[index].as_str().unwrap_or_default().to_string();
    let created_at_ms = row[15].as_i64().unwrap_or_default();
    persistence
        .session_delete(session_id)
        .expect("delete session for reown");
    persistence
        .session_create(&json!({
            "id": session_id,
            "profile": text(1),
            "platform": text(2),
            "account_id": text(3),
            "chat_id": text(4),
            "thread_id": text(5),
            "user_id": owner,
            "generation": 1,
            "system_prompt": "",
            "model": "",
            "provider": "",
            "toolset_hash": "",
            "metadata_json": "{}",
            "title": "",
            "end_reason": "",
            "now_ms": created_at_ms + 1,
        }))
        .expect("reown session");
}

async fn raw_http(
    address: &str,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: &str,
) -> (u16, String) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::TcpStream::connect(address)
        .await
        .expect("connect policy api");
    let authorization = token
        .map(|token| format!("Authorization: Bearer {token}\r\n"))
        .unwrap_or_default();
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: {address}\r\n{authorization}\
         Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream
        .write_all(request.as_bytes())
        .await
        .expect("write policy api request");
    let mut response = Vec::new();
    stream
        .read_to_end(&mut response)
        .await
        .expect("read policy api response");
    let response = String::from_utf8_lossy(&response).to_string();
    let status = response
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .unwrap_or_default();
    (status, response)
}

#[tokio::test]
async fn default_config_installs_no_policy_and_unknown_ids_never_spawn() {
    let env = Env::new("default-off");
    let plain = ConfigFile::from_str("version: 1\n").expect("default config");
    let state = AgentGatewayState::with_sqlite_path(AgentGatewayConfig::default(), env.db())
        .expect("open isolated gateway state");
    let service = state.service();
    let persistence = state.persistence().expect("persistence");
    assert!(
        AcpDelegationPolicy::install(&plain, persistence.clone(), service.clone())
            .expect("install default")
            .is_none(),
        "an empty table must leave the capability disabled"
    );
    assert!(
        service.acp_delegation().is_none(),
        "the default capability is not installed"
    );
    drop(state);

    let runtime = Runtime::open(&env);
    let run = runtime.open_run(None).await;
    let unknown = runtime
        .policy
        .delegate(
            &scope(&run, "call-1"),
            &request("missing", "task"),
            &AcpApprovalWitness::new("approval"),
        )
        .await;
    assert_eq!(unknown.status, AcpDelegationStatus::Denied);
    assert_eq!(unknown.code, Some("acp_harness_unknown"));
    assert_eq!(env.spawn_count(), 0, "no refusal may spawn a harness");
}

#[tokio::test]
async fn unapproved_denied_and_unbound_calls_never_spawn() {
    let env = Env::new("refusals");
    let runtime = Runtime::open(&env);
    let run = runtime.open_run(None).await;

    // Pending (never resolved) approval, created through the real surface.
    let pending_scope = scope(&run, "call-pending");
    let challenge = runtime
        .challenge(&run, &pending_scope, &request("fixture", "pending task"))
        .await;
    let pending = runtime
        .policy
        .delegate(
            &pending_scope,
            &request("fixture", "pending task"),
            &AcpApprovalWitness::new(challenge.approval_id.clone()),
        )
        .await;
    assert_eq!(pending.status, AcpDelegationStatus::Denied);
    assert_eq!(pending.code, Some("acp_approval_mismatch"));
    runtime
        .service
        .resolve_pending_approval(
            &run.run_id,
            &challenge.approval_id,
            "denied",
            "http-bearer",
            Some(&run.session_id),
        )
        .expect("close the pending row before the next decision");

    // Explicitly denied through the real decision endpoint.
    let denied_scope = scope(&run, "call-denied");
    let challenge = runtime
        .challenge(&run, &denied_scope, &request("fixture", "denied task"))
        .await;
    runtime
        .service
        .resolve_pending_approval(
            &run.run_id,
            &challenge.approval_id,
            "denied",
            "http-bearer",
            Some(&run.session_id),
        )
        .expect("deny through the manual surface");
    let denied = runtime
        .policy
        .delegate(
            &denied_scope,
            &request("fixture", "denied task"),
            &AcpApprovalWitness::new(challenge.approval_id),
        )
        .await;
    assert_eq!(denied.status, AcpDelegationStatus::Denied);
    assert_eq!(denied.code, Some("acp_approval_mismatch"));

    // An unknown run has no authoritative facts and can neither ask nor launch.
    let persistence = runtime.persistence();
    persistence
        .session_create(&json!({
            "id": "session-unbound",
            "profile": "default",
            "platform": "policy-fixture",
            "account_id": "session-unbound",
            "chat_id": "7",
            "thread_id": "",
            "user_id": "owner-1",
            "generation": 1,
            "system_prompt": "",
            "model": "policy-model",
            "provider": "policy-provider",
            "toolset_hash": "policy-tools",
            "metadata_json": "{}",
            "title": "",
            "end_reason": "",
            "now_ms": 1_700_000_000_000_i64,
        }))
        .expect("seed unbound session");
    let unbound_scope = AcpDelegationScope {
        run_id: "run-unbound".to_string(),
        session_id: "session-unbound".to_string(),
        tool_call_id: "call-unbound".to_string(),
    };
    let refusal = runtime
        .policy
        .delegate(
            &unbound_scope,
            &request("fixture", "x"),
            &AcpApprovalWitness::new("approval"),
        )
        .await;
    assert_eq!(refusal.status, AcpDelegationStatus::Denied);
    assert_eq!(refusal.code, Some("acp_run_inactive"));
    assert_eq!(env.spawn_count(), 0, "refusals must not spawn");
}

#[tokio::test]
async fn preview_shows_the_complete_task_or_refuses_before_approval() {
    let env = Env::new("preview");
    let runtime = Runtime::open(&env);
    let run = runtime.open_run(None).await;
    let text = "task-body-".to_string() + &"x".repeat(200);
    let challenge = runtime
        .challenge(
            &run,
            &scope(&run, "call-preview"),
            &request("fixture", &text),
        )
        .await;
    assert!(
        challenge.preview.contains(&text),
        "the preview must repeat every submitted byte: {challenge:?}"
    );
    assert!(challenge.preview.contains("create a new external session"));
    assert!(challenge.preview.contains("does not sandbox"));

    // A task that cannot fit the bounded approval preview is refused before a
    // row exists, never approved over a truncated body.
    let oversized = "y".repeat(2500);
    let refusal = runtime
        .policy
        .request_approval(
            &scope(&run, "call-oversized"),
            &request("fixture", &oversized),
        )
        .await
        .expect_err("truncated previews must be refused");
    assert_eq!(refusal.code(), "acp_approval_preview_unavailable");
    let rows = runtime
        .service
        .pending_approvals(&run.run_id, Some(&run.session_id))
        .expect("pending approvals");
    assert_eq!(rows.len(), 1, "only the complete preview produced a row");
    assert_eq!(env.spawn_count(), 0);
}

#[tokio::test]
async fn first_call_creates_and_later_calls_restore_the_same_session() {
    let env = Env::new("create-restore");
    let runtime = Runtime::open(&env);
    let first_run = runtime.open_run(None).await;
    let first_scope = scope(&first_run, "call-1");
    let first_witness = runtime
        .approve(&first_run, &first_scope, &request("fixture", "first"))
        .await;
    let first = runtime
        .policy
        .delegate(&first_scope, &request("fixture", "first"), &first_witness)
        .await;
    assert_eq!(first.status, AcpDelegationStatus::Completed, "{first:?}");
    assert_eq!(first.text, "ctx=0;reply=policy-reply");
    assert_eq!(
        first.stop_reason,
        Some(rustscript_agent::acp::AcpStopReason::EndTurn)
    );
    assert!(!first.replayed);

    let persistence = runtime.persistence();
    let doc = pin_document(&persistence, &first_run.session_id);
    let pin = &doc["pins"]["fixture"];
    let bound_id = pin["external_session_id"].as_str().expect("bound id");
    assert!(!bound_id.is_empty());
    assert_eq!(pin["phase"], "bound");
    assert!(pin["active"].is_null());
    runtime.finish(&first_run).await;

    let second_run = runtime.open_run(Some(&first_run.session_id)).await;
    let second_scope = scope(&second_run, "call-2");
    let second_witness = runtime
        .approve(&second_run, &second_scope, &request("fixture", "second"))
        .await;
    let second = runtime
        .policy
        .delegate(
            &second_scope,
            &request("fixture", "second"),
            &second_witness,
        )
        .await;
    assert_eq!(second.status, AcpDelegationStatus::Completed, "{second:?}");
    assert_eq!(
        second.text, "ctx=1;reply=policy-reply",
        "the restored session must see the earlier task"
    );
    assert_eq!(env.spawn_count(), 2);
    assert_eq!(env.recorded("session/new"), 1);
    assert_eq!(env.recorded("session/resume"), 1);
    let doc = pin_document(&persistence, &first_run.session_id);
    assert_eq!(
        doc["pins"]["fixture"]["external_session_id"].as_str(),
        Some(bound_id),
        "the same external ID must be reused"
    );
}

#[tokio::test]
async fn settled_call_replays_only_the_identical_request_without_spawning() {
    let env = Env::new("replay");
    let runtime = Runtime::open(&env);
    let run = runtime.open_run(None).await;
    let call_scope = scope(&run, "call-1");
    let witness = runtime
        .approve(&run, &call_scope, &request("fixture", "once"))
        .await;
    let first = runtime
        .policy
        .delegate(&call_scope, &request("fixture", "once"), &witness)
        .await;
    assert_eq!(first.status, AcpDelegationStatus::Completed);
    assert_eq!(
        runtime
            .policy
            .call_settlement(&run.session_id, "call-1")
            .await
            .expect("settlement"),
        rustscript_agent::effects::DelegationSettlement::Settled
    );
    assert_eq!(
        runtime
            .policy
            .call_settlement(&run.session_id, "never-used")
            .await
            .expect("settlement"),
        rustscript_agent::effects::DelegationSettlement::NotStarted
    );
    let spawns = env.spawn_count();
    let replay = runtime
        .policy
        .delegate(&call_scope, &request("fixture", "once"), &witness)
        .await;
    assert!(replay.replayed);
    assert_eq!(replay.status, first.status);
    assert_eq!(replay.text, first.text);

    // A different task or approval identity is not a replay and is never
    // re-executed under the old call identity.
    let mismatch = runtime
        .policy
        .delegate(&call_scope, &request("fixture", "different"), &witness)
        .await;
    assert_eq!(mismatch.status, AcpDelegationStatus::Denied);
    assert_eq!(mismatch.code, Some("acp_call_mismatch"));
    assert_eq!(
        env.spawn_count(),
        spawns,
        "a settled call must never re-spawn"
    );
}

#[tokio::test]
async fn gateway_restart_restores_the_durable_binding() {
    let env = Env::new("restart");
    let first_session;
    {
        let runtime = Runtime::open(&env);
        let run = runtime.open_run(None).await;
        first_session = run.session_id.clone();
        let call_scope = scope(&run, "call-1");
        let witness = runtime
            .approve(&run, &call_scope, &request("fixture", "before"))
            .await;
        let result = runtime
            .policy
            .delegate(&call_scope, &request("fixture", "before"), &witness)
            .await;
        assert_eq!(result.status, AcpDelegationStatus::Completed);
    }
    let runtime = Runtime::open(&env);
    // A fresh admitted run in the same RSS session must restore the persisted
    // external ID; process identity and any in-memory sequence are irrelevant.
    let run = runtime.open_run(Some(&first_session)).await;
    let call_scope = scope(&run, "call-2");
    let witness = runtime
        .approve(&run, &call_scope, &request("fixture", "after"))
        .await;
    let result = runtime
        .policy
        .delegate(&call_scope, &request("fixture", "after"), &witness)
        .await;
    assert_eq!(result.status, AcpDelegationStatus::Completed, "{result:?}");
    assert_eq!(result.text, "ctx=1;reply=policy-reply");
    assert_eq!(env.recorded("session/new"), 1);
    assert_eq!(env.recorded("session/resume"), 1);
}

#[tokio::test]
async fn restore_failure_never_creates_a_new_session() {
    let env = Env::new("restore-failure");
    let runtime = Runtime::open(&env);
    let first_run = runtime.open_run(None).await;
    let first_scope = scope(&first_run, "call-1");
    let witness = runtime
        .approve(&first_run, &first_scope, &request("fixture", "a"))
        .await;
    runtime
        .policy
        .delegate(&first_scope, &request("fixture", "a"), &witness)
        .await;
    // Forget the peer session: the restore request is now rejected.
    fs::write(env.store(), "").expect("clear peer store");
    runtime.finish(&first_run).await;
    let second_run = runtime.open_run(Some(&first_run.session_id)).await;
    let second_scope = scope(&second_run, "call-2");
    let witness = runtime
        .approve(&second_run, &second_scope, &request("fixture", "b"))
        .await;
    let result = runtime
        .policy
        .delegate(&second_scope, &request("fixture", "b"), &witness)
        .await;
    assert_eq!(result.status, AcpDelegationStatus::Failed);
    assert_eq!(result.code, Some("acp_session_restore_failed"));
    assert_eq!(env.recorded("session/new"), 1, "no silent new session");
    assert_eq!(env.recorded("session/load"), 0, "no silent load fallback");
}

#[tokio::test]
async fn missing_restore_capability_reports_unsupported_without_new_session() {
    let env = Env::new("no-restore");
    let runtime = Runtime::open(&env);
    let first_run = runtime.open_run(None).await;
    let first_scope = scope(&first_run, "call-1");
    let witness = runtime
        .approve(&first_run, &first_scope, &request("fixture", "a"))
        .await;
    runtime
        .policy
        .delegate(&first_scope, &request("fixture", "a"), &witness)
        .await;
    env.set_caps("none");
    runtime.finish(&first_run).await;
    let second_run = runtime.open_run(Some(&first_run.session_id)).await;
    let second_scope = scope(&second_run, "call-2");
    let witness = runtime
        .approve(&second_run, &second_scope, &request("fixture", "b"))
        .await;
    let result = runtime
        .policy
        .delegate(&second_scope, &request("fixture", "b"), &witness)
        .await;
    assert_eq!(result.status, AcpDelegationStatus::Failed);
    assert_eq!(result.code, Some("acp_session_restore_unsupported"));
    assert_eq!(env.recorded("session/new"), 1);
}

#[tokio::test]
async fn load_only_restore_uses_load_and_never_mixes_replayed_text() {
    let env = Env::new("load-only");
    let runtime = Runtime::open(&env);
    let first_run = runtime.open_run(None).await;
    let first_scope = scope(&first_run, "call-1");
    let witness = runtime
        .approve(&first_run, &first_scope, &request("fixture", "a"))
        .await;
    runtime
        .policy
        .delegate(&first_scope, &request("fixture", "a"), &witness)
        .await;
    env.set_caps("load");
    runtime.finish(&first_run).await;
    let second_run = runtime.open_run(Some(&first_run.session_id)).await;
    let second_scope = scope(&second_run, "call-2");
    let witness = runtime
        .approve(&second_run, &second_scope, &request("fixture", "b"))
        .await;
    let result = runtime
        .policy
        .delegate(&second_scope, &request("fixture", "b"), &witness)
        .await;
    assert_eq!(result.status, AcpDelegationStatus::Completed, "{result:?}");
    assert_eq!(result.text, "ctx=1;reply=policy-reply");
    assert!(!result.text.contains("REPLAY"), "{:?}", result.text);
    assert_eq!(env.recorded("session/load"), 1);
    assert_eq!(env.recorded("session/resume"), 0);
}

#[tokio::test]
async fn workspace_change_refuses_the_old_binding() {
    let env = Env::new("workspace-change");
    let runtime = Runtime::open(&env);
    let first_run = runtime.open_run(None).await;
    let first_scope = scope(&first_run, "call-1");
    let witness = runtime
        .approve(&first_run, &first_scope, &request("fixture", "a"))
        .await;
    runtime
        .policy
        .delegate(&first_scope, &request("fixture", "a"), &witness)
        .await;
    runtime.finish(&first_run).await;

    // Simulate a workspace relocation recorded durably after the binding: the
    // old pin still names the previous directory. This writes the private
    // document through the product CAS, not through an approval.
    let persistence = runtime.persistence();
    edit_fixture_pin(&persistence, &first_run.session_id, |pin| {
        pin["workspace"] = json!(env.workspace.join("relocated"));
    });

    let second_run = runtime.open_run(Some(&first_run.session_id)).await;
    let second_scope = scope(&second_run, "call-2");
    let witness = runtime
        .approve(&second_run, &second_scope, &request("fixture", "b"))
        .await;
    let result = runtime
        .policy
        .delegate(&second_scope, &request("fixture", "b"), &witness)
        .await;
    assert_eq!(result.status, AcpDelegationStatus::Denied);
    assert_eq!(result.code, Some("acp_binding_mismatch"));
    assert_eq!(env.spawn_count(), 1, "the mismatched call must not spawn");
}

#[tokio::test]
async fn durable_pin_rejects_a_different_owner() {
    let env = Env::new("pin-owner");
    let runtime = Runtime::open(&env);
    let first = runtime.open_run(None).await;
    let result = runtime.delegate_approved(&first, "call-1", "first").await;
    assert_eq!(result.status, AcpDelegationStatus::Completed, "{result:?}");
    runtime.finish(&first).await;
    assert_eq!(env.spawn_count(), 1);
    assert_eq!(env.recorded("session/prompt"), 1);

    let persistence = runtime.persistence();
    let original = pin_document(&persistence, &first.session_id)["pins"]["fixture"].clone();
    assert!(original["external_session_id"].is_string());
    assert!(original["owner"].is_string());
    assert!(original["owner"] == session_row(&persistence, &first.session_id)[6]);

    // Change only the old pin's owner. The live session row and the next
    // run's approval remain valid for the current principal.
    let mut mismatched = original.clone();
    mismatched["owner"] = json!("synthetic-previous-owner");
    assert!(mismatched["owner"] != original["owner"]);
    edit_fixture_pin(&persistence, &first.session_id, |pin| {
        pin["owner"] = mismatched["owner"].clone();
    });
    let next = runtime.open_run(Some(&first.session_id)).await;
    let scope = scope(&next, "call-2");
    let request = request("fixture", "follow-up");
    let witness = runtime.approve(&next, &scope, &request).await;
    let before = pin_document(&persistence, &next.session_id);
    assert!(before["pins"]["fixture"] == mismatched);
    assert!(session_row(&persistence, &next.session_id)[6] == original["owner"]);

    let denied = runtime.policy.delegate(&scope, &request, &witness).await;
    assert_eq!(denied.status, AcpDelegationStatus::Denied, "{denied:?}");
    assert_eq!(denied.code, Some("acp_binding_mismatch"));
    assert_eq!(env.spawn_count(), 1);
    assert_eq!(env.recorded("session/prompt"), 1);
    assert!(pin_document(&persistence, &next.session_id) == before);

    // Repair just the pin owner. The same call and approval can now resume.
    edit_fixture_pin(&persistence, &next.session_id, |pin| {
        pin["owner"] = original["owner"].clone();
    });
    let restored = runtime.policy.delegate(&scope, &request, &witness).await;
    assert_eq!(
        restored.status,
        AcpDelegationStatus::Completed,
        "{restored:?}"
    );
    assert_eq!(restored.text, "ctx=1;reply=policy-reply");
    assert_eq!(env.recorded("session/new"), 1);
    assert_eq!(env.recorded("session/resume"), 1);
}

#[tokio::test]
async fn durable_pins_isolate_two_live_main_sessions_for_the_same_owner_and_harness() {
    let env = Env::new("pin-main-sessions");
    let runtime = Runtime::open(&env);
    let first = runtime.open_run(None).await;
    let second = runtime.open_run(None).await;
    let persistence = runtime.persistence();
    assert!(first.session_id != second.session_id);
    let owner = session_row(&persistence, &first.session_id)[6].clone();
    assert!(owner.is_string());
    assert!(session_row(&persistence, &second.session_id)[6] == owner);

    let first_result = runtime
        .delegate_approved(&first, "call-1", "first session")
        .await;
    let second_result = runtime
        .delegate_approved(&second, "call-1", "second session")
        .await;
    for result in [first_result, second_result] {
        assert_eq!(result.status, AcpDelegationStatus::Completed, "{result:?}");
        assert_eq!(result.text, "ctx=0;reply=policy-reply");
        assert!(!result.replayed);
    }
    assert_eq!(env.spawn_count(), 2);
    assert_eq!(env.recorded("session/resume"), 0);
    assert_eq!(env.recorded("session/load"), 0);

    let first_doc = pin_document(&persistence, &first.session_id);
    let second_doc = pin_document(&persistence, &second.session_id);
    let pin_id = |doc: &Value| {
        let pin = &doc["pins"]["fixture"];
        assert_eq!(pin["phase"], "bound");
        assert!(pin["owner"] == owner);
        let id = pin["external_session_id"]
            .as_str()
            .expect("bound external ID");
        assert!(!id.is_empty());
        id.to_owned()
    };
    let first_id = pin_id(&first_doc);
    let second_id = pin_id(&second_doc);
    assert!(
        first_id != second_id,
        "each main session must have its own pin"
    );

    let trace = fs::read_to_string(env.events()).expect("read ACP fixture trace");
    let events: Vec<Value> = trace
        .lines()
        .map(|line| serde_json::from_str(line).expect("parse ACP fixture event"))
        .collect();
    let created: Vec<_> = events
        .iter()
        .filter(|event| event["event"] == "session/new")
        .collect();
    let prompts: Vec<_> = events
        .iter()
        .filter(|event| event["event"] == "session/prompt")
        .collect();
    assert_eq!(created.len(), 2);
    assert_eq!(prompts.len(), 2);
    for ((created, prompt), (id, task)) in created.into_iter().zip(prompts).zip([
        (first_id.as_str(), "first session"),
        (second_id.as_str(), "second session"),
    ]) {
        assert!(created["data"]["sessionId"].as_str() == Some(id));
        assert!(
            prompt["data"]["sessionId"].as_str() == Some(id),
            "prompt must use its main session's pin"
        );
        assert_eq!(prompt["data"]["prompt"][0]["text"], task);
    }
}

#[tokio::test]
async fn durable_pin_rejects_changed_launch_arguments_after_restart() {
    let env = Env::new("pin-launch");
    let (session_id, original_pin) = {
        let runtime = Runtime::open(&env);
        let first = runtime.open_run(None).await;
        let result = runtime.delegate_approved(&first, "call-1", "first").await;
        assert_eq!(result.status, AcpDelegationStatus::Completed, "{result:?}");
        let doc = pin_document(&runtime.persistence(), &first.session_id);
        let pin = &doc["pins"]["fixture"];
        assert_eq!(pin["phase"], "bound");
        assert!(pin["external_session_id"].is_string());
        runtime.finish(&first).await;
        (first.session_id, pin.clone())
    };
    assert_eq!(env.spawn_count(), 1);
    assert_eq!(env.recorded("session/prompt"), 1);

    let runtime = Runtime::open_with(
        &env,
        env.config("fixture", &["--reply", "changed-args"]),
        "user",
    );
    let next = runtime.open_run(Some(&session_id)).await;
    let scope = scope(&next, "call-2");
    let request = request("fixture", "follow-up");
    let witness = runtime.approve(&next, &scope, &request).await;
    let persistence = runtime.persistence();
    let before = pin_document(&persistence, &session_id);
    assert!(before["pins"]["fixture"] == original_pin);

    let denied = runtime.policy.delegate(&scope, &request, &witness).await;
    assert_eq!(denied.status, AcpDelegationStatus::Denied, "{denied:?}");
    assert_eq!(denied.code, Some("acp_binding_mismatch"));
    assert_eq!(env.spawn_count(), 1);
    assert_eq!(env.recorded("session/prompt"), 1);
    assert!(pin_document(&persistence, &session_id) == before);

    // The changed definition still launches for a main session without a pin.
    let fresh = runtime.open_run(None).await;
    let allowed = runtime
        .delegate_approved(&fresh, "call-1", "fresh session")
        .await;
    assert_eq!(
        allowed.status,
        AcpDelegationStatus::Completed,
        "{allowed:?}"
    );
    assert_eq!(allowed.text, "ctx=0;reply=changed-args");
    assert_eq!(env.spawn_count(), 2);
    assert_eq!(env.recorded("session/new"), 2);
    assert_eq!(env.recorded("session/prompt"), 2);
    assert_eq!(env.recorded("session/resume"), 0);
    assert_eq!(env.recorded("session/load"), 0);
}

#[tokio::test]
async fn approval_is_bound_to_the_exact_task_and_pin_version() {
    let env = Env::new("approval-binding");
    let runtime = Runtime::open(&env);
    let run = runtime.open_run(None).await;
    let call_scope = scope(&run, "call-1");
    let witness = runtime
        .approve(&run, &call_scope, &request("fixture", "approved task"))
        .await;
    let stale = runtime
        .policy
        .delegate(&call_scope, &request("fixture", "different task"), &witness)
        .await;
    assert_eq!(stale.status, AcpDelegationStatus::Denied);
    assert_eq!(stale.code, Some("acp_approval_stale"));
    assert_eq!(env.spawn_count(), 0);
}

#[tokio::test]
async fn automatic_reviewer_reaches_real_human_pending_then_executes() {
    let env = Env::new("auto-human");
    let runtime = Runtime::open_with(&env, env.config("fixture", &[]), "auto");
    let run = runtime.open_run(None).await;
    let call_scope = scope(&run, "call-1");
    let request = request("fixture", "auto task");
    let challenge = runtime.challenge(&run, &call_scope, &request).await;

    // The automatic reviewer produces the same durable human wait the manual
    // surface lists and resolves; it is not a Guardian auto-approval.
    let row = approval_row(&runtime.persistence(), &challenge.approval_id);
    assert_eq!(row[7].as_str(), Some("pending"));
    assert_eq!(row[8].as_str(), Some("human_pending"));
    let pending = runtime
        .service
        .pending_approvals(&run.run_id, Some(&run.session_id))
        .expect("real pending approval surface");
    assert!(
        pending
            .iter()
            .any(|item| item["approval_id"].as_str() == Some(&challenge.approval_id)),
        "the automatic run's human wait must be visible: {pending:?}"
    );
    // A Guardian-style automatic decision is not a legal resolver at all.
    assert_eq!(
        runtime.service.resolve_pending_approval(
            &run.run_id,
            &challenge.approval_id,
            "approved",
            "guardian",
            Some(&run.session_id),
        ),
        Err("resolver_invalid")
    );
    assert_eq!(env.spawn_count(), 0, "no automatic decision may start it");

    // The same real endpoint, with an authenticated human resolver, approves
    // exactly this call.
    runtime
        .service
        .resolve_pending_approval(
            &run.run_id,
            &challenge.approval_id,
            "approved",
            "http-bearer",
            Some(&run.session_id),
        )
        .expect("manual approval through the real endpoint");
    assert_eq!(
        approval_row(&runtime.persistence(), &challenge.approval_id)[13].as_str(),
        Some("http-bearer"),
        "the human decision is recorded with its resolver"
    );
    let result = runtime
        .policy
        .delegate(
            &call_scope,
            &request,
            &AcpApprovalWitness::new(challenge.approval_id),
        )
        .await;
    assert_eq!(result.status, AcpDelegationStatus::Completed, "{result:?}");
    assert_eq!(env.spawn_count(), 1, "the approved call really runs");
    assert_eq!(env.recorded("session/new"), 1);
}

#[cfg(feature = "workspace-io-fault")]
#[tokio::test]
async fn automatic_guardian_resolution_never_starts_a_delegation() {
    let env = Env::new("auto-guardian");
    let runtime = Runtime::open_with(&env, env.config("fixture", &[]), "auto");
    let run = runtime.open_run(None).await;
    let call_scope = scope(&run, "call-1");
    let request = request("fixture", "auto task");
    let challenge = runtime.challenge(&run, &call_scope, &request).await;

    // Resolve the real pending row exactly as Guardian's automatic path does.
    let resolution = runtime
        .persistence()
        .approval_resolve(&json!({
            "id": challenge.approval_id,
            "run_id": run.run_id,
            "state": "approved",
            "resolver": "guardian",
            "decision_reason": "guardian_allowed",
            "resolved_at_ms": now_ms(),
        }))
        .expect("guardian resolution");
    assert_eq!(resolution["rows_affected"], 1);
    assert_eq!(
        approval_row(&runtime.persistence(), &challenge.approval_id)[13].as_str(),
        Some("guardian")
    );

    let result = runtime
        .policy
        .delegate(
            &call_scope,
            &request,
            &AcpApprovalWitness::new(challenge.approval_id),
        )
        .await;
    assert_eq!(result.status, AcpDelegationStatus::Denied, "{result:?}");
    assert_eq!(result.code, Some("acp_approval_not_user"));
    assert_eq!(
        env.spawn_count(),
        0,
        "an automatic allow can never authorize the external process"
    );
}

#[cfg(feature = "workspace-io-fault")]
#[tokio::test]
async fn prepared_call_is_indeterminate_and_never_restarted() {
    use rustscript_agent::service::acp_session_pins::AcpPolicyFault;

    let env = Env::new("cut-prepare");
    let runtime = Runtime::open(&env);
    let run = runtime.open_run(None).await;
    let call_scope = scope(&run, "call-1");
    let witness = runtime
        .approve(&run, &call_scope, &request("fixture", "a"))
        .await;
    runtime
        .policy
        .arm_fault(AcpPolicyFault::AfterPrepareBeforeSpawn);
    let cut = runtime
        .policy
        .delegate(&call_scope, &request("fixture", "a"), &witness)
        .await;
    assert_eq!(cut.status, AcpDelegationStatus::Failed);
    assert_eq!(cut.code, Some("acp_session_indeterminate"));
    assert_eq!(env.spawn_count(), 0);
    assert_eq!(
        runtime
            .policy
            .call_settlement(&run.session_id, "call-1")
            .await
            .expect("settlement"),
        rustscript_agent::effects::DelegationSettlement::Indeterminate,
        "a durable prepare is never reported as not started"
    );
    assert_eq!(runtime.policy.quarantined_slots(), 1);
    let session_id = run.session_id.clone();
    drop(runtime);
    let runtime = Runtime::open(&env);
    let doc = pin_document(&runtime.persistence(), &session_id);
    assert_eq!(doc["calls"]["call-1"]["phase"], "prepared");
    assert_eq!(doc["pins"]["fixture"]["active"]["call_id"], "call-1");
    assert_eq!(
        runtime
            .policy
            .call_settlement(&session_id, "call-1")
            .await
            .expect("settlement"),
        rustscript_agent::effects::DelegationSettlement::Indeterminate
    );
}

#[cfg(feature = "workspace-io-fault")]
#[tokio::test]
async fn crash_after_session_create_is_indeterminate_and_never_recreated() {
    use rustscript_agent::service::acp_session_pins::AcpPolicyFault;

    let env = Env::new("cut-create");
    let runtime = Runtime::open(&env);
    let run = runtime.open_run(None).await;
    let first_scope = scope(&run, "call-1");
    let witness = runtime
        .approve(&run, &first_scope, &request("fixture", "a"))
        .await;
    runtime.policy.arm_fault(AcpPolicyFault::AfterSessionCreate);
    let cut = runtime
        .policy
        .delegate(&first_scope, &request("fixture", "a"), &witness)
        .await;
    assert_eq!(cut.status, AcpDelegationStatus::Failed);
    assert_eq!(cut.code, Some("acp_session_indeterminate"));
    let persistence = runtime.persistence();
    let doc = pin_document(&persistence, &run.session_id);
    assert_eq!(doc["pins"]["fixture"]["phase"], "creating");
    assert!(doc["pins"]["fixture"]["external_session_id"].is_null());
    assert_eq!(doc["calls"]["call-1"]["phase"], "creating");
    assert_eq!(
        runtime
            .policy
            .call_settlement(&run.session_id, "call-1")
            .await
            .expect("settlement"),
        rustscript_agent::effects::DelegationSettlement::Indeterminate,
        "a prepared/creating call is never reported as not started"
    );

    let spawns = env.spawn_count();
    let session_id = run.session_id.clone();
    drop(runtime);
    let runtime = Runtime::open(&env);
    let run = runtime.open_run(Some(&session_id)).await;
    let second_scope = scope(&run, "call-2");
    let witness = runtime
        .approve(&run, &second_scope, &request("fixture", "b"))
        .await;
    let blocked = runtime
        .policy
        .delegate(&second_scope, &request("fixture", "b"), &witness)
        .await;
    assert_eq!(blocked.status, AcpDelegationStatus::Failed);
    assert_eq!(blocked.code, Some("acp_session_indeterminate"));
    assert_eq!(
        env.spawn_count(),
        spawns,
        "unknown create state must not re-spawn"
    );
    assert_eq!(env.recorded("session/new"), 1);
}

#[cfg(feature = "workspace-io-fault")]
#[tokio::test]
async fn crash_after_id_persisted_blocks_the_old_call_but_allows_a_new_one() {
    use rustscript_agent::service::acp_session_pins::AcpPolicyFault;

    let env = Env::new("cut-persist");
    let runtime = Runtime::open(&env);
    let run = runtime.open_run(None).await;
    let first_scope = scope(&run, "call-1");
    let witness = runtime
        .approve(&run, &first_scope, &request("fixture", "a"))
        .await;
    runtime
        .policy
        .arm_fault(AcpPolicyFault::AfterSessionPersisted);
    let session_id = run.session_id.clone();
    let cut = runtime
        .policy
        .delegate(&first_scope, &request("fixture", "a"), &witness)
        .await;
    assert_eq!(cut.status, AcpDelegationStatus::Failed);
    // Close the official store and reopen it before proving the cut.
    drop(runtime);
    let runtime = Runtime::open(&env);
    let persistence = runtime.persistence();
    let doc = pin_document(&persistence, &session_id);
    assert_eq!(doc["pins"]["fixture"]["phase"], "bound");
    assert!(doc["pins"]["fixture"]["external_session_id"].is_string());
    assert_eq!(doc["calls"]["call-1"]["phase"], "session_bound");
    let run = runtime.open_run(Some(&session_id)).await;
    let first_scope = scope(&run, "call-1");

    // The original call can never be restarted.
    let spawns = env.spawn_count();
    let restart = runtime
        .policy
        .delegate(&first_scope, &request("fixture", "a"), &witness)
        .await;
    assert_eq!(restart.status, AcpDelegationStatus::Denied);
    assert_eq!(restart.code, Some("acp_call_indeterminate"));
    assert_eq!(env.spawn_count(), spawns);

    // A newly approved call may resume the persisted ID.
    let second_scope = scope(&run, "call-2");
    let witness = runtime
        .approve(&run, &second_scope, &request("fixture", "b"))
        .await;
    let resumed = runtime
        .policy
        .delegate(&second_scope, &request("fixture", "b"), &witness)
        .await;
    assert_eq!(
        resumed.status,
        AcpDelegationStatus::Completed,
        "{resumed:?}"
    );
    assert_eq!(env.recorded("session/new"), 1);
    assert_eq!(env.recorded("session/resume"), 1);
}

#[cfg(feature = "workspace-io-fault")]
#[tokio::test]
async fn crash_after_prompt_publication_blocks_the_binding() {
    use rustscript_agent::service::acp_session_pins::AcpPolicyFault;

    let env = Env::new("cut-prompt");
    let runtime = Runtime::open(&env);
    let run = runtime.open_run(None).await;
    let first_scope = scope(&run, "call-1");
    let witness = runtime
        .approve(&run, &first_scope, &request("fixture", "a"))
        .await;
    runtime
        .policy
        .arm_fault(AcpPolicyFault::AfterPromptPublished);
    let session_id = run.session_id.clone();
    let cut = runtime
        .policy
        .delegate(&first_scope, &request("fixture", "a"), &witness)
        .await;
    assert_eq!(cut.status, AcpDelegationStatus::Failed);
    drop(runtime);
    let runtime = Runtime::open(&env);
    let persistence = runtime.persistence();
    let doc = pin_document(&persistence, &session_id);
    assert_eq!(doc["pins"]["fixture"]["phase"], "unknown");
    assert_eq!(doc["calls"]["call-1"]["phase"], "prompt_intent");
    let run = runtime.open_run(Some(&session_id)).await;

    let spawns = env.spawn_count();
    let session_id = run.session_id.clone();
    drop(runtime);
    let runtime = Runtime::open(&env);
    let run = runtime.open_run(Some(&session_id)).await;
    let second_scope = scope(&run, "call-2");
    let witness = runtime
        .approve(&run, &second_scope, &request("fixture", "b"))
        .await;
    let blocked = runtime
        .policy
        .delegate(&second_scope, &request("fixture", "b"), &witness)
        .await;
    assert_eq!(blocked.status, AcpDelegationStatus::Failed);
    assert_eq!(blocked.code, Some("acp_session_indeterminate"));
    assert_eq!(
        env.spawn_count(),
        spawns,
        "unknown prompt state must not re-run"
    );
}

#[tokio::test]
async fn concurrent_calls_on_one_pin_have_one_winner() {
    let env = Env::new("single-winner");
    let runtime = Runtime::open_with(
        &env,
        env.config("fixture", &["--delay-ms", "15000"]),
        "user",
    );
    let first_run = runtime.open_run(None).await;
    let second_run = runtime.open_run(Some(&first_run.session_id)).await;
    let first_scope = scope(&first_run, "call-1");
    let second_scope = scope(&second_run, "call-2");
    let first_witness = runtime
        .approve(&first_run, &first_scope, &request("fixture", "a"))
        .await;
    let second_witness = runtime
        .approve(&second_run, &second_scope, &request("fixture", "b"))
        .await;
    let policy = runtime.policy.clone();
    let first = tokio::spawn(async move {
        policy
            .delegate(&first_scope, &request("fixture", "a"), &first_witness)
            .await
    });
    wait_for(|| env.spawn_count() == 1, "the first delegation to spawn").await;
    let second = runtime
        .policy
        .delegate(&second_scope, &request("fixture", "b"), &second_witness)
        .await;
    assert_eq!(second.status, AcpDelegationStatus::Busy, "{second:?}");
    assert_eq!(second.code, Some("acp_delegation_busy"));
    let first = first.await.expect("first delegation task");
    assert_eq!(first.status, AcpDelegationStatus::Completed, "{first:?}");
    assert_eq!(env.spawn_count(), 1, "the loser must not spawn");
}

#[tokio::test]
async fn two_harnesses_in_one_session_keep_both_pin_updates() {
    let env = Env::new("two-harnesses");
    let runtime = Runtime::open_with(
        &env,
        env.config_multi(&[
            ("fixture", &["--delay-ms", "1500"]),
            ("other", &["--delay-ms", "1500"]),
        ]),
        "user",
    );
    let first_run = runtime.open_run(None).await;
    let second_run = runtime.open_run(Some(&first_run.session_id)).await;
    let first_scope = scope(&first_run, "call-1");
    let second_scope = scope(&second_run, "call-2");
    let first_witness = runtime
        .approve(&first_run, &first_scope, &request("fixture", "a"))
        .await;
    let second_witness = runtime
        .approve(&second_run, &second_scope, &request("other", "b"))
        .await;
    let policy = runtime.policy.clone();
    let first = tokio::spawn(async move {
        policy
            .delegate(&first_scope, &request("fixture", "a"), &first_witness)
            .await
    });
    wait_for(|| env.spawn_count() == 1, "first harness spawn").await;
    let second = runtime
        .policy
        .delegate(&second_scope, &request("other", "b"), &second_witness)
        .await;
    assert_eq!(second.status, AcpDelegationStatus::Completed, "{second:?}");
    assert_eq!(
        first.await.expect("first delegation").status,
        AcpDelegationStatus::Completed
    );
    let persistence = runtime.persistence();
    let doc = pin_document(&persistence, &first_run.session_id);
    let fixture_id = doc["pins"]["fixture"]["external_session_id"]
        .as_str()
        .expect("the concurrent other-harness write must not erase the fixture pin");
    let other_id = doc["pins"]["other"]["external_session_id"]
        .as_str()
        .expect("the other harness must keep its pin");
    assert!(
        fixture_id != other_id,
        "the harnesses must have distinct external IDs"
    );
    assert_eq!(env.recorded("session/new"), 2);
}

#[tokio::test]
async fn per_run_gate_and_service_quota_refuse_instead_of_queueing() {
    let env = Env::new("quota");
    let runtime = Runtime::open_with(
        &env,
        env.config("fixture", &["--delay-ms", "30000"]),
        "user",
    );
    let first_run = runtime.open_run(None).await;
    let first_scope = scope(&first_run, "call-1");
    let first_witness = runtime
        .approve(&first_run, &first_scope, &request("fixture", "a"))
        .await;
    let policy = runtime.policy.clone();
    let first = tokio::spawn(async move {
        policy
            .delegate(&first_scope, &request("fixture", "a"), &first_witness)
            .await
    });
    wait_for(|| env.spawn_count() == 1, "first spawn").await;
    // Same run: refused before any read or spawn.
    let same_run_scope = scope(&first_run, "call-2");
    let witness = runtime
        .approve(&first_run, &same_run_scope, &request("fixture", "b"))
        .await;
    let same_run = runtime
        .policy
        .delegate(&same_run_scope, &request("fixture", "b"), &witness)
        .await;
    assert_eq!(same_run.status, AcpDelegationStatus::Busy);
    assert_eq!(same_run.code, Some("acp_delegation_busy"));

    // Fill the remaining three service slots, then expect a typed refusal.
    let mut handles = Vec::new();
    for index in 2..=4 {
        let run = runtime.open_run(None).await;
        let call_scope = scope(&run, &format!("call-{index}"));
        let witness = runtime
            .approve(&run, &call_scope, &request("fixture", "fill"))
            .await;
        let policy = runtime.policy.clone();
        handles.push(tokio::spawn(async move {
            policy
                .delegate(&call_scope, &request("fixture", "fill"), &witness)
                .await
        }));
    }
    wait_for(|| env.spawn_count() == 4, "the quota to fill").await;
    assert_eq!(runtime.policy.available_processes(), 0);
    let overflow_run = runtime.open_run(None).await;
    let overflow_scope = scope(&overflow_run, "call-5");
    let witness = runtime
        .approve(
            &overflow_run,
            &overflow_scope,
            &request("fixture", "overflow"),
        )
        .await;
    let overflow = runtime
        .policy
        .delegate(&overflow_scope, &request("fixture", "overflow"), &witness)
        .await;
    assert_eq!(overflow.status, AcpDelegationStatus::Busy);
    assert_eq!(overflow.code, Some("acp_delegation_capacity"));
    assert_eq!(
        first.await.expect("first task").status,
        AcpDelegationStatus::Completed
    );
    for handle in handles {
        let result = handle.await.expect("quota task");
        assert_eq!(result.status, AcpDelegationStatus::Completed, "{result:?}");
    }
    assert_eq!(runtime.policy.available_processes(), 4);
    assert_eq!(env.spawn_count(), 4, "the refused call must not spawn");
}

#[tokio::test]
async fn session_delete_clears_the_local_binding() {
    let env = Env::new("delete");
    let runtime = Runtime::open(&env);
    let first_run = runtime.open_run(None).await;
    let first_scope = scope(&first_run, "call-1");
    let witness = runtime
        .approve(&first_run, &first_scope, &request("fixture", "a"))
        .await;
    runtime
        .policy
        .delegate(&first_scope, &request("fixture", "a"), &witness)
        .await;
    runtime.finish(&first_run).await;
    runtime
        .persistence()
        .session_delete(&first_run.session_id)
        .expect("delete session");

    // A fresh main session cannot see the deleted binding.
    let new_run = runtime.open_run(None).await;
    let new_scope = scope(&new_run, "call-2");
    let witness = runtime
        .approve(&new_run, &new_scope, &request("fixture", "b"))
        .await;
    let result = runtime
        .policy
        .delegate(&new_scope, &request("fixture", "b"), &witness)
        .await;
    assert_eq!(result.status, AcpDelegationStatus::Completed);
    assert_eq!(
        result.text, "ctx=0;reply=policy-reply",
        "deleted binding must not resume"
    );
    assert_eq!(env.recorded("session/new"), 2);
}

#[cfg(feature = "workspace-io-fault")]
#[tokio::test]
async fn unproven_cleanup_keeps_capacity_and_never_reports_success() {
    use rustscript_agent::service::acp_session_pins::AcpPolicyFault;

    let env = Env::new("cleanup-unconfirmed");
    let runtime = Runtime::open(&env);
    let run = runtime.open_run(None).await;
    let call_scope = scope(&run, "call-1");
    let witness = runtime
        .approve(&run, &call_scope, &request("fixture", "task"))
        .await;
    runtime.policy.arm_fault(AcpPolicyFault::CleanupUnconfirmed);
    let result = runtime
        .policy
        .delegate(&call_scope, &request("fixture", "task"), &witness)
        .await;
    assert_eq!(result.status, AcpDelegationStatus::Indeterminate);
    assert_eq!(result.code, Some("acp_cleanup_unverified"));
    assert!(
        result.text.is_empty(),
        "an unsettled prompt has no result text"
    );
    assert!(
        !result.replayed,
        "the original delivery is not a replay of a success"
    );

    assert_eq!(runtime.policy.available_processes(), 3);
    assert_eq!(runtime.policy.quarantined_slots(), 1);
    assert_eq!(
        runtime.policy.quarantined_calls(),
        vec![(format!("{}:fixture", run.session_id), "call-1".to_string())]
    );

    let persistence = runtime.persistence();
    let doc = pin_document(&persistence, &run.session_id);
    assert_eq!(doc["pins"]["fixture"]["phase"], "cleanup_pending");
    assert_eq!(doc["pins"]["fixture"]["active"]["call_id"], "call-1");
    assert_eq!(doc["pins"]["fixture"]["cleanup_pending"], true);
    assert_eq!(doc["calls"]["call-1"]["phase"], "settled");
    assert_eq!(
        runtime
            .policy
            .call_settlement(&run.session_id, "call-1")
            .await
            .expect("settlement"),
        rustscript_agent::effects::DelegationSettlement::Settled
    );

    let spawns = env.spawn_count();
    let replay = runtime
        .policy
        .delegate(&call_scope, &request("fixture", "task"), &witness)
        .await;
    assert!(replay.replayed);
    assert_eq!(replay.status, AcpDelegationStatus::Indeterminate);
    assert_eq!(replay.code, Some("acp_cleanup_unverified"));
    assert_eq!(env.spawn_count(), spawns);
    assert_eq!(runtime.policy.available_processes(), 3);
    assert_eq!(runtime.policy.quarantined_slots(), 1);

    let next_run = runtime.open_run(Some(&run.session_id)).await;
    let next_scope = scope(&next_run, "call-2");
    let witness = runtime
        .approve(&next_run, &next_scope, &request("fixture", "next"))
        .await;
    let next = runtime
        .policy
        .delegate(&next_scope, &request("fixture", "next"), &witness)
        .await;
    assert_eq!(next.status, AcpDelegationStatus::Failed);
    assert_eq!(next.code, Some("acp_session_indeterminate"));
    assert_eq!(env.spawn_count(), spawns);
}

#[cfg(feature = "workspace-io-fault")]
#[tokio::test]
async fn lost_cleanup_observer_keeps_capacity() {
    use rustscript_agent::service::acp_session_pins::AcpPolicyFault;

    let env = Env::new("cleanup-lost");
    let runtime = Runtime::open(&env);
    let run = runtime.open_run(None).await;
    let call_scope = scope(&run, "call-1");
    let witness = runtime
        .approve(&run, &call_scope, &request("fixture", "task"))
        .await;
    runtime
        .policy
        .arm_fault(AcpPolicyFault::CleanupObserverLost);
    let result = runtime
        .policy
        .delegate(&call_scope, &request("fixture", "task"), &witness)
        .await;
    assert_eq!(result.status, AcpDelegationStatus::Indeterminate);
    assert_eq!(result.code, Some("acp_cleanup_unverified"));
    assert_eq!(runtime.policy.available_processes(), 3);
    assert_eq!(runtime.policy.quarantined_slots(), 1);
}

#[cfg(feature = "workspace-io-fault")]
#[tokio::test]
async fn stale_settlement_never_clears_a_newer_owner() {
    use rustscript_agent::service::acp_session_pins::AcpPolicyFault;

    let env = Env::new("stale-settlement");
    let runtime = Runtime::open(&env);
    let run = runtime.open_run(None).await;
    let call_scope = scope(&run, "call-1");
    let witness = runtime
        .approve(&run, &call_scope, &request("fixture", "task"))
        .await;
    runtime.policy.arm_fault(AcpPolicyFault::CleanupUnconfirmed);
    runtime
        .policy
        .delegate(&call_scope, &request("fixture", "task"), &witness)
        .await;
    let persistence = runtime.persistence();
    let before = pin_document(&persistence, &run.session_id);
    runtime
        .policy
        .settle_stale_cleanup_for_test(&call_scope, "fixture", 0)
        .await;
    let after = pin_document(&persistence, &run.session_id);
    assert_eq!(before, after);
    assert_eq!(after["pins"]["fixture"]["phase"], "cleanup_pending");
}

#[tokio::test]
async fn cancelled_before_spawn_creates_no_process() {
    let env = Env::new("cancel-pre-spawn");
    let runtime = Runtime::open(&env);
    let run = runtime.open_run(None).await;
    let call_scope = scope(&run, "call-1");
    let witness = runtime
        .approve(&run, &call_scope, &request("fixture", "task"))
        .await;
    runtime
        .service
        .handle(&run.run_id)
        .expect("live run handle")
        .cancellation()
        .request(CancellationReason::Requested);
    let result = runtime
        .policy
        .delegate(&call_scope, &request("fixture", "task"), &witness)
        .await;
    assert_eq!(result.status, AcpDelegationStatus::Denied);
    assert_eq!(result.code, Some("acp_delegation_cancelled"));
    assert_eq!(env.spawn_count(), 0, "cancelled approval must not spawn");
}

#[cfg(feature = "workspace-io-fault")]
#[tokio::test]
async fn cancellation_after_prepare_but_before_spawn_is_zero_spawn() {
    let env = Env::new("cancel-after-prepare");
    let runtime = Runtime::open(&env);
    let run = runtime.open_run(None).await;
    let call_scope = scope(&run, "call-1");
    let witness = runtime
        .approve(&run, &call_scope, &request("fixture", "task"))
        .await;
    let signal = runtime
        .service
        .handle(&run.run_id)
        .expect("live run handle")
        .cancellation()
        .clone();
    runtime.policy.arm_pre_spawn_hook(move || {
        signal.request(CancellationReason::Requested);
    });
    let result = runtime
        .policy
        .delegate(&call_scope, &request("fixture", "task"), &witness)
        .await;
    assert_eq!(result.status, AcpDelegationStatus::Cancelled);
    assert_eq!(result.code, Some("acp_delegation_cancelled"));
    assert_eq!(env.spawn_count(), 0, "the last boundary refuses to spawn");
    let doc = pin_document(&runtime.persistence(), &run.session_id);
    assert_eq!(doc["calls"]["call-1"]["phase"], "settled");
    assert!(doc["pins"]["fixture"]["active"].is_null());
}

#[tokio::test]
async fn cancellation_during_setup_closes_without_prompting() {
    let env = Env::new("cancel-setup");
    let runtime = Runtime::open_with(
        &env,
        env.config("fixture", &["--init-delay-ms", "3000"]),
        "user",
    );
    let run = runtime.open_run(None).await;
    let call_scope = scope(&run, "call-1");
    let witness = runtime
        .approve(&run, &call_scope, &request("fixture", "task"))
        .await;
    let signal = runtime
        .service
        .handle(&run.run_id)
        .expect("live run handle")
        .cancellation()
        .clone();
    let policy = runtime.policy.clone();
    let scope_for_task = call_scope.clone();
    let request_for_task = request("fixture", "task");
    let witness_for_task = witness.clone();
    let task = tokio::spawn(async move {
        policy
            .delegate(&scope_for_task, &request_for_task, &witness_for_task)
            .await
    });
    wait_for(|| env.spawn_count() == 1, "the setup harness to spawn").await;
    tokio::time::sleep(Duration::from_millis(150)).await;
    signal.request(CancellationReason::Requested);
    let result = tokio::time::timeout(Duration::from_secs(15), task)
        .await
        .expect("setup cancellation must finish")
        .expect("delegation task");
    assert_eq!(result.status, AcpDelegationStatus::Cancelled, "{result:?}");
    assert_eq!(env.recorded("session/prompt"), 0, "no prompt was published");
    assert_eq!(
        runtime
            .policy
            .call_settlement(&run.session_id, "call-1")
            .await
            .expect("settlement"),
        rustscript_agent::effects::DelegationSettlement::Settled
    );
}

#[tokio::test]
async fn cancellation_after_prompt_is_observable_and_never_reports_success() {
    let env = Env::new("cancel-after-send");
    let runtime = Runtime::open_with(&env, env.config("fixture", &["--hold"]), "user");
    let run = runtime.open_run(None).await;
    let call_scope = scope(&run, "call-1");
    let witness = runtime
        .approve(&run, &call_scope, &request("fixture", "task"))
        .await;
    let signal = runtime
        .service
        .handle(&run.run_id)
        .expect("live run handle")
        .cancellation()
        .clone();
    let policy = runtime.policy.clone();
    let scope_for_task = call_scope.clone();
    let request_for_task = request("fixture", "task");
    let task = tokio::spawn(async move {
        policy
            .delegate(&scope_for_task, &request_for_task, &witness)
            .await
    });
    wait_for(
        || env.recorded("session/prompt") == 1,
        "the prompt to publish",
    )
    .await;
    signal.request(CancellationReason::Requested);
    let result = tokio::time::timeout(Duration::from_secs(15), task)
        .await
        .expect("prompt cancellation must finish")
        .expect("delegation task");
    assert_eq!(result.status, AcpDelegationStatus::Cancelled, "{result:?}");
    assert!(!result.replayed);
    assert_eq!(
        result.text, "",
        "a cancelled prompt never reports a partial success"
    );
    assert_eq!(env.recorded("session/cancel"), 1, "the peer is cancelled");
    let doc = pin_document(&runtime.persistence(), &run.session_id);
    assert_eq!(
        doc["pins"]["fixture"]["phase"], "unknown",
        "a possibly delivered prompt blocks reuse"
    );
}

#[tokio::test]
async fn stale_cas_from_two_store_connections_is_not_committed() {
    let env = Env::new("cas-stale");
    let runtime = Runtime::open(&env);
    let run = runtime.open_run(None).await;
    let session_id = run.session_id.clone();
    let first = runtime.persistence();
    let second = GatewayPersistence::open(&AgentGatewayConfig::default(), &env.db())
        .expect("second product store connection");
    let row = |persistence: &GatewayPersistence| {
        let value = persistence.session_get(&session_id).expect("session");
        let row = value["rows"][0].as_array().expect("row").clone();
        let owner = row[6].as_str().unwrap_or_default().to_string();
        let created = row[15].as_i64().unwrap_or_default();
        (owner, created)
    };
    let (owner, created) = row(&first);
    let cas = |persistence: &GatewayPersistence, expected: i64, value: Value| {
        persistence
            .session_acp_delegation_cas(&json!({
                "session_id": session_id,
                "owner": owner,
                "created_at_ms": created,
                "expected_version": expected,
                "lease_path": "",
                "lease_call": "",
                "document_json": serde_json::to_string(&value).expect("document"),
                "now_ms": 1,
            }))
            .expect("cas")
    };
    let winner = cas(&second, -1, json!({"version": 0, "pins": {"a": 1}}));
    assert_eq!(winner["applied"], true);
    let stale = cas(&first, -1, json!({"version": 0, "pins": {"b": 2}}));
    assert_eq!(
        stale["applied"], false,
        "a stale version from another product connection must not commit"
    );
    let doc = pin_document(&first, &session_id);
    assert!(
        doc["pins"]["a"].is_number(),
        "the winner is preserved: {doc}"
    );
    assert!(doc["pins"].get("b").is_none(), "{doc}");

    // Retrying from the observed version is the only way to commit.
    let retry = cas(&first, 0, json!({"version": 1, "pins": {"a": 1, "b": 2}}));
    assert_eq!(retry["applied"], true);
    let doc = pin_document(&first, &session_id);
    assert_eq!(doc["pins"]["a"], 1);
    assert_eq!(doc["pins"]["b"], 2);
}

#[tokio::test]
async fn delete_race_and_recreated_session_reject_the_old_identity() {
    let env = Env::new("cas-delete");
    let runtime = Runtime::open(&env);
    let run = runtime.open_run(None).await;
    let session_id = run.session_id.clone();
    let persistence = runtime.persistence();
    let value = persistence.session_get(&session_id).expect("session");
    let row = value["rows"][0].as_array().expect("row").clone();
    let owner = row[6].as_str().unwrap_or_default().to_string();
    let created = row[15].as_i64().unwrap_or_default();
    let cas = |expected: i64, value: Value| {
        persistence
            .session_acp_delegation_cas(&json!({
                "session_id": session_id,
                "owner": owner,
                "created_at_ms": created,
                "expected_version": expected,
                "lease_path": "",
                "lease_call": "",
                "document_json": serde_json::to_string(&value).expect("document"),
                "now_ms": 1,
            }))
            .expect("cas")
    };
    persistence
        .session_delete(&session_id)
        .expect("delete session");
    let raced = cas(-1, json!({"version": 0, "pins": {"a": 1}}));
    assert_eq!(
        raced["applied"], false,
        "a delete race must be an explicit not-committed result"
    );
    assert!(
        persistence.session_get(&session_id).expect("read")["rows"]
            .as_array()
            .is_none_or(|rows| rows.is_empty()),
        "the deleted session is not resurrected"
    );

    // Recreate the same session id with a new durable identity; the old CAS
    // expectation still names the deleted row and cannot write into it.
    let recreated_at = now_ms() + 1;
    persistence
        .session_create(&json!({
            "id": session_id,
            "profile": "default",
            "platform": "policy-fixture",
            "account_id": session_id,
            "chat_id": "7",
            "thread_id": "",
            "user_id": owner,
            "generation": 1,
            "system_prompt": "",
            "model": "policy-model",
            "provider": "policy-provider",
            "toolset_hash": "policy-tools",
            "metadata_json": "{}",
            "title": "",
            "end_reason": "",
            "now_ms": recreated_at,
        }))
        .expect("recreate the same session id with a new identity");
    let old = cas(-1, json!({"version": 0, "pins": {"old": true}}));
    assert_eq!(old["applied"], false, "the old owner must not write again");
    let current = persistence.session_get(&session_id).expect("session");
    assert_eq!(current["rows"][0][15].as_i64(), Some(recreated_at));
    assert!(
        current["rows"][0][13]
            .as_str()
            .unwrap_or_default()
            .find("acp_delegation")
            .is_none(),
        "the old owner did not write into the recreated row"
    );
}

#[tokio::test]
async fn non_executable_launch_definition_blocks_install_before_startup() {
    let env = Env::new("bad-launch");
    let target = env.root.join("not-executable");
    fs::write(&target, "#!/bin/sh\nexit 0\n").expect("write non-executable launch");
    let yaml = format!(
        "version: 1\nworkspaces:\n  allowed_roots:\n    - '{}'\nacp_harnesses:\n  - id: bad\n    command: '{}'\n",
        env.workspace.display(),
        target.display()
    );
    let config = ConfigFile::from_str(&yaml).expect("structurally valid config");
    let state = AgentGatewayState::with_sqlite_path(AgentGatewayConfig::default(), env.db())
        .expect("open isolated gateway state");
    let service = state.service();
    let persistence = state.persistence().expect("persistence");
    let error = match AcpDelegationPolicy::install(&config, persistence, service) {
        Ok(_) => panic!("a command that cannot be executed must fail startup"),
        Err(error) => error,
    };
    assert!(error.contains("executable"), "{error}");
}

#[tokio::test]
async fn result_envelope_obeys_the_run_output_budget_with_utf8_truncation() {
    let env = Env::new("envelope-budget");
    let long_reply = "é".repeat(3000);
    let budget = 640usize;
    let runtime = Runtime::open_with(
        &env,
        env.config_limited(budget, "fixture", &["--reply", &long_reply]),
        "user",
    );
    let run = runtime.open_run(None).await;
    let call_scope = scope(&run, "call-1");
    let witness = runtime
        .approve(&run, &call_scope, &request("fixture", "budget"))
        .await;
    let result = runtime
        .policy
        .delegate(&call_scope, &request("fixture", "budget"), &witness)
        .await;
    assert_eq!(result.status, AcpDelegationStatus::Completed, "{result:?}");
    assert!(result.truncated, "the text must be truncated");
    assert!(result.text.len() < long_reply.len());
    assert!(
        result.text.is_char_boundary(result.text.len()),
        "truncation keeps valid UTF-8"
    );
    let envelope = serde_json::to_vec(&result.to_json()).expect("envelope");
    assert!(
        envelope.len() <= budget,
        "the whole serialized envelope must fit the run budget: {} > {budget}",
        envelope.len()
    );
}

#[tokio::test]
async fn cancellation_during_restore_closes_without_prompting() {
    let env = Env::new("cancel-restore");
    let runtime = Runtime::open_with(
        &env,
        env.config("fixture", &["--restore-delay-ms", "3000"]),
        "user",
    );
    let first_run = runtime.open_run(None).await;
    let first_scope = scope(&first_run, "call-1");
    let witness = runtime
        .approve(&first_run, &first_scope, &request("fixture", "first"))
        .await;
    let first = runtime
        .policy
        .delegate(&first_scope, &request("fixture", "first"), &witness)
        .await;
    assert_eq!(first.status, AcpDelegationStatus::Completed);
    runtime.finish(&first_run).await;

    let second_run = runtime.open_run(Some(&first_run.session_id)).await;
    let second_scope = scope(&second_run, "call-2");
    let witness = runtime
        .approve(&second_run, &second_scope, &request("fixture", "second"))
        .await;
    let signal = runtime
        .service
        .handle(&second_run.run_id)
        .expect("live run handle")
        .cancellation()
        .clone();
    let policy = runtime.policy.clone();
    let scope_for_task = second_scope.clone();
    let request_for_task = request("fixture", "second");
    let task = tokio::spawn(async move {
        policy
            .delegate(&scope_for_task, &request_for_task, &witness)
            .await
    });
    wait_for(
        || env.recorded("session/resume") == 1,
        "the restore request to reach the peer",
    )
    .await;
    signal.request(CancellationReason::Requested);
    let result = tokio::time::timeout(Duration::from_secs(15), task)
        .await
        .expect("restore cancellation must finish")
        .expect("delegation task");
    assert_eq!(result.status, AcpDelegationStatus::Cancelled, "{result:?}");
    assert_eq!(
        env.recorded("session/prompt"),
        1,
        "only the first call published a prompt"
    );
    let doc = pin_document(&runtime.persistence(), &first_run.session_id);
    assert_eq!(
        doc["pins"]["fixture"]["phase"], "bound",
        "a cancelled restore never spoils the known binding"
    );
}

#[cfg(feature = "workspace-io-fault")]
#[tokio::test]
async fn real_cleanup_observer_settles_the_lost_prompt_once() {
    use rustscript_agent::service::acp_session_pins::AcpPolicyFault;

    let env = Env::new("observer-real");
    let runtime = Runtime::open(&env);
    let run = runtime.open_run(None).await;
    let call_scope = scope(&run, "call-1");
    let witness = runtime
        .approve(&run, &call_scope, &request("fixture", "observed"))
        .await;
    runtime.policy.arm_fault(AcpPolicyFault::DeferToObserver);
    let result = runtime
        .policy
        .delegate(&call_scope, &request("fixture", "observed"), &witness)
        .await;
    assert_eq!(result.status, AcpDelegationStatus::Indeterminate);
    assert_eq!(result.code, Some("acp_cleanup_unconfirmed"));
    // The real supervisor observer resolves cleanup and commits one
    // indeterminate settlement without turning it into a success.
    wait_for(
        || runtime.policy.available_processes() == 4,
        "the real observer to release the slot",
    )
    .await;
    assert_eq!(runtime.policy.quarantined_slots(), 0);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        if runtime
            .policy
            .call_settlement(&run.session_id, "call-1")
            .await
            .expect("settlement")
            == rustscript_agent::effects::DelegationSettlement::Settled
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the real observer must settle the lost prompt"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let doc = pin_document(&runtime.persistence(), &run.session_id);
    assert_eq!(doc["pins"]["fixture"]["phase"], "unknown");
    assert_eq!(doc["calls"]["call-1"]["outcome"]["status"], "indeterminate");
}

fn minimal_success_envelope(harness_id: &str) -> usize {
    let result = AcpDelegationResult {
        harness_id: harness_id.to_string(),
        status: AcpDelegationStatus::Completed,
        text: String::new(),
        stop_reason: Some(AcpStopReason::EndTurn),
        truncated: false,
        code: None,
        replayed: false,
    };
    serde_json::to_vec(&result.to_json())
        .expect("envelope")
        .len()
}

#[cfg(feature = "workspace-io-fault")]
#[tokio::test]
async fn stop_observed_at_the_spawn_barrier_is_zero_spawn() {
    let env = Env::new("barrier-stop");
    let runtime = Runtime::open(&env);
    let run = runtime.open_run(None).await;
    let call_scope = scope(&run, "call-1");
    let witness = runtime
        .approve(&run, &call_scope, &request("fixture", "task"))
        .await;
    let service = runtime.service.clone();
    let run_id = run.run_id.clone();
    runtime.policy.arm_pre_spawn_hook(move || {
        service.stop(&run_id);
    });
    let result = runtime
        .policy
        .delegate(&call_scope, &request("fixture", "task"), &witness)
        .await;
    assert_eq!(result.status, AcpDelegationStatus::Cancelled, "{result:?}");
    assert_eq!(result.code, Some("acp_delegation_cancelled"));
    assert_eq!(
        env.spawn_count(),
        0,
        "a stop seen before spawn never spawns"
    );
    let doc = pin_document(&runtime.persistence(), &run.session_id);
    assert_eq!(doc["calls"]["call-1"]["phase"], "settled");
    assert!(doc["pins"]["fixture"]["active"].is_null());
}

#[cfg(feature = "workspace-io-fault")]
#[tokio::test]
async fn workspace_revocation_observed_at_the_spawn_barrier_is_zero_spawn() {
    let env = Env::new("barrier-revoke");
    let runtime = Runtime::open(&env);
    let run = runtime.open_run(None).await;
    let call_scope = scope(&run, "call-1");
    let witness = runtime
        .approve(&run, &call_scope, &request("fixture", "task"))
        .await;
    let service = runtime.service.clone();
    let run_id = run.run_id.clone();
    runtime.policy.arm_pre_spawn_hook(move || {
        assert!(
            service.revoke_run_workspace_authority(&run_id),
            "the retained authority must be revocable"
        );
    });
    let result = runtime
        .policy
        .delegate(&call_scope, &request("fixture", "task"), &witness)
        .await;
    assert_eq!(result.status, AcpDelegationStatus::Denied, "{result:?}");
    assert_eq!(result.code, Some("acp_workspace_invalid"));
    assert_eq!(
        env.spawn_count(),
        0,
        "a revoked workspace authority never spawns"
    );
}

#[cfg(feature = "workspace-io-fault")]
#[tokio::test]
async fn expired_run_clock_observed_at_the_spawn_barrier_is_zero_spawn() {
    let env = Env::new("barrier-deadline");
    let runtime = Runtime::open(&env);
    let run = runtime.open_run(None).await;
    let call_scope = scope(&run, "call-1");
    let witness = runtime
        .approve(&run, &call_scope, &request("fixture", "task"))
        .await;
    runtime.service.set_context_deadline_at_ms(&run.run_id, 1);
    let result = runtime
        .policy
        .delegate(&call_scope, &request("fixture", "task"), &witness)
        .await;
    assert_eq!(result.status, AcpDelegationStatus::Timeout, "{result:?}");
    assert_eq!(result.code, Some("acp_delegation_deadline"));
    assert_eq!(env.spawn_count(), 0, "an elapsed clock never spawns");
}

#[cfg(feature = "workspace-io-fault")]
#[tokio::test]
async fn cleanup_in_progress_keeps_the_pin_and_blocks_a_second_spawn() {
    use rustscript_agent::service::acp_session_pins::AcpPolicyFault;

    let env = Env::new("observer-hold");
    let runtime = Runtime::open(&env);
    let run = runtime.open_run(None).await;
    let first_scope = scope(&run, "call-1");
    let first_witness = runtime
        .approve(&run, &first_scope, &request("fixture", "first"))
        .await;
    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    runtime
        .policy
        .arm_cleanup_hold(entered.clone(), release.clone());
    runtime.policy.arm_fault(AcpPolicyFault::DeferToObserver);
    let first = runtime
        .policy
        .delegate(&first_scope, &request("fixture", "first"), &first_witness)
        .await;
    assert_eq!(first.status, AcpDelegationStatus::Indeterminate);
    entered.notified().await;
    assert_eq!(
        runtime.policy.available_processes(),
        3,
        "the observer still owns the charged slot"
    );

    // The same pin must not start a second process while the real observer
    // still holds its ownership. A new run in the same session proves the
    // durable pin block; the original run still holds its per-run admission.
    let next_run = runtime.open_run(Some(&run.session_id)).await;
    let second_scope = scope(&next_run, "call-2");
    let second_witness = runtime
        .approve(&next_run, &second_scope, &request("fixture", "second"))
        .await;
    let second = runtime
        .policy
        .delegate(
            &second_scope,
            &request("fixture", "second"),
            &second_witness,
        )
        .await;
    assert_eq!(second.status, AcpDelegationStatus::Failed, "{second:?}");
    assert_eq!(second.code, Some("acp_session_indeterminate"));
    assert_eq!(
        env.spawn_count(),
        1,
        "no second process while cleanup holds"
    );

    release.notify_one();
    wait_for(
        || runtime.policy.available_processes() == 4,
        "the held observer to settle and release",
    )
    .await;
}

#[cfg(feature = "workspace-io-fault")]
#[tokio::test]
async fn idle_local_gate_never_reclaims_a_live_call() {
    use rustscript_agent::service::acp_session_pins::AcpPolicyFault;

    let env = Env::new("live-lease");
    let runtime = Runtime::open(&env);
    let run = runtime.open_run(None).await;
    let first_scope = scope(&run, "call-1");
    let first_witness = runtime
        .approve(&run, &first_scope, &request("fixture", "first"))
        .await;
    runtime
        .policy
        .arm_fault(AcpPolicyFault::AfterSessionPersisted);
    let first = runtime
        .policy
        .delegate(&first_scope, &request("fixture", "first"), &first_witness)
        .await;
    assert_eq!(first.status, AcpDelegationStatus::Failed);
    let spawns = env.spawn_count();
    assert_eq!(spawns, 1);

    // The in-process pin gate is free and the call is recoverable in shape, but
    // its owning run is still live: no local lock can prove the owner is gone.
    let second_scope = scope(&run, "call-2");
    let second_witness = runtime
        .approve(&run, &second_scope, &request("fixture", "second"))
        .await;
    let second = runtime
        .policy
        .delegate(
            &second_scope,
            &request("fixture", "second"),
            &second_witness,
        )
        .await;
    assert_eq!(second.status, AcpDelegationStatus::Failed, "{second:?}");
    assert_eq!(second.code, Some("acp_session_indeterminate"));
    assert_eq!(env.spawn_count(), spawns, "the live owner keeps the lease");
}

#[cfg(feature = "workspace-io-fault")]
#[tokio::test]
async fn restore_interrupted_before_intent_recovers_after_reopen() {
    use rustscript_agent::service::acp_session_pins::AcpPolicyFault;

    let env = Env::new("restore-recovery");
    let runtime = Runtime::open(&env);
    let first_run = runtime.open_run(None).await;
    let first_scope = scope(&first_run, "call-1");
    let first_witness = runtime
        .approve(&first_run, &first_scope, &request("fixture", "first"))
        .await;
    let first = runtime
        .policy
        .delegate(&first_scope, &request("fixture", "first"), &first_witness)
        .await;
    assert_eq!(first.status, AcpDelegationStatus::Completed, "{first:?}");
    runtime.finish(&first_run).await;
    let session_id = first_run.session_id.clone();

    let second_run = runtime.open_run(Some(&session_id)).await;
    let second_scope = scope(&second_run, "call-2");
    let second_witness = runtime
        .approve(&second_run, &second_scope, &request("fixture", "second"))
        .await;
    runtime
        .policy
        .arm_fault(AcpPolicyFault::AfterRestoreBeforeIntent);
    let cut = runtime
        .policy
        .delegate(
            &second_scope,
            &request("fixture", "second"),
            &second_witness,
        )
        .await;
    assert_eq!(cut.status, AcpDelegationStatus::Failed, "{cut:?}");
    assert_eq!(
        env.recorded("session/prompt"),
        1,
        "the second prompt never ran"
    );
    let doc = pin_document(&runtime.persistence(), &session_id);
    assert_eq!(doc["calls"]["call-2"]["phase"], "restoring");
    assert_eq!(doc["pins"]["fixture"]["active"]["call_id"], "call-2");

    drop(runtime);
    let runtime = Runtime::open(&env);
    let third_run = runtime.open_run(Some(&session_id)).await;
    let third_scope = scope(&third_run, "call-3");
    let third_witness = runtime
        .approve(&third_run, &third_scope, &request("fixture", "third"))
        .await;
    let third = runtime
        .policy
        .delegate(&third_scope, &request("fixture", "third"), &third_witness)
        .await;
    assert_eq!(third.status, AcpDelegationStatus::Completed, "{third:?}");
    assert_eq!(third.text, "ctx=1;reply=policy-reply");
    let doc = pin_document(&runtime.persistence(), &session_id);
    assert_eq!(doc["calls"]["call-2"]["phase"], "settled");
    assert_eq!(
        doc["calls"]["call-2"]["outcome"]["code"], "acp_call_interrupted",
        "taking over the lease settles the old call in the same write"
    );
    assert!(doc["pins"]["fixture"]["active"].is_null());
    assert_eq!(doc["calls"]["call-3"]["phase"], "settled");
    assert_eq!(env.recorded("session/resume"), 2);
    assert_eq!(env.recorded("session/new"), 1);
}

#[cfg(feature = "workspace-io-fault")]
#[tokio::test]
async fn cas_retry_recomputes_on_the_same_original_row() {
    let env = Env::new("cas-retry");
    let runtime = Runtime::open(&env);
    let run = runtime.open_run(None).await;
    let call_scope = scope(&run, "call-1");
    let persistence = runtime.persistence();
    let session_id = run.session_id.clone();
    let writer = persistence.clone();
    let writer_session = session_id.clone();
    runtime.policy.arm_cas_hook(move || {
        let value = writer.session_get(&writer_session).expect("session");
        let row = value["rows"][0].as_array().expect("row").clone();
        let mut delegation = row[13]
            .as_str()
            .and_then(|metadata| serde_json::from_str::<Value>(metadata).ok())
            .and_then(|metadata| metadata.get("acp_delegation").cloned())
            .unwrap_or_else(
                || json!({"version": -1, "pins": {}, "calls": {}, "pending_approvals": {}}),
            );
        let expected = delegation["version"].as_i64().unwrap_or(-1);
        delegation["version"] = json!(expected + 1);
        let cas = writer
            .session_acp_delegation_cas(&json!({
                "session_id": writer_session,
                "owner": row[6],
                "created_at_ms": row[15],
                "expected_version": expected,
                "lease_path": "",
                "lease_call": "",
                "document_json": serde_json::to_string(&delegation).expect("document"),
                "now_ms": now_ms(),
            }))
            .expect("revision writer");
        assert_eq!(cas["applied"], true);
    });
    let challenge = runtime
        .policy
        .request_approval(&call_scope, &request("fixture", "task"))
        .await
        .expect("the same-row conflict is retried");
    let doc = pin_document(&persistence, &session_id);
    assert_eq!(doc["version"], 1, "hook wrote generation 0, policy wrote 1");
    assert_eq!(
        doc["pending_approvals"][challenge.approval_id.clone()]["task"],
        "task"
    );
    assert_eq!(env.spawn_count(), 0);
}

#[cfg(feature = "workspace-io-fault")]
#[tokio::test]
async fn session_replacement_between_read_and_cas_is_refused() {
    let env = Env::new("cas-identity");
    let runtime = Runtime::open(&env);
    let run = runtime.open_run(None).await;
    let call_scope = scope(&run, "call-1");
    let persistence = runtime.persistence();
    let session_id = run.session_id.clone();
    let writer = persistence.clone();
    let writer_session = session_id.clone();
    runtime.policy.arm_cas_hook(move || {
        writer
            .session_delete(&writer_session)
            .expect("delete the original session");
        writer
            .session_create(&json!({
                "id": writer_session,
                "profile": "default",
                "platform": "policy-fixture",
                "account_id": writer_session,
                "chat_id": "7",
                "thread_id": "",
                "user_id": "replacement-owner",
                "generation": 1,
                "system_prompt": "",
                "model": "policy-model",
                "provider": "policy-provider",
                "toolset_hash": "policy-tools",
                "metadata_json": "{}",
                "title": "",
                "end_reason": "",
                "now_ms": now_ms() + 1,
            }))
            .expect("recreate the session with a new identity");
    });
    let refusal = runtime
        .policy
        .request_approval(&call_scope, &request("fixture", "task"))
        .await
        .expect_err("the new session row must not inherit the old document");
    assert_eq!(refusal.code(), "acp_session_identity_changed");
    let value = persistence.session_get(&session_id).expect("session");
    assert!(
        value["rows"][0][13]
            .as_str()
            .unwrap_or_default()
            .find("acp_delegation")
            .is_none(),
        "no approval or lease leaked into the recreated row"
    );
    assert_eq!(env.spawn_count(), 0);
}

#[tokio::test]
async fn budget_below_the_minimal_envelope_is_refused_before_spawn() {
    let env = Env::new("budget-below");
    let minimal = minimal_success_envelope("fixture");
    let runtime = Runtime::open_with(
        &env,
        env.config_limited(minimal - 1, "fixture", &[]),
        "user",
    );
    let run = runtime.open_run(None).await;
    let call_scope = scope(&run, "call-1");
    let refusal = runtime
        .policy
        .request_approval(&call_scope, &request("fixture", "task"))
        .await
        .expect_err("an impossible budget must not create an approval");
    assert_eq!(refusal.code(), "acp_delegation_budget");
    let pending = runtime
        .service
        .pending_approvals(&run.run_id, Some(&run.session_id))
        .expect("pending approvals");
    assert!(pending.is_empty());

    let result = runtime
        .policy
        .delegate(
            &call_scope,
            &request("fixture", "task"),
            &AcpApprovalWitness::new("not-an-approval"),
        )
        .await;
    assert_eq!(result.status, AcpDelegationStatus::Failed);
    assert_eq!(result.code, Some("acp_delegation_budget"));
    assert_eq!(env.spawn_count(), 0, "no impossible call may spawn");
}

#[tokio::test]
async fn budget_equal_to_the_minimal_envelope_delivers_the_complete_result() {
    let env = Env::new("budget-equal");
    let minimal = minimal_success_envelope("fixture");
    let reply = "abcd";
    let budget = minimal + "ctx=0;reply=".len() + reply.len();
    let runtime = Runtime::open_with(
        &env,
        env.config_limited(budget, "fixture", &["--reply", reply]),
        "user",
    );
    let run = runtime.open_run(None).await;
    let call_scope = scope(&run, "call-1");
    let witness = runtime
        .approve(&run, &call_scope, &request("fixture", "budget"))
        .await;
    let result = runtime
        .policy
        .delegate(&call_scope, &request("fixture", "budget"), &witness)
        .await;
    assert_eq!(result.status, AcpDelegationStatus::Completed, "{result:?}");
    assert_eq!(result.text, format!("ctx=0;reply={reply}"));
    assert!(!result.truncated);
    let envelope = serde_json::to_vec(&result.to_json()).expect("envelope");
    assert_eq!(envelope.len(), budget, "the exact minimal budget is enough");
}

#[tokio::test]
async fn budget_above_the_minimal_envelope_keeps_a_longer_reply() {
    let env = Env::new("budget-above");
    let minimal = minimal_success_envelope("fixture");
    let reply = "0123456789abcdefghij";
    let budget = minimal + "ctx=0;reply=".len() + reply.len();
    let runtime = Runtime::open_with(
        &env,
        env.config_limited(budget, "fixture", &["--reply", reply]),
        "user",
    );
    let run = runtime.open_run(None).await;
    let call_scope = scope(&run, "call-1");
    let witness = runtime
        .approve(&run, &call_scope, &request("fixture", "budget"))
        .await;
    let result = runtime
        .policy
        .delegate(&call_scope, &request("fixture", "budget"), &witness)
        .await;
    assert_eq!(result.status, AcpDelegationStatus::Completed, "{result:?}");
    assert_eq!(result.text, format!("ctx=0;reply={reply}"));
    assert!(!result.truncated);
    assert!(
        serde_json::to_vec(&result.to_json())
            .expect("envelope")
            .len()
            <= budget
    );
}

#[tokio::test]
async fn budget_truncation_stays_on_a_utf8_boundary() {
    let env = Env::new("budget-utf8");
    let minimal = minimal_success_envelope("fixture");
    // One byte short of the two-byte `é`: the full text cannot be delivered,
    // and the chosen prefix must stop at the preceding character boundary.
    let budget = minimal + "ctx=0;reply=".len() + 1;
    let runtime = Runtime::open_with(
        &env,
        env.config_limited(budget, "fixture", &["--reply", "é"]),
        "user",
    );
    let run = runtime.open_run(None).await;
    let call_scope = scope(&run, "call-1");
    let witness = runtime
        .approve(&run, &call_scope, &request("fixture", "budget"))
        .await;
    let result = runtime
        .policy
        .delegate(&call_scope, &request("fixture", "budget"), &witness)
        .await;
    assert_eq!(result.status, AcpDelegationStatus::Completed, "{result:?}");
    assert!(result.truncated);
    assert_eq!(result.text, "ctx=0;reply=");
    assert!(result.text.is_char_boundary(result.text.len()));
    assert!(
        serde_json::to_vec(&result.to_json())
            .expect("envelope")
            .len()
            <= budget
    );
}

fn refusal_envelope_bytes(harness_id: &str) -> usize {
    AcpDelegationResult {
        harness_id: harness_id.to_string(),
        status: AcpDelegationStatus::Failed,
        text: String::new(),
        stop_reason: None,
        truncated: false,
        code: Some("acp_delegation_budget"),
        replayed: false,
    }
    .serialized_envelope_bytes()
}

fn success_envelope_bytes(harness_id: &str) -> usize {
    AcpDelegationResult {
        harness_id: harness_id.to_string(),
        status: AcpDelegationStatus::Completed,
        text: String::new(),
        stop_reason: Some(AcpStopReason::EndTurn),
        truncated: false,
        code: None,
        replayed: false,
    }
    .serialized_envelope_bytes()
}

fn minimum_deliverable_bytes(harness_id: &str) -> usize {
    refusal_envelope_bytes(harness_id).max(success_envelope_bytes(harness_id))
}

#[tokio::test]
async fn guardian_reviewer_reaches_real_human_pending_then_executes() {
    let env = Env::new("guardian-human");
    let runtime = Runtime::open_with(&env, env.config("fixture", &[]), "guardian");
    let run = runtime.open_run(None).await;
    let call_scope = scope(&run, "call-1");
    let request = request("fixture", "guardian task");
    let challenge = runtime.challenge(&run, &call_scope, &request).await;
    let row = approval_row(&runtime.persistence(), &challenge.approval_id);
    assert_eq!(row[8].as_str(), Some("human_pending"));
    assert_eq!(
        runtime.service.resolve_pending_approval(
            &run.run_id,
            &challenge.approval_id,
            "approved",
            "guardian",
            Some(&run.session_id),
        ),
        Err("resolver_invalid")
    );
    runtime
        .service
        .resolve_pending_approval(
            &run.run_id,
            &challenge.approval_id,
            "approved",
            "http-bearer",
            Some(&run.session_id),
        )
        .expect("the real manual resolver");
    let result = runtime
        .policy
        .delegate(
            &call_scope,
            &request,
            &AcpApprovalWitness::new(challenge.approval_id),
        )
        .await;
    assert_eq!(result.status, AcpDelegationStatus::Completed, "{result:?}");
    assert_eq!(env.spawn_count(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn telegram_adapter_publishes_and_resolves_real_delegation_approvals() {
    use axum::{
        Json, Router,
        extract::Path,
        routing::{get, post},
    };
    use rustscript_agent::{TelegramConfig, gateway::telegram::spawn_telegram_adapter};
    use std::collections::VecDeque;
    use std::sync::Mutex;
    use tokio::sync::{Notify, oneshot};

    for (reviewer, chat, chat_kind, thread) in [
        ("auto", 101, "private", None),
        ("guardian", -102, "supergroup", Some(17)),
    ] {
        let env = Env::new("telegram-adapter-policy");
        write_policy_home(&env, reviewer);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let arrivals = Arc::new(Notify::new());
        let unpark = Arc::new(Notify::new());
        let updates = Arc::new(Mutex::new(VecDeque::<Value>::new()));
        let sent = Arc::new(Mutex::new(Vec::<(String, Value)>::new()));
        let bot_updates = updates.clone();
        let bot_sent = sent.clone();
        let worker_arrivals = arrivals.clone();
        let worker_release = unpark.clone();
        let app = Router::new()
            .route("/hold", get(move || {
                let (arrivals, unpark) = (worker_arrivals.clone(), worker_release.clone());
                async move { arrivals.notify_one(); unpark.notified().await; "done" }
            }))
            .route("/{bot}/{method}", post(move |Path((_, method)): Path<(String, String)>, bytes: axum::body::Bytes| {
                let body: Value = if bytes.is_empty() { Value::Null } else { serde_json::from_slice(&bytes).unwrap() };
                let (updates, sent) = (bot_updates.clone(), bot_sent.clone());
                async move {
                    let result = match method.as_str() {
                        "getMe" => json!({"id": 900, "is_bot": true, "first_name": "Fixture", "username": "fixture_bot"}),
                        "getUpdates" => {
                            tokio::time::sleep(Duration::from_millis(25)).await;
                            json!(updates.lock().unwrap().drain(..).collect::<Vec<_>>())
                        }
                        "sendMessage" => {
                            let mut sent = sent.lock().unwrap();
                            sent.push((method, body));
                            json!({"message_id": 4000 + sent.iter().filter(|(m, _)| m == "sendMessage").count() as i64})
                        }
                        _ => { sent.lock().unwrap().push((method, body)); json!(true) }
                    };
                    Json(json!({"ok": true, "result": result}))
                }
            }));
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let source = format!(
            r#"
use http;
pub fn run(input: map) -> map {{
    let request = http::request::new("GET", "http://{address}/hold");
    let response = http::client::request(request);
    {{kind: "run.completed", answer: "done"}}
}}
"#
        );
        let mut gateway_config = AgentGatewayConfig {
            http: rustscript_vm::HttpConfig {
                allowed_hosts: vec!["127.0.0.1".into()],
                allowed_schemes: vec!["http".into()],
                allowed_ports: vec![address.port()],
                allow_private_ips: true,
                ..Default::default()
            },
            ..Default::default()
        };
        if reviewer == "guardian" {
            gateway_config.approvals.reviewer = Some(reviewer.into());
        }
        let state =
            AgentGatewayState::with_agent_source_and_sqlite(gateway_config, source, env.db())
                .expect("start Telegram test gateway")
                .with_workspace_home(&env.home);
        let service = state.service();
        let persistence = state.persistence().unwrap();
        let policy = AcpDelegationPolicy::install(
            &env.config("fixture", &[]),
            persistence.clone(),
            service.clone(),
        )
        .unwrap()
        .unwrap();
        let (send_run, receive_run) = oneshot::channel();
        persistence.inject_admission_precommit_hook(move |payload| {
            send_run
                .send(
                    payload["run_id"]
                        .as_str()
                        .expect("admission run id")
                        .to_string(),
                )
                .unwrap();
        });
        let adapter = spawn_telegram_adapter(
            state,
            TelegramConfig {
                bot_token: "synthetic-telegram-fixture".into(),
                api_base: format!("http://{address}"),
                allow_insecure_localhost: true,
                allowed_accounts: vec!["fixture_bot".into()],
                allowed_chats: vec![chat, -103],
                allowed_users: vec![101, 202],
                drop_pending_updates: false,
                max_edit_interval: Duration::from_millis(50),
                ..Default::default()
            },
        )
        .await
        .expect("start production Telegram adapter");
        let message = |update, actor, dst, text: &str| {
            json!({"update_id":update, "message":{
                "message_id":update, "date":0, "chat":{"id":dst,"type":chat_kind},
                "message_thread_id":thread, "from":{"id":actor,"is_bot":false,"first_name":"Actor"}, "text":text
            }})
        };
        updates
            .lock()
            .unwrap()
            .push_back(message(1, 101, chat, "review fixture"));
        let run_id = tokio::time::timeout(Duration::from_secs(300), receive_run)
            .await
            .unwrap_or_else(|_| {
                panic!(
                    "Telegram admission did not reach commit; bot sends: {:?}",
                    *sent.lock().unwrap()
                )
            })
            .unwrap();
        tokio::time::timeout(Duration::from_secs(300), arrivals.notified())
            .await
            .expect("production worker parked");
        let thread_text = thread.map_or_else(String::new, |id| id.to_string());
        let session_id = format!("telegram:fixture_bot:{chat}:{thread_text}");
        let call = |tool_call_id: &str| AcpDelegationScope {
            run_id: run_id.clone(),
            session_id: session_id.clone(),
            tool_call_id: tool_call_id.into(),
        };
        let req = request("fixture", "benign complete fixture task");
        let issued = policy
            .request_approval(&call("accept"), &req)
            .await
            .unwrap();
        assert_eq!(
            approval_row(&persistence, &issued.approval_id)[8],
            "human_pending"
        );
        wait_for(
            || {
                sent.lock().unwrap().iter().any(|(m, body)| {
                    m == "sendMessage"
                        && body["text"].as_str().is_some_and(|text| {
                            text.starts_with("ACP delegation approval\n")
                                && text.contains(&req.task)
                        })
                })
            },
            "the production delegation approval card",
        )
        .await;
        let (card_id, card) = {
            let sent = sent.lock().unwrap();
            let (index, (_, body)) = sent
                .iter()
                .enumerate()
                .find(|(_, (m, body))| {
                    m == "sendMessage"
                        && body["text"]
                            .as_str()
                            .is_some_and(|text| text.starts_with("ACP delegation approval\n"))
                })
                .unwrap();
            let id = 4000
                + sent[..=index]
                    .iter()
                    .filter(|(m, _)| m == "sendMessage")
                    .count() as i64;
            (id, body.clone())
        };
        assert_eq!(card["reply_markup"].is_object(), thread.is_none());
        let approve = format!("/approve {}", issued.approval_id);
        let callback_data = card["reply_markup"]["inline_keyboard"][0][0]["callback_data"].as_str();
        let decide = |update, actor, dst, msg_id| match callback_data {
            Some(data) => json!({"update_id":update, "callback_query":{
                "id": format!("cb-{update}"), "data":data, "from":{"id":actor,"is_bot":false,"first_name":"Actor"},
                "message":{"message_id":msg_id,"date":0,"chat":{"id":dst,"type":chat_kind},"message_thread_id":thread}
            }}),
            None => message(update, actor, dst, &approve),
        };
        if thread.is_none() {
            wait_for(
                || service.telegram_approval_picker(chat, card_id).is_some(),
                "the exact picker binding",
            )
            .await;
            let picker = service.telegram_approval_picker(chat, card_id).unwrap();
            assert_eq!(picker.approval_id, issued.approval_id);
            assert_eq!(picker.owner_user_id, "101");
        }
        updates
            .lock()
            .unwrap()
            .extend([decide(2, 202, chat, card_id), decide(3, 101, -103, card_id)]);
        wait_for(
            || adapter.processed_updates() >= 3,
            "wrong actor and wrong chat decisions",
        )
        .await;
        assert_eq!(
            approval_row(&persistence, &issued.approval_id)[7],
            "pending"
        );
        assert_eq!(env.spawn_count(), 0);
        updates
            .lock()
            .unwrap()
            .push_back(decide(4, 101, chat, card_id));
        wait_for(|| adapter.processed_updates() >= 4, "owner decision").await;
        assert_eq!(
            approval_row(&persistence, &issued.approval_id)[13],
            "telegram:101"
        );
        let witness = AcpApprovalWitness::new(issued.approval_id);
        let result = policy.delegate(&call("accept"), &req, &witness).await;
        assert_eq!(result.status, AcpDelegationStatus::Completed, "{result:?}");
        assert!(
            policy
                .delegate(&call("accept"), &req, &witness)
                .await
                .replayed
        );
        let declined = policy
            .request_approval(&call("decline"), &req)
            .await
            .unwrap();
        updates.lock().unwrap().push_back(message(
            5,
            101,
            chat,
            &format!("/deny {}", declined.approval_id),
        ));
        wait_for(|| adapter.processed_updates() >= 5, "owner command denial").await;
        assert_eq!(
            approval_row(&persistence, &declined.approval_id)[7],
            "denied"
        );
        assert_eq!(
            policy
                .delegate(
                    &call("decline"),
                    &req,
                    &AcpApprovalWitness::new(declined.approval_id)
                )
                .await
                .status,
            AcpDelegationStatus::Denied
        );
        assert_eq!(env.spawn_count(), 1);
        assert_eq!(env.recorded("session/prompt"), 1);
        unpark.notify_one();
        wait_for(
            || {
                service
                    .handle(&run_id)
                    .is_some_and(|handle| handle.is_terminal())
            },
            "fixture worker exit",
        )
        .await;
        adapter.shutdown().await;
        server.abort();
        let _ = server.await;
    }
}

#[tokio::test]
async fn telegram_route_authorizes_only_the_bound_owner_and_row() {
    let env = Env::new("telegram-route");
    let runtime = Runtime::open_with(&env, env.config("fixture", &[]), "guardian");
    let _temp = runtime.open_run(None).await;
    let session_id = _temp.session_id.clone();
    reown_session(&runtime.persistence(), &session_id, "101");
    let run = runtime.open_run(Some(&session_id)).await;
    assert_eq!(run.session_id, session_id);
    let call_scope = scope(&run, "call-1");
    let request = request("fixture", "telegram task");
    let challenge = runtime.challenge(&run, &call_scope, &request).await;

    let picker = |owner: &str| TelegramApprovalPicker {
        run_id: run.run_id.clone(),
        approval_id: challenge.approval_id.clone(),
        message_id: 42,
        account: "fixture".to_string(),
        session_id: session_id.to_string(),
        chat_id: 101,
        thread_id: None,
        owner_user_id: owner.to_string(),
    };
    assert_eq!(
        runtime
            .service
            .bind_telegram_approval_picker(&picker("202")),
        Err("approval_owner_mismatch"),
        "another Telegram actor cannot bind this row"
    );
    runtime
        .service
        .bind_telegram_approval_picker(&picker("101"))
        .expect("the owner's real Telegram picker binds");
    assert_eq!(
        runtime.service.resolve_pending_approval(
            &run.run_id,
            &challenge.approval_id,
            "approved",
            "telegram:202",
            Some(&session_id),
        ),
        Err("approval_owner_mismatch"),
        "another actor cannot decide the bound row"
    );
    runtime
        .service
        .resolve_pending_approval(
            &run.run_id,
            &challenge.approval_id,
            "approved",
            "telegram:101",
            Some(&session_id),
        )
        .expect("the production Telegram decision path");
    let result = runtime
        .policy
        .delegate(
            &call_scope,
            &request,
            &AcpApprovalWitness::new(challenge.approval_id),
        )
        .await;
    assert_eq!(result.status, AcpDelegationStatus::Completed, "{result:?}");
    assert_eq!(env.spawn_count(), 1);
}

#[tokio::test]
async fn http_route_authorizes_only_the_bound_delegation() {
    let env = Env::new("http-route");
    let (runtime, address) = Runtime::open_http(&env, "user", "policy-test-token");
    let run = runtime.open_run(None).await;
    let call_scope = scope(&run, "call-1");
    let request = request("fixture", "http task");
    let challenge = runtime.challenge(&run, &call_scope, &request).await;
    let path = format!(
        "/v1/runs/{}/approvals/{}",
        run.run_id, challenge.approval_id
    );
    let body = json!({ "decision": "approved" }).to_string();
    let (status, _) = raw_http(&address, "POST", &path, None, &body).await;
    assert_eq!(status, 401, "the real HTTP entry requires the bearer token");
    let (status, _) = raw_http(
        &address,
        "POST",
        &format!("/v1/runs/{}/approvals/not-a-row", run.run_id),
        Some("policy-test-token"),
        &body,
    )
    .await;
    assert_eq!(status, 404, "an unrelated approval id is not resolvable");
    let (status, _) = raw_http(&address, "POST", &path, Some("policy-test-token"), &body).await;
    assert_eq!(status, 200, "the bound row resolves through the real API");
    assert_eq!(
        approval_row(&runtime.persistence(), &challenge.approval_id)[13].as_str(),
        Some("http-bearer")
    );
    let result = runtime
        .policy
        .delegate(
            &call_scope,
            &request,
            &AcpApprovalWitness::new(challenge.approval_id),
        )
        .await;
    assert_eq!(result.status, AcpDelegationStatus::Completed, "{result:?}");
    assert_eq!(env.spawn_count(), 1);
}

#[tokio::test]
async fn same_owner_session_replacement_before_the_first_read_is_zero_write() {
    let env = Env::new("replace-before-read");
    let runtime = Runtime::open(&env);
    let run = runtime.open_run(None).await;
    let call_scope = scope(&run, "call-1");
    let request = request("fixture", "task");
    let witness = runtime.approve(&run, &call_scope, &request).await;
    replace_session(&runtime.persistence(), &run.session_id);
    let result = runtime
        .policy
        .delegate(&call_scope, &request, &witness)
        .await;
    assert!(
        matches!(
            result.status,
            AcpDelegationStatus::Denied | AcpDelegationStatus::Failed
        ),
        "{result:?}"
    );
    assert_eq!(env.spawn_count(), 0);
    assert_eq!(
        pin_document(&runtime.persistence(), &run.session_id),
        Value::Null,
        "a replacement row never inherits an approval, lease or call"
    );
}

#[cfg(feature = "workspace-io-fault")]
#[tokio::test]
async fn session_replacement_during_observer_settlement_is_zero_write() {
    use rustscript_agent::service::acp_session_pins::AcpPolicyFault;

    let env = Env::new("replace-observer");
    let runtime = Runtime::open(&env);
    let run = runtime.open_run(None).await;
    let call_scope = scope(&run, "call-1");
    let request = request("fixture", "task");
    let witness = runtime.approve(&run, &call_scope, &request).await;
    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    runtime
        .policy
        .arm_cleanup_hold(entered.clone(), release.clone());
    runtime.policy.arm_fault(AcpPolicyFault::DeferToObserver);
    let result = runtime
        .policy
        .delegate(&call_scope, &request, &witness)
        .await;
    assert_eq!(result.status, AcpDelegationStatus::Indeterminate);
    entered.notified().await;
    replace_session(&runtime.persistence(), &run.session_id);
    release.notify_one();
    wait_for(
        || runtime.policy.quarantined_slots() == 1,
        "replacement leaves the charged slot quarantined",
    )
    .await;
    assert_eq!(runtime.policy.available_processes(), 3);
    assert_eq!(
        pin_document(&runtime.persistence(), &run.session_id),
        Value::Null,
        "the observer's write never lands on the replacement row"
    );
}

#[cfg(feature = "workspace-io-fault")]
#[tokio::test]
async fn known_id_prepared_call_is_not_taken_over() {
    use rustscript_agent::service::acp_session_pins::AcpPolicyFault;

    let env = Env::new("prepared-known-id");
    let runtime = Runtime::open(&env);
    let first = runtime.open_run(None).await;
    let first_scope = scope(&first, "call-1");
    let first_request = request("fixture", "first");
    let first_witness = runtime.approve(&first, &first_scope, &first_request).await;
    let first_result = runtime
        .policy
        .delegate(&first_scope, &first_request, &first_witness)
        .await;
    assert_eq!(first_result.status, AcpDelegationStatus::Completed);
    let known_id = pin_document(&runtime.persistence(), &first.session_id)["pins"]["fixture"]
        ["external_session_id"]
        .as_str()
        .expect("bound id")
        .to_string();
    assert!(!known_id.is_empty());

    let second = runtime.open_run(Some(&first.session_id)).await;
    let second_scope = scope(&second, "call-2");
    let second_request = request("fixture", "second");
    let second_witness = runtime
        .approve(&second, &second_scope, &second_request)
        .await;
    runtime
        .policy
        .arm_fault(AcpPolicyFault::AfterPrepareBeforeSpawn);
    let second_result = runtime
        .policy
        .delegate(&second_scope, &second_request, &second_witness)
        .await;
    assert_eq!(
        second_result.status,
        AcpDelegationStatus::Failed,
        "{second_result:?}"
    );
    runtime.finish(&second).await;

    let third = runtime.open_run(Some(&first.session_id)).await;
    let third_scope = scope(&third, "call-3");
    let third_request = request("fixture", "third");
    let third_witness = runtime.approve(&third, &third_scope, &third_request).await;
    let third_result = runtime
        .policy
        .delegate(&third_scope, &third_request, &third_witness)
        .await;
    assert_eq!(third_result.status, AcpDelegationStatus::Failed);
    assert_eq!(third_result.code, Some("acp_session_indeterminate"));
    assert_eq!(
        env.spawn_count(),
        1,
        "a Prepared call with a known id is never taken over"
    );
}

#[cfg(feature = "workspace-io-fault")]
#[tokio::test]
async fn cleanup_pending_blocks_another_harness_until_a_new_prompt() {
    use rustscript_agent::service::acp_session_pins::AcpPolicyFault;

    let env = Env::new("other-harness-hold");
    let config = env.config_multi(&[("fixture", &[]), ("fixture2", &[])]);
    let runtime = Runtime::open_with(&env, config, "user");
    let run = runtime.open_run(None).await;
    let first_scope = scope(&run, "call-1");
    let first_request = request("fixture", "first");
    let first_witness = runtime.approve(&run, &first_scope, &first_request).await;
    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    runtime
        .policy
        .arm_cleanup_hold(entered.clone(), release.clone());
    runtime.policy.arm_fault(AcpPolicyFault::DeferToObserver);
    let first = runtime
        .policy
        .delegate(&first_scope, &first_request, &first_witness)
        .await;
    assert_eq!(first.status, AcpDelegationStatus::Indeterminate);
    entered.notified().await;

    // The same pin cannot take over while the old process may still be alive.
    let second = runtime.open_run(Some(&run.session_id)).await;
    let second_scope = scope(&second, "call-2");
    let second_request = request("fixture", "second");
    let second_witness = runtime
        .approve(&second, &second_scope, &second_request)
        .await;
    let blocked = runtime
        .policy
        .delegate(&second_scope, &second_request, &second_witness)
        .await;
    assert_eq!(blocked.status, AcpDelegationStatus::Failed);
    assert_eq!(blocked.code, Some("acp_session_indeterminate"));
    assert_eq!(
        env.spawn_count(),
        1,
        "no second process while cleanup is pending"
    );

    release.notify_one();
    wait_for(
        || runtime.policy.quarantined_slots() == 0,
        "confirmed cleanup releases the first slot",
    )
    .await;
    let third = runtime.open_run(Some(&run.session_id)).await;
    let third_scope = scope(&third, "call-3");
    let third_request = request("fixture2", "third");
    let third_witness = runtime.approve(&third, &third_scope, &third_request).await;
    let third_result = runtime
        .policy
        .delegate(&third_scope, &third_request, &third_witness)
        .await;
    assert_eq!(
        third_result.status,
        AcpDelegationStatus::Completed,
        "{third_result:?}"
    );
    assert_eq!(
        env.spawn_count(),
        2,
        "exactly one new prompt after confirmed cleanup"
    );
    assert_eq!(env.recorded("session/new"), 2);
    assert_eq!(env.recorded("session/prompt"), 2);
}

#[cfg(feature = "workspace-io-fault")]
#[tokio::test]
async fn stop_at_the_final_commit_point_is_zero_spawn() {
    let env = Env::new("commit-stop");
    let runtime = Runtime::open(&env);
    let run = runtime.open_run(None).await;
    let call_scope = scope(&run, "call-1");
    let request = request("fixture", "task");
    let witness = runtime.approve(&run, &call_scope, &request).await;
    let service = runtime.service.clone();
    let run_id = run.run_id.clone();
    runtime.policy.arm_commit_hook(move || {
        service.stop(&run_id);
    });
    let result = runtime
        .policy
        .delegate(&call_scope, &request, &witness)
        .await;
    assert_eq!(result.status, AcpDelegationStatus::Cancelled, "{result:?}");
    assert_eq!(env.spawn_count(), 0);
    let doc = pin_document(&runtime.persistence(), &run.session_id);
    assert_eq!(doc["calls"]["call-1"]["phase"], "settled");
}

#[cfg(feature = "workspace-io-fault")]
#[tokio::test]
async fn revoke_at_the_final_commit_point_is_zero_spawn() {
    let env = Env::new("commit-revoke");
    let runtime = Runtime::open(&env);
    let run = runtime.open_run(None).await;
    let call_scope = scope(&run, "call-1");
    let request = request("fixture", "task");
    let witness = runtime.approve(&run, &call_scope, &request).await;
    let service = runtime.service.clone();
    let run_id = run.run_id.clone();
    runtime.policy.arm_commit_hook(move || {
        assert!(service.revoke_run_workspace_authority(&run_id));
    });
    let result = runtime
        .policy
        .delegate(&call_scope, &request, &witness)
        .await;
    assert_eq!(result.status, AcpDelegationStatus::Denied, "{result:?}");
    assert_eq!(result.code, Some("acp_workspace_invalid"));
    assert_eq!(env.spawn_count(), 0);
}

#[cfg(feature = "workspace-io-fault")]
#[tokio::test]
async fn concurrent_stop_losing_the_spawn_race_is_cancelled_after_start() {
    let env = Env::new("fence-stop-loser");
    let runtime = Runtime::open(&env);
    let run = runtime.open_run(None).await;
    let call_scope = scope(&run, "call-1");
    let request = request("fixture", "task");
    let witness = runtime.approve(&run, &call_scope, &request).await;
    let service = runtime.service.clone();
    let run_id = run.run_id.clone();
    runtime.policy.arm_fence_hook(move || {
        let service = service.clone();
        let run_id = run_id.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(20));
            service.stop(&run_id);
        });
        std::thread::sleep(Duration::from_millis(60));
    });
    let result = runtime
        .policy
        .delegate(&call_scope, &request, &witness)
        .await;
    assert_eq!(result.status, AcpDelegationStatus::Cancelled, "{result:?}");
    assert_eq!(
        env.spawn_count(),
        1,
        "the loser in the race started and was then cancelled normally"
    );
}

#[cfg(feature = "workspace-io-fault")]
#[tokio::test]
async fn approval_expiring_inside_spawn_fence_refuses_to_start() {
    let env = Env::new("approval-at-spawn");
    let runtime = Runtime::open(&env);
    let run = runtime.open_run(None).await;
    let call = scope(&run, "expiry-call");
    let req = request("fixture", "task");
    let witness = runtime.approve(&run, &call, &req).await;
    let expires = Arc::new(std::sync::atomic::AtomicI64::new(0));
    let expiry_for_commit = expires.clone();
    let root = env.root.clone();
    runtime.policy.arm_commit_hook(move || {
        let expiration = now_ms() + 3000;
        fixture_sql_at(&root, &format!("UPDATE approvals SET expires_at_ms = {expiration} WHERE tool_call_id = 'expiry-call'"));
        expiry_for_commit.store(expiration, Ordering::Release);
    });
    runtime.policy.arm_fence_hook(move || {
        let expiry = expires.load(Ordering::Acquire);
        assert!(
            expiry > now_ms(),
            "approval must be live on entering the fence"
        );
        while now_ms() < expiry {
            std::thread::sleep(Duration::from_millis(5));
        }
    });
    let result = runtime.policy.delegate(&call, &req, &witness).await;
    assert_eq!(result.status, AcpDelegationStatus::Denied, "{result:?}");
    assert_eq!(result.code, Some("acp_approval_expired"));
    assert!(
        runtime
            .service
            .handle(&run.run_id)
            .unwrap()
            .cancellation()
            .requested()
            .is_none()
    );
    assert_eq!(env.spawn_count(), 0);
    assert_eq!(runtime.policy.available_processes(), 4);
    let doc = pin_document(&runtime.persistence(), &run.session_id);
    assert_eq!(doc["calls"]["expiry-call"]["phase"], "settled");
}

#[cfg(feature = "workspace-io-fault")]
#[tokio::test]
async fn run_deadline_expiring_inside_spawn_fence_refuses_to_start() {
    let env = Env::new("run-deadline-at-spawn");
    let runtime = Runtime::open(&env);
    let run = runtime.open_run(None).await;
    let call = scope(&run, "deadline-call");
    let req = request("fixture", "task");
    let witness = runtime.approve(&run, &call, &req).await;
    let expiry = now_ms() + 2500;
    runtime
        .service
        .set_context_deadline_at_ms(&run.run_id, expiry as u64);
    runtime.policy.arm_fence_hook(move || {
        assert!(now_ms() < expiry, "run must be live on entering the fence");
        while now_ms() <= expiry + 10 {
            std::thread::sleep(Duration::from_millis(5));
        }
    });
    let result = runtime.policy.delegate(&call, &req, &witness).await;
    assert_eq!(result.status, AcpDelegationStatus::Timeout, "{result:?}");
    assert_eq!(result.code, Some("acp_delegation_deadline"));
    assert_eq!(env.spawn_count(), 0);
    assert_eq!(runtime.policy.available_processes(), 4);
}

#[cfg(feature = "workspace-io-fault")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dropped_caller_cannot_release_the_spawn_fence_owner() {
    let env = Env::new("drop-at-spawn");
    let runtime = Runtime::open_with(
        &env,
        env.config_multi(&[("fixture", &[]), ("other", &[])]),
        "user",
    );
    let run = runtime.open_run(None).await;
    let call = scope(&run, "abandoned");
    let req = request("fixture", "held task");
    let witness = runtime.approve(&run, &call, &req).await;
    let next = scope(&run, "next");
    let next_req = request("other", "next task");
    let next_witness = runtime.approve(&run, &next, &next_req).await;
    let (entered, wait_entered) = tokio::sync::oneshot::channel();
    let (release, wait_release) = tokio::sync::oneshot::channel();
    let once = std::sync::Mutex::new(Some((entered, wait_release)));
    runtime.policy.arm_fence_hook(move || {
        let (entered, wait_release) = once.lock().unwrap().take().unwrap();
        entered.send(()).unwrap();
        let _ = wait_release.blocking_recv();
    });
    let policy = runtime.policy.clone();
    let task = tokio::spawn(async move { policy.delegate(&call, &req, &witness).await });
    tokio::time::timeout(Duration::from_secs(10), wait_entered)
        .await
        .unwrap()
        .unwrap();
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    assert_eq!(runtime.policy.available_processes(), 3);
    let competing_policy = runtime.policy.clone();
    let (competing_scope, competing_req, competing_witness) =
        (next.clone(), next_req.clone(), next_witness.clone());
    let mut competing = tokio::spawn(async move {
        competing_policy
            .delegate(&competing_scope, &competing_req, &competing_witness)
            .await
    });
    let busy = tokio::time::timeout(Duration::from_secs(10), &mut competing).await;
    release.send(()).unwrap();
    let busy = busy
        .expect("a competing caller must not wait on the spawn fence")
        .unwrap();
    assert_eq!(busy.code, Some("acp_delegation_busy"), "{busy:?}");
    wait_for(
        || runtime.policy.available_processes() == 4,
        "zero-spawn settlement",
    )
    .await;
    let doc = pin_document(&runtime.persistence(), &run.session_id);
    assert_eq!(doc["calls"]["abandoned"]["outcome"]["status"], "cancelled");
    assert_eq!(env.spawn_count(), 0);
    let resumed = runtime
        .policy
        .delegate(&next, &next_req, &next_witness)
        .await;
    assert_eq!(
        resumed.status,
        AcpDelegationStatus::Completed,
        "{resumed:?}"
    );
    assert_eq!(env.spawn_count(), 1);
}

#[tokio::test]
async fn dropped_caller_keeps_the_running_child_charged_until_reap() {
    let env = Env::new("drop-running-owner");
    let release = env.root.join("exit-release");
    let runtime = Runtime::open_with(
        &env,
        env.config_multi(&[
            (
                "fixture",
                &["--hold", "--eof-release", release.to_str().unwrap()],
            ),
            ("other", &[]),
        ]),
        "user",
    );
    let run = runtime.open_run(None).await;
    let call = scope(&run, "dropped-running");
    let req = request("fixture", "held task");
    let witness = runtime.approve(&run, &call, &req).await;
    let next = scope(&run, "next");
    let next_req = request("other", "next task");
    let next_witness = runtime.approve(&run, &next, &next_req).await;
    let policy = runtime.policy.clone();
    let task = tokio::spawn(async move { policy.delegate(&call, &req, &witness).await });
    wait_for(|| env.recorded("session/prompt") == 1, "held child prompt").await;
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    assert_eq!(runtime.policy.available_processes(), 3);
    let busy = runtime
        .policy
        .delegate(&next, &next_req, &next_witness)
        .await;
    assert_eq!(busy.code, Some("acp_delegation_busy"), "{busy:?}");
    runtime
        .service
        .handle(&run.run_id)
        .unwrap()
        .cancellation()
        .request(CancellationReason::Requested);
    wait_for(|| env.recorded("stdin/eof") == 1, "child saw EOF").await;
    assert_eq!(
        runtime.policy.available_processes(),
        3,
        "EOF does not prove exit or reap"
    );
    fs::write(release, "exit").unwrap();
    wait_for(
        || runtime.policy.available_processes() == 4,
        "child reaped and durable settlement",
    )
    .await;
    let doc = pin_document(&runtime.persistence(), &run.session_id);
    assert_eq!(doc["calls"]["dropped-running"]["cleanup_confirmed"], true);
    assert_eq!(
        doc["calls"]["dropped-running"]["outcome"]["status"],
        "cancelled"
    );
    assert_eq!(env.spawn_count(), 1);
}

#[tokio::test]
async fn workspace_revocation_stops_only_its_running_delegation() {
    let env = Env::new("revoke-after-prompt");
    let runtime = Runtime::open_with(
        &env,
        env.config_multi(&[("fixture", &["--hold"]), ("other", &[])]),
        "user",
    );
    let run = runtime.open_run(None).await;
    let other = runtime.open_run(None).await;
    let call = scope(&run, "revoked-call");
    let req = request("fixture", "held task");
    let witness = runtime.approve(&run, &call, &req).await;
    let policy = runtime.policy.clone();
    let task = tokio::spawn(async move { policy.delegate(&call, &req, &witness).await });
    wait_for(|| env.recorded("session/prompt") == 1, "held prompt").await;
    assert!(runtime.service.revoke_run_workspace_authority(&run.run_id));
    let result = tokio::time::timeout(Duration::from_secs(8), task)
        .await
        .expect("revocation must wake the owner")
        .expect("delegation task");
    assert_eq!(result.status, AcpDelegationStatus::Denied, "{result:?}");
    assert_eq!(result.code, Some("acp_workspace_invalid"));
    assert_eq!(runtime.policy.available_processes(), 4);
    let doc = pin_document(&runtime.persistence(), &run.session_id);
    assert_eq!(doc["calls"]["revoked-call"]["cleanup_confirmed"], true);
    assert_eq!(doc["pins"]["fixture"]["phase"], "unknown");
    let call = scope(&other, "other-call");
    let req = request("other", "independent task");
    let witness = runtime.approve(&other, &call, &req).await;
    let result = runtime.policy.delegate(&call, &req, &witness).await;
    assert_eq!(result.status, AcpDelegationStatus::Completed, "{result:?}");
    assert_eq!(env.spawn_count(), 2);
}

#[cfg(feature = "workspace-io-fault")]
#[tokio::test]
async fn failed_restore_phase_write_preserves_the_known_id_after_cleanup() {
    let env = Env::new("known-id-write-failure");
    let runtime = Runtime::open(&env);
    let first = runtime.open_run(None).await;
    for (call_id, text) in [
        ("first", "first task"),
        ("second", "never sent"),
        ("third", "third task"),
    ] {
        let run = if call_id == "first" {
            first.clone()
        } else {
            runtime.open_run(Some(&first.session_id)).await
        };
        let call = scope(&run, call_id);
        let req = request("fixture", text);
        let witness = runtime.approve(&run, &call, &req).await;
        if call_id == "second" {
            fixture_sql(
                &env,
                "CREATE TRIGGER refuse_restore BEFORE UPDATE OF metadata_json ON sessions WHEN json_extract(NEW.metadata_json, '$.acp_delegation.calls.second.phase') = 'restoring' BEGIN SELECT RAISE(ABORT, 'fixture restore write rejected'); END",
            );
        }
        let result = runtime.policy.delegate(&call, &req, &witness).await;
        if call_id == "second" {
            assert_eq!(result.code, Some("acp_storage_not_committed"), "{result:?}");
            assert_eq!(runtime.policy.available_processes(), 4);
            let doc = pin_document(&runtime.persistence(), &first.session_id);
            assert_eq!(doc["calls"]["second"]["cleanup_confirmed"], true);
            assert_eq!(doc["pins"]["fixture"]["phase"], "bound");
            let replay = runtime.policy.delegate(&call, &req, &witness).await;
            assert!(replay.replayed, "{replay:?}");
            assert_eq!(env.spawn_count(), 2);
        } else {
            assert_eq!(result.status, AcpDelegationStatus::Completed, "{result:?}");
        }
    }
    assert_eq!(env.spawn_count(), 3);
    assert_eq!(env.recorded("session/new"), 1);
    assert_eq!(env.recorded("session/resume"), 1);
    assert_eq!(env.recorded("session/prompt"), 2);
    fixture_sql(&env, "DROP TRIGGER refuse_restore");
    let events = fs::read_to_string(env.events()).expect("harness trace");
    assert!(events.contains("first task") && events.contains("third task"));
    assert!(!events.contains("never sent"));
}

#[tokio::test]
async fn budget_below_the_minimum_refusal_emits_no_acp_json() {
    let env = Env::new("budget-below-refusal");
    let harness = "fixture";
    let minimum = minimum_deliverable_bytes(harness);
    let runtime = Runtime::open_with(&env, env.config_limited(minimum - 1, harness, &[]), "user");
    let run = runtime.open_run(None).await;
    let call_scope = scope(&run, "call-1");
    let refusal = runtime
        .policy
        .request_approval(&call_scope, &request(harness, "task"))
        .await
        .expect_err("a budget below the typed refusal cannot be approved");
    assert_eq!(refusal.code(), "acp_delegation_budget");
    let result = runtime
        .policy
        .delegate(
            &call_scope,
            &request(harness, "task"),
            &AcpApprovalWitness::new("not-an-approval"),
        )
        .await;
    assert_eq!(result.status, AcpDelegationStatus::Failed);
    assert_eq!(result.code, Some("acp_delegation_budget"));
    assert!(
        result.to_json_within(minimum - 1).is_none(),
        "no over-limit ACP JSON may be emitted"
    );
    assert_eq!(env.spawn_count(), 0);
}

#[tokio::test]
async fn budget_at_the_minimum_deliverable_returns_the_typed_refusal() {
    let env = Env::new("budget-equal-refusal");
    let budget = minimum_deliverable_bytes("fixture");
    let runtime = Runtime::open_with(
        &env,
        env.config_limited(
            budget,
            "fixture",
            &[
                "--reply",
                "a-long-reply",
                "--stop-reason",
                "max_turn_requests",
            ],
        ),
        "user",
    );
    let run = runtime.open_run(None).await;
    let call_scope = scope(&run, "call-1");
    let witness = runtime
        .approve(&run, &call_scope, &request("fixture", "budget"))
        .await;
    let result = runtime
        .policy
        .delegate(&call_scope, &request("fixture", "budget"), &witness)
        .await;
    assert_eq!(result.status, AcpDelegationStatus::Failed, "{result:?}");
    assert_eq!(result.code, Some("acp_delegation_budget"));
    assert!(result.text.is_empty());
    assert_eq!(
        result.serialized_envelope_bytes(),
        budget,
        "the typed refusal fits the minimum safe budget exactly"
    );
    assert_eq!(
        env.spawn_count(),
        1,
        "the call ran before its outcome had to be refused"
    );
}

#[tokio::test]
async fn budget_long_stop_reason_failure_and_json_escaping_stay_bounded() {
    let env = Env::new("budget-stop-escape");
    let failure = AcpDelegationResult {
        harness_id: "fixture".to_string(),
        status: AcpDelegationStatus::Failed,
        text: String::new(),
        stop_reason: Some(AcpStopReason::MaxTurnRequests),
        truncated: false,
        code: Some("acp_stop_reason"),
        replayed: false,
    };
    let budget = failure.serialized_envelope_bytes();
    let reply = "quote\" back\\slash tab\t é😀";
    let runtime = Runtime::open_with(
        &env,
        env.config_limited(
            budget,
            "fixture",
            &["--reply", reply, "--stop-reason", "max_turn_requests"],
        ),
        "user",
    );
    let run = runtime.open_run(None).await;
    let call_scope = scope(&run, "call-1");
    let witness = runtime
        .approve(&run, &call_scope, &request("fixture", "escape"))
        .await;
    let result = runtime
        .policy
        .delegate(&call_scope, &request("fixture", "escape"), &witness)
        .await;
    assert_eq!(result.status, AcpDelegationStatus::Failed, "{result:?}");
    assert_eq!(result.stop_reason, Some(AcpStopReason::MaxTurnRequests));
    assert_eq!(result.code, Some("acp_stop_reason"));
    assert!(
        result.serialized_envelope_bytes() <= budget,
        "the escaped envelope never exceeds the public budget"
    );
}

#[tokio::test]
async fn replayed_result_obeys_the_same_public_budget() {
    let env = Env::new("budget-replay");
    let _minimal = AcpDelegationResult {
        harness_id: "fixture".to_string(),
        status: AcpDelegationStatus::Completed,
        text: String::new(),
        stop_reason: Some(AcpStopReason::EndTurn),
        truncated: false,
        code: None,
        replayed: false,
    }
    .serialized_envelope_bytes();
    let budget = minimum_deliverable_bytes("fixture") + 4;
    let runtime = Runtime::open_with(
        &env,
        env.config_limited(budget, "fixture", &["--reply", "0123456789abcdef"]),
        "user",
    );
    let run = runtime.open_run(None).await;
    let call_scope = scope(&run, "call-1");
    let request = request("fixture", "replay");
    let witness = runtime.approve(&run, &call_scope, &request).await;
    let first = runtime
        .policy
        .delegate(&call_scope, &request, &witness)
        .await;
    assert_eq!(first.status, AcpDelegationStatus::Completed, "{first:?}");
    assert!(first.truncated);
    assert!(first.serialized_envelope_bytes() <= budget);
    let replay = runtime
        .policy
        .delegate(&call_scope, &request, &witness)
        .await;
    assert!(replay.replayed);
    assert_eq!(replay.status, AcpDelegationStatus::Completed);
    assert!(
        replay.serialized_envelope_bytes() <= budget,
        "a durable replay is measured at the same public boundary"
    );
    assert_eq!(env.spawn_count(), 1);
}
