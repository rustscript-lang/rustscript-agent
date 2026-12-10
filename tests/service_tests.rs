mod common;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use rustscript_agent::ToolResult;
use rustscript_agent::capabilities::{CapabilityRisk, PrepareMetadata, PrepareOutcome};
use rustscript_agent::config::{
    ADMISSION_IDEMPOTENCY_QUERY_LIMIT_BYTES, ADMISSION_QUERY_RESULT_LIMIT_BYTES,
    ADMISSION_RUN_COL_INPUT_JSON, AdmissionSqliteCellLens, EXTENSION_SELECTION_READ_LIMIT_BYTES,
    MAX_IDEMPOTENCY_KEY_BYTES, MAX_MODEL_NAME_BYTES, MAX_PROVIDER_NAME_BYTES,
    MAX_PROVIDER_OPTIONS_BYTES, MAX_RUN_CONTEXT_STORAGE_BYTES, ProviderProfile, RunLimits,
    estimate_admission_query_bytes,
};
use rustscript_agent::{
    AdmitError, AdmitRunRequest, AgentGatewayConfig, AgentGatewayState, LlmContentBlock,
    ProviderPendingDecision, ScriptedProvider, ToolCall, ToolDescriptor, ToolRegistry,
    ToolRegistryEntry, Toolset, encode_message_content, provider_pending_may_retry,
};
use serde_json::{Value, json};
use uuid::Uuid;

fn test_source() -> &'static str {
    "pub fn run(context: map) -> map { context; }"
}

fn admit_request(provider: Option<&str>) -> AdmitRunRequest {
    AdmitRunRequest {
        input: json!({"message": "hello"}),
        provider: provider.map(str::to_string),
        platform: "service_tests".to_string(),
        ..AdmitRunRequest::default()
    }
}

fn admit_request_with_instructions(instructions: Option<String>) -> AdmitRunRequest {
    AdmitRunRequest {
        instructions,
        ..admit_request(None)
    }
}

const TEST_REQUEST_HASH: &str = "fnv64:0123456789abcdef";

fn admit_request_with_idempotency_key(key: String) -> AdmitRunRequest {
    AdmitRunRequest {
        idempotency_key: Some(key),
        idempotency_hash: Some(TEST_REQUEST_HASH.to_string()),
        graph_id: None,
        workspace_branch: None,
        ..admit_request(None)
    }
}

fn utf8_key_with_exact_bytes(byte_limit: usize) -> String {
    let mut key = String::new();
    while key.len() + '界'.len_utf8() <= byte_limit {
        key.push('界');
    }
    while key.len() < byte_limit {
        key.push('a');
    }
    assert_eq!(key.len(), byte_limit);
    key
}

fn serialized_context_envelope_bytes(context: &rustscript_agent::RunContext) -> usize {
    let mut snapshot = serde_json::to_value(context).expect("run context should serialize");
    snapshot["messages"] = json!([]);
    serde_json::to_vec(&json!({
        "schema_version": 1,
        "run_context": snapshot,
    }))
    .expect("run context envelope should serialize")
    .len()
}

/// Largest instruction payload this service admits end to end.
///
/// The bound is whichever admission guard binds first: the run-SELECT estimate,
/// the stored-snapshot size, or the composed admission parameter census that the
/// durable admission payload must fit. The SELECT estimate and the instruction
/// bytes grow together, so the largest admitted payload plus the rejected next
/// byte prove the boundary is exact for the guard that actually binds. Probing
/// real admission keeps the boundary honest instead of re-deriving the persisted
/// envelope shape here.
async fn max_admitted_instructions<F>(
    service: &std::sync::Arc<rustscript_agent::AgentService>,
    request: F,
) -> usize
where
    F: Fn(usize) -> AdmitRunRequest,
{
    fn size_rejected(error: &AdmitError) -> bool {
        match error {
            AdmitError::Invalid(message) => {
                message.contains("sqlite::query")
                    || message.contains("SELECT estimate")
                    || message.contains("exceeds the size limit")
            }
            AdmitError::Persistence(message) => {
                message.contains("managed_metadata_budget_exceeded")
            }
            _ => false,
        }
    }
    let empty = service
        .admit(request(0))
        .await
        .expect("an empty instruction payload must admit");
    service.evict_run_handle(&empty.run_id);
    let mut low = 0usize;
    let mut high = ADMISSION_QUERY_RESULT_LIMIT_BYTES;
    match service.admit(request(high)).await {
        Err(error) if size_rejected(&error) => {}
        other => panic!("instruction bytes at the full query budget must be rejected: {other:?}"),
    }
    while high - low > 1 {
        let mid = low + (high - low) / 2;
        match service.admit(request(mid)).await {
            Ok(admitted) => {
                // Free the probe's live handle so the concurrent-run limit never
                // bounds this search instead of the payload budget.
                service.evict_run_handle(&admitted.run_id);
                low = mid;
            }
            Err(error) if size_rejected(&error) => high = mid,
            Err(error) => {
                panic!("unexpected admission error at {mid} instruction bytes: {error:?}")
            }
        }
    }
    low
}

fn custom_registry() -> ToolRegistry {
    custom_registry_with_description("A later registry snapshot")
}

fn custom_registry_with_description(description: &str) -> ToolRegistry {
    let mut entry = rustscript_agent::bundled_tool_entries()
        .into_iter()
        .next()
        .expect("the built-in registry has a read tool");
    entry.descriptor = ToolDescriptor::new(
        "read_file",
        description,
        Toolset::CODING,
        "read",
        entry.descriptor.schema,
    );
    ToolRegistry::new([entry]).expect("the custom registry should validate")
}

#[test]
fn provider_profile_rejects_unknown_and_credential_bearing_options() {
    let safe = ProviderProfile::new(
        "safe-profile",
        json!({
            "profile": "safe-profile",
            "protocol": "local-agent",
            "temperature": 0.2,
            "base_url": "https://api.example.test/v1"
        }),
    )
    .expect("explicitly safe provider options should be accepted");
    assert_eq!(safe.options()["temperature"], 0.2);

    for (label, options) in [
        ("unknown option", json!({"profile": "p", "custom": true})),
        ("api key", json!({"profile": "p", "api_key": "secret"})),
        ("bare key", json!({"profile": "p", "key": "secret"})),
        (
            "header blob",
            json!({"profile": "p", "headers": {"authorization": "Bearer secret"}}),
        ),
        (
            "URL credentials",
            json!({"profile": "p", "base_url": "https://user:pass@example.test"}),
        ),
        (
            "URL query secret",
            json!({"profile": "p", "base_url": "https://api.example.test?v=secret"}),
        ),
    ] {
        assert!(
            ProviderProfile::new("unsafe-profile", options).is_err(),
            "{label} must not be retained in a run snapshot"
        );
    }
}

#[tokio::test]
async fn empty_tool_registry_is_rejected_by_the_service_setter() {
    let state = AgentGatewayState::new(AgentGatewayConfig::default())
        .expect("default gateway configuration should validate");
    let service = state.service();
    let original_identity = service.tool_registry_snapshot().identity().to_string();
    let empty = ToolRegistry::new(std::iter::empty::<ToolRegistryEntry>())
        .expect("an empty registry is structurally constructible for this boundary test");

    let error = service
        .set_tool_registry(empty)
        .expect_err("the service must reject an empty registry");
    assert!(error.contains("empty"));
    assert_eq!(
        service.tool_registry_snapshot().identity(),
        original_identity,
        "rejecting an empty registry must preserve the active registry"
    );
}

fn temporary_db_path() -> PathBuf {
    let root = std::env::var_os("TEST_TMPDIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            std::env::temp_dir().join(format!(
                "rustscript-agent-service-tests-{}",
                std::process::id()
            ))
        });
    std::fs::create_dir_all(&root).expect("test database directory should exist");
    let path = root.join(format!("{}.db", Uuid::new_v4()));
    assert_temp_db_is_lease_safe(&path);
    path
}

fn assert_temp_db_is_lease_safe(path: &Path) {
    if let Some(test_tmpdir) = std::env::var_os("TEST_TMPDIR") {
        let root = PathBuf::from(test_tmpdir);
        assert!(
            path.starts_with(&root),
            "test databases must stay under TEST_TMPDIR ({}); got {}",
            root.display(),
            path.display()
        );
        return;
    }
    let rendered = path.to_string_lossy();
    assert!(
        path.starts_with(std::env::temp_dir()),
        "test databases must use std::env::temp_dir when TEST_TMPDIR is unset: {rendered}"
    );
    let worktrees = format!("/{}s/", "worktree");
    let lease_tmp = format!("/mnt/{}/workspace/rustscript-agent/tmp/", "TEMP");
    assert!(
        !rendered.contains(&worktrees) && !rendered.contains(&lease_tmp),
        "test databases must not write into a hardcoded sibling lease path: {rendered}"
    );
}

fn replace_persisted_run_input(path: &Path, run_id: &str, input: &Value) {
    let script = r#"
import sqlite3
import sys
connection = sqlite3.connect(sys.argv[1])
connection.execute("UPDATE runs SET input_json = ? WHERE id = ?", (sys.argv[3], sys.argv[2]))
connection.commit()
connection.close()
"#;
    let output = Command::new("python3")
        .args([
            "-c",
            script,
            path.to_str()
                .expect("temporary database path should be UTF-8"),
            run_id,
            &input.to_string(),
        ])
        .output()
        .expect("python3 should be available for the SQLite fault-injection test");
    assert!(
        output.status.success(),
        "SQLite run-input rewrite failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn sqlite_admission_table_counts(path: &Path) -> Vec<i64> {
    let script = r#"
import sqlite3
import sys
connection = sqlite3.connect(sys.argv[1])
for table in ("sessions", "messages", "runs", "idempotency_records", "run_events"):
    print(connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0])
connection.close()
"#;
    let output = Command::new("python3")
        .args([
            "-c",
            script,
            path.to_str()
                .expect("temporary database path should be UTF-8"),
        ])
        .output()
        .expect("python3 should be available for the SQLite residue assertion");
    assert!(
        output.status.success(),
        "SQLite residue query failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout)
        .expect("SQLite residue counts should be UTF-8")
        .lines()
        .map(|line| {
            line.parse()
                .expect("SQLite residue count should be an integer")
        })
        .collect()
}

#[tokio::test]
async fn admission_captures_real_registry_provider_options_limits_and_metadata() {
    let state = AgentGatewayState::with_agent_source(AgentGatewayConfig::default(), test_source())
        .expect("agent source should compile");
    let service = state.service();
    let admitted = service
        .admit(admit_request(None))
        .await
        .expect("admission should succeed");

    let context = service
        .run_context(&admitted.run_id)
        .expect("admission should capture a context");
    let schemas = context
        .tool_schemas
        .as_array()
        .expect("tool schemas should be an array");
    assert!(!schemas.is_empty(), "the coding registry must expose tools");
    assert!(schemas.iter().any(|schema| schema["name"] == "read_file"));

    let metadata = context
        .metadata
        .as_object()
        .expect("context metadata should be an object");
    let registry_snapshot = service
        .run_registry_snapshot(&admitted.run_id)
        .expect("the registry executor snapshot should be retained");
    assert_eq!(registry_snapshot.identity(), metadata["registry_identity"]);
    assert_eq!(metadata["schema_version"], 1);
    assert_eq!(metadata["registry_identity"], metadata["toolset_hash"]);
    assert!(metadata["registry_identity"].as_str().is_some_and(|value| {
        value.starts_with("sha256:") && value.len() == "sha256:".len() + 64
    }));

    let provider_options = context
        .provider_options
        .as_object()
        .expect("provider options should be an object");
    assert!(!provider_options.is_empty());
    assert_eq!(provider_options["profile"], "local-agent");
    assert!(!context.limits["max_turns"].is_null());
    assert!(!context.limits["max_tool_calls"].is_null());
    assert!(!context.limits["max_tool_output_bytes"].is_null());
    let workspace = context.limits["workspace_root"]
        .as_str()
        .expect("workspace root should be serialized as a path");
    assert!(Path::new(workspace).is_absolute());
    assert!(Path::new(workspace).is_dir());
}

#[tokio::test]
async fn an_admitted_run_keeps_its_snapshot_when_later_runs_change_defaults() {
    let state = AgentGatewayState::with_agent_source(AgentGatewayConfig::default(), test_source())
        .expect("agent source should compile");
    let service = state.service();
    let first = service
        .admit(admit_request(None))
        .await
        .expect("first admission should succeed");
    let first_context = service
        .run_context(&first.run_id)
        .expect("first context should exist");

    let later_limits = RunLimits::new(9, 11, 32 * 1024, std::env::current_dir().unwrap())
        .expect("later limits should validate");
    service
        .set_tool_registry(custom_registry())
        .expect("tool registry should be accepted");
    service
        .set_provider_profile(
            ProviderProfile::new(
                "local-agent",
                json!({"profile": "later-profile", "temperature": 0.2}),
            )
            .expect("provider profile should validate"),
        )
        .expect("provider profile should be accepted");
    service
        .set_run_limits(later_limits)
        .expect("later limits should be accepted");

    assert_eq!(
        service
            .run_context(&first.run_id)
            .expect("first context should remain available"),
        first_context,
        "changing service defaults must not mutate an admitted run"
    );

    let second = service
        .admit(admit_request(Some("local-agent")))
        .await
        .expect("second admission should succeed");
    let second_context = service
        .run_context(&second.run_id)
        .expect("second context should exist");
    assert_ne!(
        second_context.metadata["registry_identity"],
        first_context.metadata["registry_identity"]
    );
    assert_eq!(second_context.provider_options["profile"], "later-profile");
    assert_eq!(second_context.limits["max_turns"], 9);
    assert_eq!(second_context.limits["max_tool_calls"], 11);
    assert_eq!(second_context.limits["max_tool_output_bytes"], 32 * 1024);
}

#[tokio::test]
async fn persisted_run_context_is_authoritative_across_same_session_registry_changes() {
    let path = temporary_db_path();
    let workspace_a = std::env::current_dir().expect("the test workspace should exist");
    let workspace_b = PathBuf::from("/tmp");
    let registry_a = custom_registry_with_description("registry A");
    let registry_b = custom_registry_with_description("registry B");
    let profile_a = ProviderProfile::new(
        "provider-a",
        json!({
            "profile": "profile-a",
            "protocol": "local-agent",
            "temperature": 0.1
        }),
    )
    .expect("provider A options should validate");
    let profile_b = ProviderProfile::new(
        "provider-b",
        json!({
            "profile": "profile-b",
            "protocol": "local-agent",
            "temperature": 0.9
        }),
    )
    .expect("provider B options should validate");
    let limits_a = RunLimits::new(3, 4, 4096, &workspace_a).expect("limits A should validate");
    let limits_b = RunLimits::new(8, 9, 8192, &workspace_b).expect("limits B should validate");

    let state = AgentGatewayState::with_agent_source_and_sqlite(
        AgentGatewayConfig::default(),
        test_source(),
        &path,
    )
    .expect("SQLite gateway should open");
    let service = state.service();
    service
        .set_tool_registry(registry_a)
        .expect("tool registry should be accepted");
    service
        .set_provider_profile(profile_a)
        .expect("provider A should be accepted");
    service
        .set_run_limits(limits_a)
        .expect("limits A should be accepted");

    let first = service
        .admit(AdmitRunRequest {
            input: json!({"message": "run A", "marker": "immutable-A"}),
            model: Some("model-A".to_string()),
            provider: Some("provider-a".to_string()),
            instructions: Some("system prompt A".to_string()),
            platform: "platform-A".to_string(),
            ..AdmitRunRequest::default()
        })
        .await
        .expect("run A admission should succeed");
    let first_context = service
        .run_context(&first.run_id)
        .expect("run A context should exist");

    service
        .set_tool_registry(registry_b)
        .expect("tool registry should be accepted");
    service
        .set_provider_profile(profile_b)
        .expect("provider B should be accepted");
    service
        .set_run_limits(limits_b)
        .expect("limits B should be accepted");
    let second = service
        .admit(AdmitRunRequest {
            input: json!({"message": "run B", "marker": "immutable-B"}),
            session_id: Some(first.session_id.clone()),
            model: Some("model-B".to_string()),
            provider: Some("provider-b".to_string()),
            instructions: Some("system prompt B".to_string()),
            platform: "platform-B".to_string(),
            ..AdmitRunRequest::default()
        })
        .await
        .expect("run B admission should succeed");
    let second_context = service
        .run_context(&second.run_id)
        .expect("run B context should exist");
    assert_ne!(
        first_context.metadata["registry_identity"],
        second_context.metadata["registry_identity"]
    );
    assert_eq!(second_context.input["marker"], "immutable-B");

    let persistence = state
        .persistence()
        .expect("persistence should be configured");
    persistence
        .session_touch(&json!({
            "session_id": first.session_id,
            "status": "active",
            "generation": 0,
            "system_prompt": "session touch prompt",
            "model": "session touch model",
            "provider": "session touch provider",
            "toolset_hash": "session-touch-registry",
            "metadata_json": "{}",
            "title": "session touch",
            "end_reason": "",
            "now_ms": 2
        }))
        .expect("an ordinary session touch should succeed");
    drop(persistence);
    drop(state);

    let resumed = AgentGatewayState::with_agent_source_and_sqlite(
        AgentGatewayConfig::default(),
        test_source(),
        &path,
    )
    .expect("the persisted gateway should reopen");
    let resumed_service = resumed.service();
    resumed_service
        .set_tool_registry(custom_registry_with_description("registry B"))
        .expect("tool registry should be accepted");
    resumed_service
        .set_provider_profile(
            ProviderProfile::new(
                "provider-b",
                json!({
                    "profile": "profile-b-current",
                    "protocol": "local-agent",
                    "temperature": 0.8
                }),
            )
            .expect("the current provider should validate"),
        )
        .expect("the current provider should be accepted");
    resumed_service
        .set_run_limits(RunLimits::new(20, 21, 16384, &workspace_b).expect("current limits"))
        .expect("the current limits should be accepted");

    let resumed_first = resumed_service
        .resume_context(&first.run_id)
        .expect("run A must remain resumable after run B and a session touch");
    assert_eq!(resumed_first, first_context);
    let resumed_second = resumed_service
        .resume_context(&second.run_id)
        .expect("run B should also resume");
    assert_eq!(resumed_second, second_context);
    assert!(matches!(
        resumed_service.verify_run_context(&second.run_id),
        Ok(())
    ));
    assert!(matches!(
        resumed_service.verify_run_context(&first.run_id),
        Err(rustscript_agent::service::RunContextError::RegistryMismatch { .. })
    ));
    drop(resumed);
    std::fs::remove_file(path).expect("temporary SQLite state should be removed");
}

#[tokio::test]
async fn admission_persistence_failure_is_typed_and_leaves_no_residue() {
    let path = temporary_db_path();
    let request = AdmitRunRequest {
        input: json!({"message": "fault-injected"}),
        platform: "service_tests".to_string(),
        idempotency_key: Some("atomic-admission-key".to_string()),
        idempotency_hash: Some(TEST_REQUEST_HASH.to_string()),
        graph_id: None,
        workspace_branch: None,
        ..AdmitRunRequest::default()
    };
    let state = AgentGatewayState::with_agent_source_and_sqlite(
        AgentGatewayConfig::default(),
        test_source(),
        &path,
    )
    .expect("SQLite gateway should open");
    state
        .persistence()
        .expect("persistence should be configured")
        .shutdown();
    let error = state
        .service()
        .admit(request.clone())
        .await
        .expect_err("a closed persistence worker must reject admission");
    assert!(matches!(error, AdmitError::Persistence(_)));
    assert_eq!(state.service().handle_count(), 0);
    drop(state);

    let reopened = AgentGatewayState::with_agent_source_and_sqlite(
        AgentGatewayConfig::default(),
        test_source(),
        &path,
    )
    .expect("the SQLite gateway should reopen after the injected fault");
    let admitted = reopened
        .service()
        .admit(request)
        .await
        .expect("the same idempotency key should be available after the failed transaction");
    assert!(
        !admitted.replayed,
        "the failed admission must leave no replay record"
    );
    drop(reopened);
    std::fs::remove_file(path).expect("temporary SQLite state should be removed");
}

#[tokio::test]
async fn maximum_provider_options_and_messages_remain_admissible() {
    let state = AgentGatewayState::with_agent_source(AgentGatewayConfig::default(), test_source())
        .expect("agent source should compile");
    let service = state.service();
    let provider_profile = ProviderProfile::new(
        "large-provider",
        json!({
            "base_url": format!("https://example.test/{}", "x".repeat(4059)),
            "profile": "p".repeat(4080),
            "protocol": "q".repeat(4080),
            "reasoning_effort": "r".repeat(4080),
        }),
    )
    .expect("a provider option payload at the configured maximum should validate");
    assert_eq!(
        serde_json::to_vec(provider_profile.options())
            .expect("provider options should serialize")
            .len(),
        MAX_PROVIDER_OPTIONS_BYTES
    );
    service
        .set_provider_profile(provider_profile.clone())
        .expect("the maximum provider option payload should be retained");

    let admitted = service
        .admit(AdmitRunRequest {
            input: json!({"message": "m".repeat(2048)}),
            provider: Some("large-provider".to_string()),
            platform: "service_tests".to_string(),
            ..AdmitRunRequest::default()
        })
        .await
        .expect("maximum provider options with a normal maximum message should admit");
    let context = service
        .run_context(&admitted.run_id)
        .expect("the admitted context should be retained");
    assert_eq!(context.provider_options, *provider_profile.options());
    assert!(serialized_context_envelope_bytes(&context) <= MAX_RUN_CONTEXT_STORAGE_BYTES);
}

#[tokio::test]
async fn admission_budget_accepts_largest_context_and_rejects_one_byte_over() {
    let path = temporary_db_path();
    let state = AgentGatewayState::with_agent_source_and_sqlite(
        AgentGatewayConfig::default(),
        test_source(),
        &path,
    )
    .expect("SQLite gateway should open");
    let service = state.service();
    let exact_len = max_admitted_instructions(&service, |len| {
        admit_request_with_instructions(Some("i".repeat(len)))
    })
    .await;
    // The bound must stay a real payload budget: the census may cut below the
    // 64KiB run-SELECT budget, but it must not shrink admission under 32KiB.
    assert!(
        exact_len >= 32 * 1024,
        "the admitted instruction payload must stay above 32KiB: {exact_len}"
    );

    let admitted = service
        .admit(admit_request_with_instructions(Some("i".repeat(exact_len))))
        .await
        .expect("the largest admissible context must be admitted");
    let admitted_context = service
        .run_context(&admitted.run_id)
        .expect("the boundary context should be retained");
    assert!(serialized_context_envelope_bytes(&admitted_context) <= MAX_RUN_CONTEXT_STORAGE_BYTES);

    let error = service
        .admit(admit_request_with_instructions(Some(
            "i".repeat(exact_len + 1),
        )))
        .await
        .expect_err("one byte beyond the admission budget must be rejected");
    // The durable admission parameter census binds before the 64KiB run-SELECT
    // budget here; the SELECT boundary itself is asserted exactly by the
    // estimator unit tests in `config`.
    assert!(
        match &error {
            AdmitError::Invalid(message) =>
                message.contains("sqlite::query") || message.contains("SELECT estimate"),
            AdmitError::Persistence(message) =>
                message.contains("managed_metadata_budget_exceeded"),
            _ => false,
        },
        "the over-budget context must be rejected by a size budget: {error:?}"
    );
    drop(service);
    drop(state);
    std::fs::remove_file(path).expect("temporary SQLite state should be removed");
}

#[tokio::test]
async fn oversized_context_is_rejected_before_atomic_admission_and_leaves_no_residue() {
    let path = temporary_db_path();
    let request = AdmitRunRequest {
        input: json!({"message": "x".repeat(100_000)}),
        platform: "service_tests".to_string(),
        idempotency_key: Some("oversized-context-key".to_string()),
        idempotency_hash: Some(TEST_REQUEST_HASH.to_string()),
        graph_id: None,
        workspace_branch: None,
        ..AdmitRunRequest::default()
    };
    let state = AgentGatewayState::with_agent_source_and_sqlite(
        AgentGatewayConfig::default(),
        test_source(),
        &path,
    )
    .expect("SQLite gateway should open");
    let service = state.service();
    let error = service
        .admit(request)
        .await
        .expect_err("an oversized context must be rejected before admission persistence");
    assert!(
        matches!(
            error,
            AdmitError::Invalid(ref message) if message.contains("run context")
        ),
        "oversized context should fail validation, got {error:?}"
    );
    assert_eq!(service.handle_count(), 0);
    drop(service);
    drop(state);

    assert_eq!(
        sqlite_admission_table_counts(&path),
        vec![0, 0, 0, 0, 0],
        "a rejected context must leave no durable admission rows"
    );
    std::fs::remove_file(path).expect("temporary SQLite state should be removed");
}

#[tokio::test]
async fn exact_max_idempotency_key_is_admitted_and_resumes() {
    let path = temporary_db_path();
    let key = "k".repeat(MAX_IDEMPOTENCY_KEY_BYTES);
    let request = admit_request_with_idempotency_key(key);
    let expected_input = request.input.clone();
    let state = AgentGatewayState::with_agent_source_and_sqlite(
        AgentGatewayConfig::default(),
        test_source(),
        &path,
    )
    .expect("SQLite gateway should open");
    let service = state.service();
    let admitted = service
        .admit(request.clone())
        .await
        .expect("an idempotency key at the byte limit should be admitted");
    let run_id = admitted.run_id.clone();
    let session_id = admitted.session_id.clone();
    drop(service);
    drop(state);

    let reopened = AgentGatewayState::with_agent_source_and_sqlite(
        AgentGatewayConfig::default(),
        test_source(),
        &path,
    )
    .expect("the SQLite gateway should reopen");
    let reopened_service = reopened.service();
    let resumed = reopened_service
        .resume_context(&run_id)
        .expect("the exact-limit admission context should resume");
    assert_eq!(resumed.run_id, run_id);
    assert_eq!(resumed.session_id, session_id);
    assert_eq!(resumed.input, expected_input);

    let replayed = reopened_service
        .admit(request)
        .await
        .expect("the exact-limit idempotency key should replay after restart");
    assert!(replayed.replayed);
    assert_eq!(replayed.run_id, run_id);
    assert_eq!(replayed.session_id, session_id);
    drop(reopened_service);
    drop(reopened);
    let persistence =
        rustscript_agent::GatewayPersistence::open(&AgentGatewayConfig::default(), &path)
            .expect("reopen pin store");
    let pin = rustscript_agent::plugins::PluginControlStore::new(&persistence)
        .pin_for_run(&run_id)
        .expect("max-key admission must persist a pin");
    assert_eq!(pin["pinned"], true, "{pin}");
    assert!(
        pin.to_string().contains("tool_only"),
        "the max key must travel the persistent ToolOnly pin path: {pin}"
    );
    drop(persistence);
    std::fs::remove_file(path).expect("temporary SQLite state should be removed");
}

#[tokio::test]
async fn tool_only_pin_admits_replays_and_resumes_its_max_instruction_input() {
    assert_eq!(ADMISSION_IDEMPOTENCY_QUERY_LIMIT_BYTES, 8 * 1024);
    assert_eq!(EXTENSION_SELECTION_READ_LIMIT_BYTES, 131_072);
    let path = temporary_db_path();
    let state = AgentGatewayState::with_agent_source_and_sqlite(
        AgentGatewayConfig::default(),
        test_source(),
        &path,
    )
    .expect("SQLite gateway should open");
    let service = state.service();
    let exact_len = max_admitted_instructions(&service, |len| AdmitRunRequest {
        instructions: Some("i".repeat(len)),
        idempotency_key: Some(format!("k{len:08}")),
        idempotency_hash: Some(format!("fnv64:{len:016x}")),
        ..admit_request(None)
    })
    .await;
    drop(service);
    drop(state);
    std::fs::remove_file(&path).expect("probe database should be removed");
    assert!(
        exact_len >= 32 * 1024,
        "old ToolOnly budget must not shrink below 32KiB: {exact_len}"
    );
    let path = temporary_db_path();
    let fresh = AgentGatewayState::with_agent_source_and_sqlite(
        AgentGatewayConfig::default(),
        test_source(),
        &path,
    )
    .expect("fresh gateway should open");
    let service = fresh.service();
    let request = AdmitRunRequest {
        instructions: Some("i".repeat(exact_len)),
        idempotency_key: Some(format!("k{exact_len:08}")),
        idempotency_hash: Some(format!("fnv64:{exact_len:016x}")),
        ..admit_request(None)
    };
    let admitted = service
        .admit(request.clone())
        .await
        .expect("max ToolOnly business input should admit");
    let run_id = admitted.run_id.clone();
    let resumed = service
        .resume_context(&run_id)
        .expect("admitted ToolOnly context should resume");
    assert_eq!(resumed.run_id, run_id);
    drop(service);
    drop(fresh);
    let reopened = AgentGatewayState::with_agent_source_and_sqlite(
        AgentGatewayConfig::default(),
        test_source(),
        &path,
    )
    .expect("gateway should reopen");
    let reopened_service = reopened.service();
    let replayed = reopened_service
        .admit(request)
        .await
        .expect("max ToolOnly input should replay");
    assert!(replayed.replayed);
    assert_eq!(replayed.run_id, run_id);
    let over = reopened_service
        .admit(AdmitRunRequest {
            instructions: Some("i".repeat(exact_len + 1)),
            idempotency_key: Some("tool-only-max-over".to_string()),
            idempotency_hash: Some(TEST_REQUEST_HASH.to_string()),
            ..admit_request(None)
        })
        .await
        .expect_err("one byte over the old ToolOnly budget must be rejected");
    assert!(matches!(
        over,
        AdmitError::Invalid(_) | AdmitError::Persistence(_)
    ));
    drop(reopened_service);
    drop(reopened);
    let persistence =
        rustscript_agent::GatewayPersistence::open(&AgentGatewayConfig::default(), &path)
            .expect("reopen pin store");
    let pin = rustscript_agent::plugins::PluginControlStore::new(&persistence)
        .pin_for_run(&run_id)
        .expect("max ToolOnly input must persist a pin");
    assert!(
        pin.to_string().contains("tool_only"),
        "max business input must stay on the ToolOnly pin: {pin}"
    );
    drop(persistence);
    std::fs::remove_file(path).expect("temporary SQLite state should be removed");
}

#[tokio::test]
async fn multibyte_idempotency_key_boundary_counts_utf8_bytes() {
    let path = temporary_db_path();
    let state = AgentGatewayState::with_agent_source_and_sqlite(
        AgentGatewayConfig::default(),
        test_source(),
        &path,
    )
    .expect("SQLite gateway should open");
    let service = state.service();
    let key = utf8_key_with_exact_bytes(MAX_IDEMPOTENCY_KEY_BYTES);
    assert!(
        key.chars().count() < key.len(),
        "the boundary fixture must contain multibyte UTF-8 characters"
    );
    service
        .admit(admit_request_with_idempotency_key(key.clone()))
        .await
        .expect("a valid UTF-8 key at the byte limit should be admitted");

    let error = service
        .admit(admit_request_with_idempotency_key(format!("{key}a")))
        .await
        .expect_err("one additional UTF-8 byte must exceed the byte limit");
    assert!(matches!(
        error,
        AdmitError::Invalid(message) if message.contains("idempotency key")
    ));
    drop(service);
    drop(state);
    std::fs::remove_file(path).expect("temporary SQLite state should be removed");
}

#[tokio::test]
async fn idempotency_key_one_byte_over_limit_is_typed_invalid_and_leaves_no_residue() {
    let path = temporary_db_path();
    let request = admit_request_with_idempotency_key("k".repeat(MAX_IDEMPOTENCY_KEY_BYTES + 1));
    let state = AgentGatewayState::with_agent_source_and_sqlite(
        AgentGatewayConfig::default(),
        test_source(),
        &path,
    )
    .expect("SQLite gateway should open");
    let service = state.service();
    let error = service
        .admit(request)
        .await
        .expect_err("one byte beyond the idempotency key limit must be rejected");
    assert!(matches!(
        error,
        AdmitError::Invalid(message) if message.contains("idempotency key")
    ));
    assert_eq!(service.handle_count(), 0);
    drop(service);
    drop(state);

    assert_eq!(
        sqlite_admission_table_counts(&path),
        vec![0, 0, 0, 0, 0],
        "a rejected idempotency key must leave no durable admission rows"
    );
    std::fs::remove_file(path).expect("temporary SQLite state should be removed");
}

#[tokio::test]
async fn idempotency_key_grammar_rejects_empty_whitespace_and_control_values() {
    let state = AgentGatewayState::with_agent_source(AgentGatewayConfig::default(), test_source())
        .expect("agent source should compile");
    let service = state.service();
    for key in [
        "",
        "contains space",
        "contains\nnewline",
        "contains\u{7f}control",
    ] {
        let error = service
            .admit(admit_request_with_idempotency_key(key.to_string()))
            .await
            .expect_err("invalid idempotency-key grammar must be rejected");
        assert!(
            matches!(error, AdmitError::Invalid(message) if message.contains("idempotency key"))
        );
    }
}

#[tokio::test]
async fn maximum_key_and_provider_context_remain_below_the_admission_output_bound() {
    let path = temporary_db_path();
    let state = AgentGatewayState::with_agent_source_and_sqlite(
        AgentGatewayConfig::default(),
        test_source(),
        &path,
    )
    .expect("SQLite gateway should open");
    let service = state.service();
    let provider_profile = ProviderProfile::new(
        "large-provider-with-key",
        json!({
            "base_url": format!("https://example.test/{}", "x".repeat(4059)),
            "profile": "p".repeat(4080),
            "protocol": "q".repeat(4080),
            "reasoning_effort": "r".repeat(4080),
        }),
    )
    .expect("the maximum provider option payload should validate");
    service
        .set_provider_profile(provider_profile)
        .expect("the provider profile should be retained");
    let key = "k".repeat(MAX_IDEMPOTENCY_KEY_BYTES);
    let admitted = service
        .admit(AdmitRunRequest {
            input: json!({"message": "m".repeat(2048)}),
            provider: Some("large-provider-with-key".to_string()),
            idempotency_key: Some(key.clone()),
            idempotency_hash: Some(TEST_REQUEST_HASH.to_string()),
            graph_id: None,
            workspace_branch: None,
            platform: "service_tests".to_string(),
            ..AdmitRunRequest::default()
        })
        .await
        .expect("the maximum key and provider context should fit the RSS result bound");
    let context = service
        .run_context(&admitted.run_id)
        .expect("the admitted context should be retained");
    let context_bytes = serialized_context_envelope_bytes(&context);
    assert!(context_bytes <= MAX_RUN_CONTEXT_STORAGE_BYTES);
    let mut lens = AdmissionSqliteCellLens::for_tests();
    lens.input_json = context_bytes;
    lens.provider = "large-provider-with-key".len();
    lens.model = context.model.len();
    lens.idempotency_key = key.len();
    lens.has_idempotency = true;
    lens.platform = context.platform.len();
    lens.system_prompt = context.system_prompt.as_deref().unwrap_or("").len();
    estimate_admission_query_bytes(lens)
        .expect("the maximum key and provider context must be estimable")
        .ensure_fits()
        .expect("the maximum key and provider context must fit the sqlite::query budget");
    drop(service);
    drop(state);
    std::fs::remove_file(path).expect("temporary SQLite state should be removed");
}

fn max_provider_name() -> String {
    "p".repeat(MAX_PROVIDER_NAME_BYTES)
}

fn max_model_name() -> String {
    "m".repeat(MAX_MODEL_NAME_BYTES)
}

fn register_named_provider(service: &rustscript_agent::AgentService, name: &str) {
    service
        .set_provider_profile(
            ProviderProfile::new(
                name.to_string(),
                json!({"profile": "p", "protocol": "local-agent"}),
            )
            .expect("a bounded provider name should validate"),
        )
        .expect("the provider profile should be retained");
}

#[tokio::test]
async fn model_and_provider_bounds_reject_one_byte_over_and_leave_no_residue() {
    let path = temporary_db_path();
    let state = AgentGatewayState::with_agent_source_and_sqlite(
        AgentGatewayConfig::default(),
        test_source(),
        &path,
    )
    .expect("SQLite gateway should open");
    let service = state.service();
    let model_error = service
        .admit(AdmitRunRequest {
            model: Some(format!("{}x", max_model_name())),
            platform: "service_tests".to_string(),
            ..AdmitRunRequest::default()
        })
        .await
        .expect_err("one byte beyond the model bound must be rejected");
    assert!(matches!(
        model_error,
        AdmitError::Invalid(message) if message.contains("model")
    ));
    let provider_error = service
        .admit(AdmitRunRequest {
            provider: Some(format!("{}x", max_provider_name())),
            platform: "service_tests".to_string(),
            ..AdmitRunRequest::default()
        })
        .await
        .expect_err("one byte beyond the provider bound must be rejected");
    assert!(matches!(
        provider_error,
        AdmitError::Invalid(message) if message.contains("provider")
    ));
    assert_eq!(service.handle_count(), 0);
    drop(service);
    drop(state);
    assert_eq!(
        sqlite_admission_table_counts(&path),
        vec![0, 0, 0, 0, 0],
        "rejected model/provider names must leave no durable admission rows"
    );
    std::fs::remove_file(path).expect("temporary SQLite state should be removed");
}

#[tokio::test]
async fn model_and_provider_grammar_rejects_empty_whitespace_and_controls() {
    let state = AgentGatewayState::with_agent_source(AgentGatewayConfig::default(), test_source())
        .expect("agent source should compile");
    let service = state.service();
    for value in [
        "",
        "contains space",
        "contains\nnewline",
        "contains\u{7f}control",
    ] {
        let model_error = service
            .admit(AdmitRunRequest {
                model: Some(value.to_string()),
                platform: "service_tests".to_string(),
                ..AdmitRunRequest::default()
            })
            .await
            .expect_err("invalid model grammar must be rejected");
        assert!(matches!(
            model_error,
            AdmitError::Invalid(message) if message.contains("model")
        ));
        if !value.is_empty() {
            let provider_error = service
                .admit(AdmitRunRequest {
                    provider: Some(value.to_string()),
                    platform: "service_tests".to_string(),
                    ..AdmitRunRequest::default()
                })
                .await
                .expect_err("invalid provider grammar must be rejected");
            assert!(matches!(
                provider_error,
                AdmitError::Invalid(message) if message.contains("provider")
            ));
        }
    }
}

#[tokio::test]
async fn multibyte_model_boundary_counts_utf8_bytes() {
    let path = temporary_db_path();
    let state = AgentGatewayState::with_agent_source_and_sqlite(
        AgentGatewayConfig::default(),
        test_source(),
        &path,
    )
    .expect("SQLite gateway should open");
    let service = state.service();
    let model = utf8_key_with_exact_bytes(MAX_MODEL_NAME_BYTES);
    assert!(
        model.chars().count() < model.len(),
        "the boundary fixture must contain multibyte UTF-8 characters"
    );
    service
        .admit(AdmitRunRequest {
            model: Some(model.clone()),
            platform: "service_tests".to_string(),
            ..AdmitRunRequest::default()
        })
        .await
        .expect("a valid UTF-8 model at the byte limit should be admitted");
    let error = service
        .admit(AdmitRunRequest {
            model: Some(format!("{model}a")),
            platform: "service_tests".to_string(),
            ..AdmitRunRequest::default()
        })
        .await
        .expect_err("one additional UTF-8 byte must exceed the model bound");
    assert!(matches!(
        error,
        AdmitError::Invalid(message) if message.contains("model")
    ));
    drop(service);
    drop(state);
    std::fs::remove_file(path).expect("temporary SQLite state should be removed");
}

#[tokio::test]
async fn model_padded_max_combination_admits_at_the_admission_budget_and_resumes() {
    let path = temporary_db_path();
    let state = AgentGatewayState::with_agent_source_and_sqlite(
        AgentGatewayConfig::default(),
        test_source(),
        &path,
    )
    .expect("SQLite gateway should open");
    let service = state.service();
    let provider = max_provider_name();
    let model = max_model_name();
    register_named_provider(&service, &provider);
    // Every probe keeps the maximum key length so only the instruction bytes
    // move, while a distinct value per probe prevents idempotent replay.
    let probes = std::sync::atomic::AtomicUsize::new(0);
    let exact_len = max_admitted_instructions(&service, |len| {
        let probe = probes.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        AdmitRunRequest {
            instructions: Some("i".repeat(len)),
            model: Some(model.clone()),
            provider: Some(provider.clone()),
            idempotency_key: Some(format!(
                "{}{:04x}",
                "k".repeat(MAX_IDEMPOTENCY_KEY_BYTES - 4),
                probe
            )),
            idempotency_hash: Some(format!("fnv64:{:016x}", probe)),
            graph_id: None,
            workspace_branch: None,
            platform: "service_tests".to_string(),
            ..AdmitRunRequest::default()
        }
    })
    .await;
    let admitted = service
        .admit(AdmitRunRequest {
            instructions: Some("i".repeat(exact_len)),
            model: Some(model.clone()),
            provider: Some(provider.clone()),
            idempotency_key: Some("e".repeat(MAX_IDEMPOTENCY_KEY_BYTES)),
            idempotency_hash: Some("fnv64:0123456789abcdee".to_string()),
            graph_id: None,
            workspace_branch: None,
            platform: "service_tests".to_string(),
            ..AdmitRunRequest::default()
        })
        .await
        .expect("the largest model-padded envelope the admission budget allows must admit");
    let run_id = admitted.run_id.clone();
    let session_id = admitted.session_id.clone();
    drop(service);
    drop(state);

    let reopened = AgentGatewayState::with_agent_source_and_sqlite(
        AgentGatewayConfig::default(),
        test_source(),
        &path,
    )
    .expect("the SQLite gateway should reopen");
    let reopened_service = reopened.service();
    register_named_provider(&reopened_service, &provider);
    let resumed = reopened_service
        .resume_context(&run_id)
        .expect("the model-padded admission must not omit the post-commit run row");
    assert_eq!(resumed.run_id, run_id);
    assert_eq!(resumed.session_id, session_id);
    drop(reopened_service);
    drop(reopened);
    std::fs::remove_file(path).expect("temporary SQLite state should be removed");
}

#[tokio::test]
async fn model_padded_query_budget_one_byte_over_leaves_no_residue() {
    let sizing_state =
        AgentGatewayState::with_agent_source(AgentGatewayConfig::default(), test_source())
            .expect("agent source should compile");
    let sizing_service = sizing_state.service();
    let provider = max_provider_name();
    let model = max_model_name();
    let key = "k".repeat(MAX_IDEMPOTENCY_KEY_BYTES);
    register_named_provider(&sizing_service, &provider);
    let probes = std::sync::atomic::AtomicUsize::new(0);
    let exact_len = max_admitted_instructions(&sizing_service, |len| {
        let probe = probes.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        AdmitRunRequest {
            instructions: Some("i".repeat(len)),
            model: Some(model.clone()),
            provider: Some(provider.clone()),
            idempotency_key: Some(format!(
                "{}{:04x}",
                "k".repeat(MAX_IDEMPOTENCY_KEY_BYTES - 4),
                probe
            )),
            idempotency_hash: Some(format!("fnv64:{:016x}", probe)),
            graph_id: None,
            workspace_branch: None,
            platform: "service_tests".to_string(),
            ..AdmitRunRequest::default()
        }
    })
    .await;
    drop(sizing_service);
    drop(sizing_state);

    let path = temporary_db_path();
    let state = AgentGatewayState::with_agent_source_and_sqlite(
        AgentGatewayConfig::default(),
        test_source(),
        &path,
    )
    .expect("SQLite gateway should open");
    let service = state.service();
    register_named_provider(&service, &provider);
    let error = service
        .admit(AdmitRunRequest {
            instructions: Some("i".repeat(exact_len + 1)),
            model: Some(model),
            provider: Some(provider),
            idempotency_key: Some(key),
            idempotency_hash: Some(TEST_REQUEST_HASH.to_string()),
            graph_id: None,
            workspace_branch: None,
            platform: "service_tests".to_string(),
            ..AdmitRunRequest::default()
        })
        .await
        .expect_err("a model-padded envelope one byte over the admission budget must be rejected");
    assert!(matches!(
        error,
        AdmitError::Invalid(message) if message.contains("sqlite::query") || message.contains("SELECT estimate")
    ));
    assert_eq!(service.handle_count(), 0);
    drop(service);
    drop(state);
    assert_eq!(
        sqlite_admission_table_counts(&path),
        vec![0, 0, 0, 0, 0],
        "a rejected query-budget admission must leave no durable rows"
    );
    std::fs::remove_file(path).expect("temporary SQLite state should be removed");
}

#[tokio::test]
async fn empty_persisted_schema_snapshot_is_rejected_on_resume() {
    let path = temporary_db_path();
    let state = AgentGatewayState::with_agent_source_and_sqlite(
        AgentGatewayConfig::default(),
        test_source(),
        &path,
    )
    .expect("SQLite gateway should open");
    let service = state.service();
    let admitted = service
        .admit(admit_request(None))
        .await
        .expect("admission should succeed");
    let mut context = serde_json::to_value(
        service
            .run_context(&admitted.run_id)
            .expect("the captured context should exist"),
    )
    .expect("run context should serialize");
    context["tool_schemas"] = json!([]);
    let envelope = json!({"schema_version": 1, "run_context": context});
    drop(state);
    replace_persisted_run_input(&path, &admitted.run_id, &envelope);

    let reopened = AgentGatewayState::with_agent_source_and_sqlite(
        AgentGatewayConfig::default(),
        test_source(),
        &path,
    )
    .expect("the SQLite gateway should reopen");
    let error = reopened
        .service()
        .resume_context(&admitted.run_id)
        .expect_err("an empty persisted schema snapshot must be rejected");
    assert!(matches!(
        error,
        rustscript_agent::service::RunContextError::InvalidMetadata { .. }
    ));
    drop(reopened);
    std::fs::remove_file(path).expect("temporary SQLite state should be removed");
}

#[tokio::test]
async fn session_metadata_replacement_cannot_block_run_scoped_admission() {
    let path = temporary_db_path();
    let state = AgentGatewayState::with_agent_source_and_sqlite(
        AgentGatewayConfig::default(),
        test_source(),
        &path,
    )
    .expect("SQLite gateway should open");
    let service = state.service();
    let first = service
        .admit(admit_request(None))
        .await
        .expect("first admission should succeed");
    let persistence = state
        .persistence()
        .expect("persistence should be configured");
    persistence
        .session_touch(&json!({
            "session_id": first.session_id,
            "status": "active",
            "generation": 0,
            "system_prompt": "replaced",
            "model": "replaced",
            "provider": "replaced",
            "toolset_hash": "replaced",
            "metadata_json": "[]",
            "title": "replaced",
            "end_reason": "",
            "now_ms": 2
        }))
        .expect("session touch should succeed");
    drop(persistence);
    drop(state);

    let reopened = AgentGatewayState::with_agent_source_and_sqlite(
        AgentGatewayConfig::default(),
        test_source(),
        &path,
    )
    .expect("the SQLite gateway should reopen");
    let second = reopened
        .service()
        .admit(AdmitRunRequest {
            input: json!({"message": "after touch"}),
            session_id: Some(first.session_id),
            platform: "service_tests".to_string(),
            ..AdmitRunRequest::default()
        })
        .await
        .expect("session-level metadata replacement must not block admission");
    assert!(!second.replayed);
    drop(reopened);
    std::fs::remove_file(path).expect("temporary SQLite state should be removed");
}

#[tokio::test]
async fn terminal_contexts_and_registries_are_cleaned_by_the_lifecycle_janitor() {
    let config = AgentGatewayConfig {
        terminal_run_ttl: Duration::from_millis(20),
        janitor_interval: Duration::from_millis(5),
        ..AgentGatewayConfig::default()
    };
    let state = AgentGatewayState::with_agent_source(config, test_source())
        .expect("agent source should compile");
    let service = state.service();
    let admitted = service
        .admit(admit_request(None))
        .await
        .expect("admission should succeed");
    assert!(service.run_context(&admitted.run_id).is_some());
    assert!(service.run_registry_snapshot(&admitted.run_id).is_some());
    service
        .clone()
        .run_worker(admitted.run_id.clone(), "ignored".to_string())
        .await;

    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if service.run_context(&admitted.run_id).is_none()
                && service.run_registry_snapshot(&admitted.run_id).is_none()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the janitor should release terminal context state");
    assert_eq!(service.context_cache_counts(), (0, 0));
}

#[test]
fn run_limits_validate_zero_overflow_and_workspace_paths_and_serialize_to_json() {
    let workspace = std::env::current_dir().expect("the test workspace should exist");
    assert!(RunLimits::new(0, 1, 1, &workspace).is_err());
    assert!(RunLimits::new(1, 0, 1, &workspace).is_err());
    assert!(RunLimits::new(1, 1, 0, &workspace).is_err());
    assert!(RunLimits::new(u64::MAX, 1, 1, &workspace).is_err());
    assert!(RunLimits::new(1, 1, 1, Path::new("relative-workspace")).is_err());
    assert!(RunLimits::new(1, 1, 1, Path::new("/path/that/does/not/exist")).is_err());

    let limits = RunLimits::new(3, 4, 1024, &workspace).expect("valid limits should pass");
    let canonical_workspace = workspace
        .canonicalize()
        .expect("workspace should canonicalize");
    assert_eq!(
        limits.to_json(),
        json!({
            "max_tool_calls": 4,
            "max_tool_output_bytes": 1024,
            "max_turns": 3,
            "workspace_root": canonical_workspace.to_string_lossy(),
        })
    );
}

#[test]
fn provider_profile_bounds_and_persists_only_explicit_safe_options() {
    let profile = ProviderProfile::new(
        "test-profile",
        json!({
            "profile": "test-profile",
            "protocol": "local-agent",
            "temperature": 0.2,
        }),
    )
    .expect("explicitly safe provider options should be accepted");
    assert_eq!(profile.options()["profile"], "test-profile");
    assert!(!profile.to_json().to_string().contains("[REDACTED]"));

    let oversized = ProviderProfile::new("too-large", json!({"profile": "x".repeat(20_000)}));
    assert!(
        oversized.is_err(),
        "provider option strings need a serialized size bound"
    );
}

#[tokio::test]
async fn persisted_snapshot_resumes_with_same_identity_and_rejects_registry_mismatch() {
    let path = temporary_db_path();
    let state = AgentGatewayState::with_agent_source_and_sqlite(
        AgentGatewayConfig::default(),
        test_source(),
        &path,
    )
    .expect("SQLite gateway should open");
    let service = state.service();
    let admitted = service
        .admit(admit_request(None))
        .await
        .expect("admission should succeed");
    let original = service
        .run_context(&admitted.run_id)
        .expect("original context should exist");
    let identity = original.metadata["registry_identity"]
        .as_str()
        .expect("registry identity");
    let persistence = state
        .persistence()
        .expect("persistence should be configured");
    let run_data = persistence
        .run_get(&admitted.run_id)
        .expect("run context should be durable");
    let run_row = run_data["rows"]
        .as_array()
        .and_then(|rows| rows.first())
        .and_then(Value::as_array)
        .expect("run row should be returned");
    let envelope: Value = serde_json::from_str(
        run_row[ADMISSION_RUN_COL_INPUT_JSON]
            .as_str()
            .expect("run input should contain the context envelope"),
    )
    .expect("run context envelope should parse");
    assert_eq!(
        envelope["run_context"]["metadata"]["registry_identity"],
        identity
    );
    drop(persistence);
    drop(state);

    let resumed = AgentGatewayState::with_agent_source_and_sqlite(
        AgentGatewayConfig::default(),
        test_source(),
        &path,
    )
    .expect("the persisted gateway should resume");
    let resumed_service = resumed.service();
    let resumed_context = resumed_service
        .resume_context(&admitted.run_id)
        .expect("the persisted context should resume");
    assert_eq!(resumed_context.metadata["registry_identity"], identity);

    resumed_service
        .set_tool_registry(custom_registry())
        .expect("tool registry should be accepted");
    let mismatch = resumed_service
        .verify_run_context(&admitted.run_id)
        .expect_err("a changed registry must fail closed");
    assert!(matches!(
        mismatch,
        rustscript_agent::service::RunContextError::RegistryMismatch { .. }
    ));
    drop(resumed);
    std::fs::remove_file(path).expect("temporary SQLite state should be removed");
}

#[tokio::test]
async fn registry_mismatch_is_typed_and_stops_execution_before_rss_entry() {
    let state = AgentGatewayState::with_agent_source(
        AgentGatewayConfig::default(),
        "pub fn run(context: map) -> string { \"executed\"; }",
    )
    .expect("agent source should compile");
    let service = state.service();
    let admitted = service
        .admit(admit_request(None))
        .await
        .expect("admission should succeed");
    service
        .set_tool_registry(custom_registry())
        .expect("tool registry should be accepted");
    assert!(matches!(
        service.verify_run_context(&admitted.run_id),
        Err(rustscript_agent::service::RunContextError::RegistryMismatch { .. })
    ));
    service
        .clone()
        .run_worker(admitted.run_id.clone(), "ignored".to_string())
        .await;
    let context = service
        .run_context(&admitted.run_id)
        .expect("context should remain inspectable after fail-closed execution");
    assert_eq!(
        context.metadata["registry_identity"],
        context.metadata["toolset_hash"]
    );
}

#[tokio::test]
async fn invalid_request_hash_is_rejected_before_admission() {
    let service =
        AgentGatewayState::with_agent_source(AgentGatewayConfig::default(), test_source())
            .expect("agent source should compile")
            .service();
    let error = service
        .admit(AdmitRunRequest {
            idempotency_key: Some("valid-key".to_string()),
            idempotency_hash: Some("service-test-request-hash".to_string()),
            graph_id: None,
            workspace_branch: None,
            ..admit_request(None)
        })
        .await
        .expect_err("an invalid request hash must be rejected");
    assert!(matches!(error, AdmitError::Invalid(_)));
}

#[tokio::test]
async fn idempotent_replay_returns_original_run_after_live_registry_change() {
    let service =
        AgentGatewayState::with_agent_source(AgentGatewayConfig::default(), test_source())
            .expect("agent source should compile")
            .service();
    let first = service
        .admit(admit_request_with_idempotency_key(
            "replay-after-registry".to_string(),
        ))
        .await
        .expect("first admission should succeed");
    let original = service
        .run_context(&first.run_id)
        .expect("the original context should exist");
    service
        .set_tool_registry(custom_registry())
        .expect("the changed registry should be accepted");
    let replayed = service
        .admit(admit_request_with_idempotency_key(
            "replay-after-registry".to_string(),
        ))
        .await
        .expect("replay must not compare the snapshot against the live registry");
    assert!(replayed.replayed);
    assert_eq!(replayed.run_id, first.run_id);
    assert_eq!(replayed.session_id, first.session_id);
    let replayed_context = service
        .run_context(&replayed.run_id)
        .expect("the original context should remain cached");
    assert_eq!(replayed_context, original);
    let mismatch = service
        .verify_run_context(&first.run_id)
        .expect_err("worker execution must still fail closed against the admitted snapshot");
    assert!(matches!(
        mismatch,
        rustscript_agent::service::RunContextError::RegistryMismatch { .. }
    ));
}

#[tokio::test]
async fn durable_restart_replay_returns_original_run_after_registry_change() {
    let path = temporary_db_path();
    let state = AgentGatewayState::with_agent_source_and_sqlite(
        AgentGatewayConfig::default(),
        test_source(),
        &path,
    )
    .expect("SQLite gateway should open");
    let service = state.service();
    let first = service
        .admit(admit_request_with_idempotency_key(
            "durable-replay-after-registry".to_string(),
        ))
        .await
        .expect("first admission should succeed");
    let original = service
        .run_context(&first.run_id)
        .expect("the original context should exist");
    drop(state);

    let resumed = AgentGatewayState::with_agent_source_and_sqlite(
        AgentGatewayConfig::default(),
        test_source(),
        &path,
    )
    .expect("the persisted gateway should resume");
    let resumed_service = resumed.service();
    resumed_service
        .set_tool_registry(custom_registry())
        .expect("the changed registry should be accepted");
    let replayed = resumed_service
        .admit(admit_request_with_idempotency_key(
            "durable-replay-after-registry".to_string(),
        ))
        .await
        .expect("durable replay must return the original admitted run");
    assert!(replayed.replayed);
    assert_eq!(replayed.run_id, first.run_id);
    let restored = resumed_service
        .resume_context(&first.run_id)
        .expect("the original snapshot should restore");
    assert_eq!(restored.messages, original.messages);
    assert_eq!(
        restored.metadata["registry_identity"],
        original.metadata["registry_identity"]
    );
    let mismatch = resumed_service
        .verify_run_context(&first.run_id)
        .expect_err("worker execution must still fail closed after restart");
    assert!(matches!(
        mismatch,
        rustscript_agent::service::RunContextError::RegistryMismatch { .. }
    ));
    drop(resumed);
    std::fs::remove_file(path).expect("temporary SQLite state should be removed");
}

#[tokio::test]
async fn compact_durable_envelope_does_not_embed_prior_history() {
    let path = temporary_db_path();
    let state = AgentGatewayState::with_agent_source_and_sqlite(
        AgentGatewayConfig::default(),
        test_source(),
        &path,
    )
    .expect("SQLite gateway should open");
    let service = state.service();
    let first = service
        .admit(AdmitRunRequest {
            input: json!({"message": "UNIQUE_TURN_1_HISTORY"}),
            platform: "service_tests".to_string(),
            ..AdmitRunRequest::default()
        })
        .await
        .expect("first turn should admit");
    let first_context = service
        .run_context(&first.run_id)
        .expect("first context should exist");
    let second = service
        .admit(AdmitRunRequest {
            session_id: Some(first.session_id.clone()),
            input: json!({"message": "UNIQUE_TURN_2"}),
            platform: "service_tests".to_string(),
            ..AdmitRunRequest::default()
        })
        .await
        .expect("second turn should admit");
    let second_context = service
        .run_context(&second.run_id)
        .expect("second context should exist");
    assert!(
        second_context
            .messages
            .to_string()
            .contains("UNIQUE_TURN_1_HISTORY"),
        "in-memory context must still include prior history"
    );
    let persistence = state
        .persistence()
        .expect("persistence should be configured");
    let run_data = persistence
        .run_get(&second.run_id)
        .expect("second run should be durable");
    let run_row = run_data["rows"]
        .as_array()
        .and_then(|rows| rows.first())
        .and_then(Value::as_array)
        .expect("run row should be returned");
    let envelope: Value = serde_json::from_str(
        run_row[ADMISSION_RUN_COL_INPUT_JSON]
            .as_str()
            .expect("run input should contain the compact envelope"),
    )
    .expect("run context envelope should parse");
    let persisted = &envelope["run_context"];
    assert_eq!(persisted["messages"], json!([]));
    assert_eq!(persisted["input"], json!({"message": "UNIQUE_TURN_2"}));
    assert!(persisted["metadata"].get("tool_schemas").is_none());
    assert!(persisted["metadata"].get("provider_options").is_none());
    assert!(persisted["metadata"].get("limits").is_none());
    assert!(persisted["metadata"].get("input").is_none());
    let serialized = serde_json::to_string(persisted).expect("compact payload should serialize");
    assert!(
        !serialized.contains("UNIQUE_TURN_1_HISTORY"),
        "prior history must not be recursively embedded in the durable envelope"
    );
    drop(persistence);
    drop(state);

    let resumed = AgentGatewayState::with_agent_source_and_sqlite(
        AgentGatewayConfig::default(),
        test_source(),
        &path,
    )
    .expect("the persisted gateway should resume");
    let resumed_service = resumed.service();
    let restored_first = resumed_service
        .resume_context(&first.run_id)
        .expect("first turn should restore without later history");
    assert_eq!(restored_first.messages, first_context.messages);
    let restored_second = resumed_service
        .resume_context(&second.run_id)
        .expect("second turn should reconstruct history from durable rows");
    assert_eq!(restored_second.messages, second_context.messages);
    drop(resumed);
    std::fs::remove_file(path).expect("temporary SQLite state should be removed");
}

#[tokio::test]
async fn small_followup_turn_does_not_fail_budget_because_of_old_history() {
    let path = temporary_db_path();
    let state = AgentGatewayState::with_agent_source_and_sqlite(
        AgentGatewayConfig::default(),
        test_source(),
        &path,
    )
    .expect("SQLite gateway should open");
    let service = state.service();
    let first = service
        .admit(AdmitRunRequest {
            input: json!({"message": "x".repeat(8 * 1024)}),
            platform: "service_tests".to_string(),
            ..AdmitRunRequest::default()
        })
        .await
        .expect("large first turn should admit");
    let second = service
        .admit(AdmitRunRequest {
            session_id: Some(first.session_id.clone()),
            input: json!({"message": "tiny"}),
            platform: "service_tests".to_string(),
            ..AdmitRunRequest::default()
        })
        .await
        .expect("a small follow-up must not inherit the previous envelope budget");
    assert!(!second.replayed);
    drop(state);
    std::fs::remove_file(path).expect("temporary SQLite state should be removed");
}

#[test]
fn provider_pending_retry_requires_no_response_idempotent_and_no_effect() {
    assert!(provider_pending_may_retry(false, true, false));
    assert!(
        !provider_pending_may_retry(true, true, false),
        "a completed provider response is replayed, never retried"
    );
    assert!(
        !provider_pending_may_retry(false, false, false),
        "non-idempotent provider requests are not retried"
    );
    assert!(
        !provider_pending_may_retry(false, true, true),
        "provider requests that already produced an effect are not retried"
    );
}

#[tokio::test]
async fn tool_step_commits_message_before_live_and_replays_without_reexecution() {
    let path = temporary_db_path();
    let state = AgentGatewayState::with_agent_source_and_sqlite(
        AgentGatewayConfig::default(),
        test_source(),
        &path,
    )
    .expect("SQLite gateway should open");
    let service = state.service();
    let admitted = service
        .admit(admit_request(None))
        .await
        .expect("admit should succeed");
    let call = ToolCall {
        id: "call-echo".to_string(),
        name: "read_file".to_string(),
        arguments: json!({"path": "missing-no-such.txt"}),
    };
    service
        .commit_provider_step(
            &admitted.run_id,
            1,
            &[LlmContentBlock {
                block_type: "tool_call".to_string(),
                tool_call_id: Some(call.id.clone()),
                name: Some(call.name.clone()),
                arguments_json: Some(r#"{"path":"missing-no-such.txt"}"#.to_string()),
                ..LlmContentBlock::default()
            }],
            None,
            Some("tool_calls"),
            None,
            None,
            None,
        )
        .expect("assistant tool-call parent must be durable first");
    let first = common::dispatch_rss(&service, &admitted.run_id, std::slice::from_ref(&call))
        .expect("first dispatch should run");
    assert_eq!(first.len(), 1);
    assert!(!first[0].ok);
    let events = service.run_events(&admitted.run_id);
    let tool_failed = events
        .iter()
        .filter(|event| event["event"] == "tool.failed")
        .count();
    assert_eq!(tool_failed, 1, "first dispatch commits one tool.failed");
    let second = common::dispatch_rss(&service, &admitted.run_id, std::slice::from_ref(&call))
        .expect("replay should succeed");
    assert_eq!(second.len(), 1);
    assert_eq!(
        second[0].error.as_ref().map(|error| error.code.as_str()),
        first[0].error.as_ref().map(|error| error.code.as_str())
    );
    let events = service.run_events(&admitted.run_id);
    assert_eq!(
        events
            .iter()
            .filter(|event| event["event"] == "tool.failed")
            .count(),
        1,
        "duplicate dispatch must not append another failed event"
    );
    drop(state);
    std::fs::remove_file(path).expect("temporary SQLite state should be removed");
}

#[tokio::test]
async fn persist_failure_rolls_back_tool_step_without_live_publish() {
    use rustscript_agent::metrics::StorageOp;

    let path = temporary_db_path();
    let state = AgentGatewayState::with_agent_source_and_sqlite(
        AgentGatewayConfig::default(),
        test_source(),
        &path,
    )
    .expect("SQLite gateway should open");
    let service = state.service();
    let admitted = service
        .admit(admit_request(None))
        .await
        .expect("admit should succeed");
    // Prove the capability host (and the sealed pin identity it re-reads) before
    // the injected storage failure, so this case observes the tool-step rollback
    // itself instead of a fail-closed host initialization during the outage.
    service
        .capability_lifecycle(&admitted.run_id)
        .expect("capability host must be initialized before the injected persist failure");
    let call = ToolCall {
        id: "call-fail".to_string(),
        name: "read_file".to_string(),
        arguments: json!({"path": "missing-no-such.txt"}),
    };
    service
        .commit_provider_step(
            &admitted.run_id,
            1,
            &[LlmContentBlock {
                block_type: "tool_call".to_string(),
                tool_call_id: Some(call.id.clone()),
                name: Some(call.name.clone()),
                arguments_json: Some(r#"{"path":"missing-no-such.txt"}"#.to_string()),
                ..LlmContentBlock::default()
            }],
            None,
            Some("tool_calls"),
            None,
            None,
            None,
        )
        .expect("assistant tool-call parent must be durable first");
    assert_eq!(
        event_type_count(&service.run_events(&admitted.run_id), "tool.requested"),
        0,
        "the durable parent commit must not append a tool step"
    );

    // Arm the in-transaction failpoint: `event.append_pair` aborts its SQLite
    // transaction after the two `run_events` INSERTs and their retention/DELETE
    // statements, which is the tool-step commit this case must observe. The
    // generic persist fault cannot reach it: prepare reads the durable replay
    // first (`effect.get`), and that read consumes a generic fault before the
    // pair commit ever runs.
    let metrics = service.metrics();
    let before = metrics.snapshot();
    state
        .persistence()
        .expect("sqlite persistence")
        .inject_fail_after_partial_write();
    let results = common::dispatch_rss(&service, &admitted.run_id, std::slice::from_ref(&call))
        .expect("dispatch should return persist failure");
    assert_eq!(
        results[0].error.as_ref().map(|error| error.code.as_str()),
        Some("event_persist_failed")
    );

    // Positive control for the injection point: that dispatch failed exactly one
    // event-append command and committed none, while the replay `effect.get`
    // read (an unclassified storage op) ran and succeeded. The armed hook is
    // consumed only by `step.commit` and `event.append_pair`, and the parent
    // `step.commit` already ran, so the failed command is the tool-step pair
    // append itself rather than the replay read.
    let after = metrics.snapshot();
    assert_eq!(
        after.storage_op_failures(StorageOp::EventAppend),
        before.storage_op_failures(StorageOp::EventAppend) + 1,
        "the in-transaction failpoint must fail the tool-step event append"
    );
    assert_eq!(
        after.storage_op_successes(StorageOp::EventAppend),
        before.storage_op_successes(StorageOp::EventAppend),
        "the failed dispatch must not commit any event append"
    );
    assert_eq!(
        after.storage_op_failures(StorageOp::Unknown),
        before.storage_op_failures(StorageOp::Unknown),
        "the replay `effect.get` read must not be the failing command"
    );
    assert_eq!(
        after.storage_op_successes(StorageOp::Unknown),
        before.storage_op_successes(StorageOp::Unknown) + 1,
        "the replay `effect.get` read must succeed before the pair commit"
    );

    // Negative control: an aborted pair leaves neither half behind. Live memory
    // is where the pair commit applies both events in the same uninterrupted
    // critical section that performs the live send, so an empty pair here also
    // means nothing was published to live subscribers.
    let events = service.run_events(&admitted.run_id);
    assert!(
        events
            .iter()
            .all(|event| event["event"] != "tool.requested"),
        "failed persist must roll back in-memory tool events: {events:?}"
    );
    assert_eq!(
        event_type_count(&events, "tool.requested"),
        0,
        "the requested half of an aborted pair must not be visible: {events:?}"
    );
    assert_eq!(
        event_type_count(&events, "tool.started"),
        0,
        "the started half of an aborted pair must not be visible: {events:?}"
    );

    // Positive control on the healthy path: the same call shape over the same
    // dispatch entry appends both halves of the pair exactly once and keeps them
    // adjacent, so the empty pair above comes from the injected fault. This run
    // needs a trusted workspace, otherwise the tool call itself would fail with
    // `workspace_unavailable` before reaching the pair commit.
    let workspace = path
        .parent()
        .expect("private test database has a workspace directory");
    service
        .set_run_limits(
            RunLimits::new(64, 128, 1024 * 1024, workspace).expect("trusted embedding limits"),
        )
        .expect("explicit test workspace should be trusted");
    let control = service
        .admit(admit_request(None))
        .await
        .expect("control admit should succeed");
    let control_call = ToolCall {
        id: "call-control".to_string(),
        name: "read_file".to_string(),
        arguments: json!({"path": "missing-no-such.txt"}),
    };
    commit_tool_parent(&service, &control.run_id, &control_call);
    let control_results = common::dispatch_rss(
        &service,
        &control.run_id,
        std::slice::from_ref(&control_call),
    )
    .expect("healthy dispatch should return a tool result");
    assert_eq!(
        control_results[0]
            .error
            .as_ref()
            .map(|error| error.code.as_str()),
        Some("not_found"),
        "the control tool call must execute"
    );
    let control_events = service.run_events(&control.run_id);
    assert_eq!(
        event_type_count(&control_events, "tool.requested"),
        1,
        "the healthy path must append exactly one requested event: {control_events:?}"
    );
    assert_eq!(
        event_type_count(&control_events, "tool.started"),
        1,
        "the healthy path must append exactly one started event: {control_events:?}"
    );
    let requested_seq = control_events
        .iter()
        .find(|event| event["event"] == "tool.requested")
        .and_then(|event| event["seq"].as_u64())
        .expect("requested sequence");
    let started_seq = control_events
        .iter()
        .find(|event| event["event"] == "tool.started")
        .and_then(|event| event["seq"].as_u64())
        .expect("started sequence");
    assert_eq!(
        started_seq,
        requested_seq + 1,
        "the pair must be sequenced adjacently"
    );

    // Durable control: reopening the same SQLite file shows neither half of the
    // aborted pair while still showing the healthy control pair, so the empty
    // result is a rollback rather than an unreadable or pruned run.
    drop(service);
    drop(state);
    let reopened = AgentGatewayState::with_agent_source_and_sqlite(
        AgentGatewayConfig::default(),
        test_source(),
        &path,
    )
    .expect("SQLite gateway should reopen");
    let durable = reopened.service().run_events(&admitted.run_id);
    assert_eq!(
        event_type_count(&durable, "tool.requested"),
        0,
        "the rolled-back pair must not be durable: {durable:?}"
    );
    assert_eq!(
        event_type_count(&durable, "tool.started"),
        0,
        "the rolled-back pair must not be durable: {durable:?}"
    );
    let durable_control = reopened.service().run_events(&control.run_id);
    assert_eq!(
        event_type_count(&durable_control, "tool.requested"),
        1,
        "the durable reader must see the healthy pair: {durable_control:?}"
    );
    assert_eq!(
        event_type_count(&durable_control, "tool.started"),
        1,
        "the durable reader must see the healthy pair: {durable_control:?}"
    );
    drop(reopened);
    std::fs::remove_file(path).expect("temporary SQLite state should be removed");
}

#[tokio::test]
async fn provider_step_commits_canonical_tool_call_message_atomically() {
    let path = temporary_db_path();
    let state = AgentGatewayState::with_agent_source_and_sqlite(
        AgentGatewayConfig::default(),
        test_source(),
        &path,
    )
    .expect("SQLite gateway should open");
    let service = state.service();
    let admitted = service
        .admit(admit_request(None))
        .await
        .expect("admit should succeed");
    let usage = rustscript_agent::Usage {
        input_tokens: 3,
        output_tokens: 5,
        total_tokens: 8,
    };
    let inserted = service
        .commit_provider_step(
            &admitted.run_id,
            1,
            &[LlmContentBlock {
                block_type: "tool_call".to_string(),
                tool_call_id: Some("c-1".to_string()),
                name: Some("read_file".to_string()),
                arguments_json: Some("{\"path\":\"a.rs\"}".to_string()),
                ..LlmContentBlock::default()
            }],
            Some(&usage),
            Some("tool_calls"),
            Some("openai"),
            Some("gpt-test"),
            Some("parent-msg"),
        )
        .expect("provider step should commit");
    assert!(inserted.is_inserted());
    assert!(!inserted.message_id().is_empty());
    let events = service.run_events(&admitted.run_id);
    assert!(
        events
            .iter()
            .any(|event| event["event"] == "model.completed"),
        "provider step publishes only after commit"
    );
    let other_usage = rustscript_agent::Usage {
        input_tokens: 99,
        output_tokens: 99,
        total_tokens: 198,
    };
    let replayed = service
        .commit_provider_step(
            &admitted.run_id,
            1,
            &[LlmContentBlock {
                block_type: "text".to_string(),
                text: Some("fresh payload must be ignored".to_string()),
                ..LlmContentBlock::default()
            }],
            Some(&other_usage),
            Some("length"),
            Some("other-provider"),
            Some("other-model"),
            Some("forged-parent"),
        )
        .expect("duplicate provider step is idempotent");
    assert!(!replayed.is_inserted());
    assert_eq!(replayed.message_id(), inserted.message_id());
    assert_eq!(replayed.envelope(), inserted.envelope());
    assert_eq!(replayed.envelope()["response"]["usage"]["total_tokens"], 8);
    assert_eq!(replayed.envelope()["response"]["model"], "gpt-test");
    assert_eq!(replayed.envelope()["response"]["provider"], "openai");
    assert_eq!(replayed.envelope()["response"]["stop_reason"], "tool_calls");
    assert_ne!(
        replayed.envelope()["response"]["text"],
        json!("fresh payload must be ignored")
    );
    assert_eq!(
        events
            .iter()
            .filter(|event| event["event"] == "model.completed")
            .count(),
        service
            .run_events(&admitted.run_id)
            .iter()
            .filter(|event| event["event"] == "model.completed")
            .count()
    );
    drop(state);
    std::fs::remove_file(path).expect("temporary SQLite state should be removed");
}

#[tokio::test]
async fn missing_tool_result_parent_fails_typed_before_durable_result() {
    let path = temporary_db_path();
    let state = AgentGatewayState::with_agent_source_and_sqlite(
        AgentGatewayConfig::default(),
        test_source(),
        &path,
    )
    .expect("SQLite gateway should open");
    let service = state.service();
    let admitted = service
        .admit(admit_request(None))
        .await
        .expect("admit should succeed");
    let call = ToolCall {
        id: "call-orphan".to_string(),
        name: "read_file".to_string(),
        arguments: json!({"path": "missing-no-such.txt"}),
    };
    let results = common::dispatch_rss(&service, &admitted.run_id, std::slice::from_ref(&call))
        .expect("dispatch should return typed missing parent");
    assert_eq!(
        results[0].error.as_ref().map(|error| error.code.as_str()),
        Some("missing_tool_parent")
    );
    let events = service.run_events(&admitted.run_id);
    assert!(
        events.iter().all(|event| event["event"] != "tool.started"
            && event["event"] != "tool.failed"
            && event["event"] != "tool.completed"
            && event["event"] != "tool.requested"),
        "missing parent must not start a tool or persist a result: {events:?}"
    );
    drop(state);
    std::fs::remove_file(path).expect("temporary SQLite state should be removed");
}

#[tokio::test]
async fn tool_result_stores_actual_assistant_parent_and_name() {
    let path = temporary_db_path();
    let state = AgentGatewayState::with_agent_source_and_sqlite(
        AgentGatewayConfig::default(),
        test_source(),
        &path,
    )
    .expect("SQLite gateway should open");
    let service = state.service();
    let workspace = path
        .parent()
        .expect("private test database has a workspace directory");
    service
        .set_run_limits(
            RunLimits::new(64, 128, 1024 * 1024, workspace).expect("trusted embedding limits"),
        )
        .expect("explicit test workspace should be trusted");
    let admitted = service
        .admit(admit_request(None))
        .await
        .expect("admit should succeed");
    let call = ToolCall {
        id: "call-parent".to_string(),
        name: "read_file".to_string(),
        arguments: json!({"path": "missing-no-such.txt"}),
    };
    let parent = service
        .commit_provider_step(
            &admitted.run_id,
            1,
            &[LlmContentBlock {
                block_type: "tool_call".to_string(),
                tool_call_id: Some(call.id.clone()),
                name: Some(call.name.clone()),
                arguments_json: Some(r#"{"path":"missing-no-such.txt"}"#.to_string()),
                ..LlmContentBlock::default()
            }],
            None,
            Some("tool_calls"),
            None,
            None,
            None,
        )
        .expect("assistant tool-call parent");
    let parent_id = parent.message_id();
    let results = common::dispatch_rss(&service, &admitted.run_id, std::slice::from_ref(&call))
        .expect("dispatch with parent");
    assert_eq!(
        results[0].error.as_ref().map(|error| error.code.as_str()),
        Some("not_found")
    );
    assert_ne!(parent_id, "");
    let events = service.run_events(&admitted.run_id);
    assert!(
        events.iter().any(|event| event["event"] == "tool.failed"),
        "linked tool result must be durable: {events:?}"
    );
    let stored = service
        .session_messages(&admitted.session_id)
        .into_iter()
        .find(|message| message["role"] == "user" && message["tool_call_id"] == call.id)
        .expect("tool result message");
    assert_eq!(stored["parent_message_id"], json!(parent_id));
    assert_eq!(stored["name"], json!(call.name));
    drop(state);
    std::fs::remove_file(path).expect("temporary SQLite state should be removed");
}

#[tokio::test]
async fn in_txn_failpoint_rolls_back_provider_step_on_reopen() {
    let path = temporary_db_path();
    let state = AgentGatewayState::with_agent_source_and_sqlite(
        AgentGatewayConfig::default(),
        test_source(),
        &path,
    )
    .expect("SQLite gateway should open");
    let service = state.service();
    let admitted = service
        .admit(admit_request(None))
        .await
        .expect("admit should succeed");
    state
        .persistence()
        .expect("sqlite persistence")
        .inject_fail_after_partial_write();
    service
        .commit_provider_step(
            &admitted.run_id,
            1,
            &[LlmContentBlock {
                block_type: "tool_call".to_string(),
                tool_call_id: Some("c-fail".to_string()),
                name: Some("read_file".to_string()),
                arguments_json: Some(r#"{"path":"missing-no-such.txt"}"#.to_string()),
                ..LlmContentBlock::default()
            }],
            None,
            Some("tool_calls"),
            None,
            None,
            None,
        )
        .expect_err("in-txn failpoint must fail");
    assert!(
        service
            .run_events(&admitted.run_id)
            .iter()
            .all(|event| event["event"] != "model.completed"),
        "persist failure must leave live memory unchanged"
    );
    drop(state);
    let resumed = AgentGatewayState::with_agent_source_and_sqlite(
        AgentGatewayConfig::default(),
        test_source(),
        &path,
    )
    .expect("reopen");
    let events = resumed.service().run_events(&admitted.run_id);
    assert!(
        events
            .iter()
            .all(|event| event["event"] != "model.completed"),
        "rollback must leave no provider step: {events:?}"
    );
    drop(resumed);
    std::fs::remove_file(path).expect("temporary SQLite state should be removed");
}

#[tokio::test]
async fn post_commit_failpoint_is_replayable_and_publishes_once_on_recovery() {
    let path = temporary_db_path();
    let state = AgentGatewayState::with_agent_source_and_sqlite(
        AgentGatewayConfig::default(),
        test_source(),
        &path,
    )
    .expect("SQLite gateway should open");
    let service = state.service();
    let admitted = service
        .admit(admit_request(None))
        .await
        .expect("admit should succeed");
    state
        .persistence()
        .expect("sqlite persistence")
        .inject_fail_after_commit_before_publish();
    let _ = service
        .commit_provider_step(
            &admitted.run_id,
            1,
            &[LlmContentBlock {
                block_type: "tool_call".to_string(),
                tool_call_id: Some("c-crash".to_string()),
                name: Some("read_file".to_string()),
                arguments_json: Some(r#"{"path":"missing-no-such.txt"}"#.to_string()),
                ..LlmContentBlock::default()
            }],
            None,
            Some("tool_calls"),
            Some("openai"),
            Some("gpt-test"),
            Some("parent-msg"),
        )
        .expect_err("post-commit failpoint skips live publish");
    assert_eq!(
        service
            .run_events(&admitted.run_id)
            .iter()
            .filter(|event| event["event"] == "model.completed")
            .count(),
        0,
        "live publish must not happen before recovery"
    );
    drop(state);
    let resumed = AgentGatewayState::with_agent_source_and_sqlite(
        AgentGatewayConfig::default(),
        test_source(),
        &path,
    )
    .expect("reopen");
    let service = resumed.service();
    assert_eq!(
        service
            .run_events(&admitted.run_id)
            .iter()
            .filter(|event| event["event"] == "model.completed")
            .count(),
        1,
        "recovery must surface the durable event once"
    );
    service
        .commit_provider_step(
            &admitted.run_id,
            1,
            &[LlmContentBlock {
                block_type: "tool_call".to_string(),
                tool_call_id: Some("c-crash".to_string()),
                name: Some("read_file".to_string()),
                arguments_json: Some(r#"{"path":"missing-no-such.txt"}"#.to_string()),
                ..LlmContentBlock::default()
            }],
            None,
            Some("tool_calls"),
            Some("openai"),
            Some("gpt-test"),
            Some("parent-msg"),
        )
        .expect("replay is idempotent");
    assert_eq!(
        service
            .run_events(&admitted.run_id)
            .iter()
            .filter(|event| event["event"] == "model.completed")
            .count(),
        1
    );
    drop(resumed);
    std::fs::remove_file(path).expect("temporary SQLite state should be removed");
}

#[tokio::test]
async fn pending_provider_retries_only_when_safe_and_is_idempotent() {
    let path = temporary_db_path();
    let state = AgentGatewayState::with_agent_source_and_sqlite(
        AgentGatewayConfig::default(),
        test_source(),
        &path,
    )
    .expect("SQLite gateway should open");
    let service = state.service();
    let admitted = service
        .admit(admit_request(None))
        .await
        .expect("admit should succeed");
    service
        .commit_provider_request(&admitted.run_id, 1, 1, true, &json!({"prompt": "hi"}))
        .expect("request boundary");
    drop(state);
    let resumed = AgentGatewayState::with_agent_source_and_sqlite(
        AgentGatewayConfig::default(),
        test_source(),
        &path,
    )
    .expect("reopen");
    let service = resumed.service();
    let provider = ScriptedProvider::new();
    provider.push_ok(json!({"content": [{"type": "text", "text": "ok"}]}));
    assert_eq!(
        service
            .recover_pending_provider(&admitted.run_id, 1, &json!({"prompt": "hi"}))
            .expect("retry"),
        ProviderPendingDecision::Retry
    );
    assert_eq!(provider.call_count(), 0);
    assert_eq!(
        service
            .session_messages(&admitted.session_id)
            .iter()
            .filter(|message| message["role"] == "assistant")
            .count(),
        0,
        "safe retry must not synthesize an assistant step"
    );
    assert_eq!(
        service
            .run_events(&admitted.run_id)
            .iter()
            .filter(|event| event["event"] == "model.completed")
            .count(),
        0
    );
    assert_eq!(
        service
            .recover_pending_provider(&admitted.run_id, 1, &json!({"prompt": "hi"}))
            .expect("still retryable"),
        ProviderPendingDecision::Retry
    );
    assert_eq!(provider.call_count(), 0);
    drop(resumed);
    std::fs::remove_file(path).expect("temporary SQLite state should be removed");
}

#[tokio::test]
async fn pending_provider_with_effect_is_interrupted_without_retry() {
    let path = temporary_db_path();
    let state = AgentGatewayState::with_agent_source_and_sqlite(
        AgentGatewayConfig::default(),
        test_source(),
        &path,
    )
    .expect("SQLite gateway should open");
    let service = state.service();
    let admitted = service
        .admit(admit_request(None))
        .await
        .expect("admit should succeed");
    service
        .commit_provider_request(&admitted.run_id, 1, 1, true, &json!({"prompt": "hi"}))
        .expect("request boundary");
    state
        .persistence()
        .expect("sqlite")
        .event_append(&json!({
            "run_id": admitted.run_id,
            "event_id": "effect-1",
            "event_type": "tool.started",
            "payload_json": "{\"tool_call_id\":\"c-1\"}",
            "now_ms": 20,
            "max_events": 128
        }))
        .expect("effect boundary");
    drop(state);
    let resumed = AgentGatewayState::with_agent_source_and_sqlite(
        AgentGatewayConfig::default(),
        test_source(),
        &path,
    )
    .expect("reopen");
    let service = resumed.service();
    let provider = ScriptedProvider::new();
    provider.push_ok(json!({"content": [{"type": "text", "text": "should not run"}]}));
    assert_eq!(
        service
            .recover_pending_provider(&admitted.run_id, 1, &json!({"prompt": "hi"}))
            .expect("interrupt"),
        ProviderPendingDecision::Interrupted
    );
    assert_eq!(provider.call_count(), 0);
    assert_eq!(
        service
            .recover_pending_provider(&admitted.run_id, 1, &json!({"prompt": "hi"}))
            .expect("interrupt idempotent"),
        ProviderPendingDecision::Interrupted
    );
    assert_eq!(provider.call_count(), 0);
    let interrupted = service
        .run_events(&admitted.run_id)
        .iter()
        .filter(|event| {
            event["event"] == "model.failed"
                && event["data"]["error_code"] == "interrupted_provider"
        })
        .count();
    assert_eq!(interrupted, 1);
    drop(resumed);
    std::fs::remove_file(path).expect("temporary SQLite state should be removed");
}

#[tokio::test]
async fn persist_block_hides_store_mutation_until_durable_success() {
    let path = temporary_db_path();
    let state = AgentGatewayState::with_agent_source_and_sqlite(
        AgentGatewayConfig::default(),
        test_source(),
        &path,
    )
    .expect("SQLite gateway should open");
    let service = state.service();
    let admitted = service
        .admit(admit_request(None))
        .await
        .expect("admit should succeed");
    let guard = state.persistence().expect("sqlite").inject_block_persist();
    let run_id = admitted.run_id.clone();
    let worker_service = service.clone();
    let (done_tx, done_rx) = mpsc::channel();
    let worker = thread::spawn(move || {
        let result = worker_service.commit_provider_step(
            &run_id,
            1,
            &[LlmContentBlock {
                block_type: "text".to_string(),
                text: Some("blocked".to_string()),
                ..LlmContentBlock::default()
            }],
            None,
            Some("stop"),
            None,
            None,
            None,
        );
        let _ = done_tx.send(result);
    });
    guard.wait_entered();
    assert!(
        service
            .run_events(&admitted.run_id)
            .iter()
            .all(|event| event["event"] != "model.completed"),
        "GET must not observe the step before durable success"
    );
    assert_eq!(
        service
            .session_messages(&admitted.session_id)
            .iter()
            .filter(|message| message["role"] == "assistant")
            .count(),
        0,
        "session messages must stay pre-commit during persist"
    );
    guard.release();
    done_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("blocked persist must finish after release")
        .expect("provider step should commit after persist");
    worker.join().expect("persist worker");
    assert_eq!(
        service
            .run_events(&admitted.run_id)
            .iter()
            .filter(|event| event["event"] == "model.completed")
            .count(),
        1
    );
    drop(state);
    std::fs::remove_file(path).expect("temporary SQLite state should be removed");
}

#[tokio::test]
async fn persist_failure_leaves_memory_unchanged_without_rollback() {
    let path = temporary_db_path();
    let state = AgentGatewayState::with_agent_source_and_sqlite(
        AgentGatewayConfig::default(),
        test_source(),
        &path,
    )
    .expect("SQLite gateway should open");
    let service = state.service();
    let admitted = service
        .admit(admit_request(None))
        .await
        .expect("admit should succeed");
    let before_events = service.run_events(&admitted.run_id).len();
    let before_messages = service.session_messages(&admitted.session_id).len();
    state
        .persistence()
        .expect("sqlite")
        .inject_persist_failure();
    service
        .commit_provider_step(
            &admitted.run_id,
            1,
            &[LlmContentBlock {
                block_type: "text".to_string(),
                text: Some("must not apply".to_string()),
                ..LlmContentBlock::default()
            }],
            None,
            Some("stop"),
            None,
            None,
            None,
        )
        .expect_err("injected persist failure must fail");
    assert_eq!(service.run_events(&admitted.run_id).len(), before_events);
    assert_eq!(
        service.session_messages(&admitted.session_id).len(),
        before_messages
    );
    drop(state);
    std::fs::remove_file(path).expect("temporary SQLite state should be removed");
}

#[tokio::test]
async fn provider_and_tool_ordinals_are_deterministic_across_reopen() {
    let path = temporary_db_path();
    let state = AgentGatewayState::with_agent_source_and_sqlite(
        AgentGatewayConfig::default(),
        test_source(),
        &path,
    )
    .expect("SQLite gateway should open");
    let service = state.service();
    let admitted = service
        .admit(admit_request(None))
        .await
        .expect("admit should succeed");
    service
        .commit_provider_step(
            &admitted.run_id,
            1,
            &[LlmContentBlock {
                block_type: "tool_call".to_string(),
                tool_call_id: Some("c-ord".to_string()),
                name: Some("read_file".to_string()),
                arguments_json: Some("{\"path\":\"a.rs\"}".to_string()),
                ..LlmContentBlock::default()
            }],
            None,
            Some("tool_calls"),
            None,
            None,
            None,
        )
        .expect("provider step");
    service
        .commit_tool_step(
            &admitted.run_id,
            "tool.completed",
            json!({"tool_call_id": "c-ord"}),
            Some(&ToolResult::success("ok", json!({}))),
        )
        .expect("tool step");
    let live_by_id: Vec<(String, i64)> = service
        .session_messages(&admitted.session_id)
        .into_iter()
        .filter_map(|message| {
            Some((
                message["id"].as_str()?.to_string(),
                message["ordinal"].as_i64()?,
            ))
        })
        .collect();
    assert!(
        live_by_id.len() >= 2,
        "provider and tool messages must carry ordinals: {live_by_id:?}"
    );
    assert!(
        live_by_id.windows(2).all(|pair| pair[0].1 < pair[1].1),
        "live ordinals must be strictly increasing: {live_by_id:?}"
    );
    drop(state);
    let resumed = AgentGatewayState::with_agent_source_and_sqlite(
        AgentGatewayConfig::default(),
        test_source(),
        &path,
    )
    .expect("reopen");
    let resumed_by_id: Vec<(String, i64)> = resumed
        .service()
        .session_messages(&admitted.session_id)
        .into_iter()
        .filter_map(|message| {
            Some((
                message["id"].as_str()?.to_string(),
                message["ordinal"].as_i64()?,
            ))
        })
        .collect();
    assert!(
        resumed_by_id.windows(2).all(|pair| pair[0].1 < pair[1].1),
        "reopened ordinals must be strictly increasing: {resumed_by_id:?}"
    );
    for (id, ordinal) in &live_by_id {
        assert_eq!(
            resumed_by_id
                .iter()
                .find(|(resumed_id, _)| resumed_id == id)
                .map(|(_, resumed_ordinal)| *resumed_ordinal),
            Some(*ordinal),
            "ordinal for {id} must survive reopen"
        );
    }
    drop(resumed);
    std::fs::remove_file(path).expect("temporary SQLite state should be removed");
}

#[tokio::test]
async fn corrupt_tool_event_without_canonical_result_fails_closed() {
    let path = temporary_db_path();
    let state = AgentGatewayState::with_agent_source_and_sqlite(
        AgentGatewayConfig::default(),
        test_source(),
        &path,
    )
    .expect("SQLite gateway should open");
    let service = state.service();
    let admitted = service
        .admit(admit_request(None))
        .await
        .expect("admit should succeed");
    service
        .persist_run_event(
            &admitted.run_id,
            "evt-corrupt",
            "tool.failed",
            json!({"tool_call_id": "c-corrupt", "error_code": "tool_failed"}),
        )
        .expect("orphan tool event");
    let results = common::dispatch_rss(
        &service,
        &admitted.run_id,
        &[ToolCall {
            id: "c-corrupt".to_string(),
            name: "read_file".to_string(),
            arguments: json!({"path": "a.rs"}),
        }],
    )
    .expect("corrupt replay must dispatch");
    assert_eq!(
        results[0].error.as_ref().map(|error| error.code.as_str()),
        Some("missing_tool_parent")
    );
    drop(state);
    std::fs::remove_file(path).expect("temporary SQLite state should be removed");
}

fn commit_tool_parent(service: &rustscript_agent::AgentService, run_id: &str, call: &ToolCall) {
    service
        .commit_provider_step(
            run_id,
            1,
            &[LlmContentBlock {
                block_type: "tool_call".to_string(),
                tool_call_id: Some(call.id.clone()),
                name: Some(call.name.clone()),
                arguments_json: Some(call.arguments.to_string()),
                ..LlmContentBlock::default()
            }],
            None,
            Some("tool_calls"),
            None,
            None,
            None,
        )
        .expect("assistant tool-call parent must be durable first");
}

fn event_type_count(events: &[Value], name: &str) -> usize {
    events.iter().filter(|event| event["event"] == name).count()
}

#[tokio::test]
async fn completed_durable_tool_replay_returns_canonical_result_without_reexecution() {
    let path = temporary_db_path();
    let workspace = path.with_file_name(format!("ws-completed-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&workspace).expect("workspace");
    std::fs::write(workspace.join("note.txt"), "hello-durable").expect("seed file");
    let state = AgentGatewayState::with_agent_source_and_sqlite(
        AgentGatewayConfig::default(),
        test_source(),
        &path,
    )
    .expect("SQLite gateway should open");
    let service = state.service();
    service
        .set_run_limits(RunLimits::new(8, 8, 65_536, &workspace).expect("limits"))
        .expect("set limits");
    let admitted = service
        .admit(admit_request(None))
        .await
        .expect("admit should succeed");
    let call = ToolCall {
        id: "call-read".to_string(),
        name: "read_file".to_string(),
        arguments: json!({"path": "note.txt"}),
    };
    commit_tool_parent(&service, &admitted.run_id, &call);
    let first = common::dispatch_rss(&service, &admitted.run_id, std::slice::from_ref(&call))
        .expect("first dispatch should run");
    assert_eq!(first.len(), 1);
    assert!(first[0].ok, "first read should succeed: {:?}", first[0]);
    assert!(first[0].content.contains("hello-durable"));
    let first_metrics = service.metrics().snapshot();
    let first_events = service.run_events(&admitted.run_id);
    assert_eq!(event_type_count(&first_events, "tool.started"), 1);
    assert_eq!(event_type_count(&first_events, "tool.completed"), 1);
    let second = common::dispatch_rss(&service, &admitted.run_id, std::slice::from_ref(&call))
        .expect("replay should succeed");
    assert_eq!(second.len(), 1);
    assert!(second[0].ok);
    assert_eq!(second[0].content, first[0].content);
    let events = service.run_events(&admitted.run_id);
    assert_eq!(event_type_count(&events, "tool.started"), 1);
    assert_eq!(event_type_count(&events, "tool.completed"), 1);
    let metrics = service.metrics().snapshot();
    assert_eq!(metrics.tool_calls, first_metrics.tool_calls);
    drop(state);
    std::fs::remove_file(path).expect("temporary SQLite state should be removed");
    let _ = std::fs::remove_dir_all(&workspace);
}

#[tokio::test]
async fn failed_durable_tool_replay_returns_canonical_result_without_reexecution() {
    let path = temporary_db_path();
    let workspace = path.with_file_name(format!("ws-failed-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&workspace).expect("workspace");
    let state = AgentGatewayState::with_agent_source_and_sqlite(
        AgentGatewayConfig::default(),
        test_source(),
        &path,
    )
    .expect("SQLite gateway should open");
    let service = state.service();
    service
        .set_run_limits(RunLimits::new(8, 8, 65_536, &workspace).expect("limits"))
        .expect("set limits");
    let admitted = service
        .admit(admit_request(None))
        .await
        .expect("admit should succeed");
    let call = ToolCall {
        id: "call-missing".to_string(),
        name: "read_file".to_string(),
        arguments: json!({"path": "missing.txt"}),
    };
    commit_tool_parent(&service, &admitted.run_id, &call);
    let first = common::dispatch_rss(&service, &admitted.run_id, std::slice::from_ref(&call))
        .expect("first dispatch should run");
    assert_eq!(first.len(), 1);
    assert!(!first[0].ok);
    assert_eq!(
        first[0].error.as_ref().map(|error| error.code.as_str()),
        Some("not_found")
    );
    let first_metrics = service.metrics().snapshot();
    let first_events = service.run_events(&admitted.run_id);
    assert_eq!(event_type_count(&first_events, "tool.failed"), 1);
    let second = common::dispatch_rss(&service, &admitted.run_id, std::slice::from_ref(&call))
        .expect("replay should succeed");
    assert_eq!(
        second[0].error.as_ref().map(|error| error.code.as_str()),
        Some("not_found")
    );
    let events = service.run_events(&admitted.run_id);
    assert_eq!(event_type_count(&events, "tool.failed"), 1);
    assert_eq!(event_type_count(&events, "tool.started"), 1);
    let metrics = service.metrics().snapshot();
    assert_eq!(metrics.tool_failures, first_metrics.tool_failures);
    drop(state);
    std::fs::remove_file(path).expect("temporary SQLite state should be removed");
    let _ = std::fs::remove_dir_all(&workspace);
}

#[tokio::test]
async fn interrupted_durable_tool_replay_returns_canonical_result_without_native_effect() {
    let path = temporary_db_path();
    let state = AgentGatewayState::with_agent_source_and_sqlite(
        AgentGatewayConfig::default(),
        test_source(),
        &path,
    )
    .expect("SQLite gateway should open");
    let service = state.service();
    let admitted = service
        .admit(admit_request(None))
        .await
        .expect("admit should succeed");
    let call = ToolCall {
        id: "call-interrupted".to_string(),
        name: "read_file".to_string(),
        arguments: json!({"path": "a.rs"}),
    };
    commit_tool_parent(&service, &admitted.run_id, &call);
    service
        .persist_run_event(
            &admitted.run_id,
            "evt-interrupted",
            "tool.failed",
            json!({
                "tool_call_id": call.id,
                "error_code": "interrupted_effect"
            }),
        )
        .expect("interrupted event");
    let first_metrics = service.metrics().snapshot();
    let results = common::dispatch_rss(&service, &admitted.run_id, std::slice::from_ref(&call))
        .expect("interrupted replay must dispatch");
    assert_eq!(
        results[0].error.as_ref().map(|error| error.code.as_str()),
        Some("interrupted_effect")
    );
    let events = service.run_events(&admitted.run_id);
    assert_eq!(event_type_count(&events, "tool.started"), 0);
    assert_eq!(event_type_count(&events, "tool.failed"), 1);
    let metrics = service.metrics().snapshot();
    assert_eq!(metrics.tool_calls, first_metrics.tool_calls);
    assert_eq!(metrics.tool_failures, first_metrics.tool_failures);
    drop(state);
    std::fs::remove_file(path).expect("temporary SQLite state should be removed");
}

#[tokio::test]
async fn terminal_run_refuses_pending_provider_without_retry() {
    let path = temporary_db_path();
    let state = AgentGatewayState::with_agent_source_and_sqlite(
        AgentGatewayConfig::default(),
        test_source(),
        &path,
    )
    .expect("SQLite gateway should open");
    let service = state.service();
    let admitted = service
        .admit(admit_request(None))
        .await
        .expect("admit should succeed");
    service
        .commit_provider_request(&admitted.run_id, 1, 1, true, &json!({"prompt": "hi"}))
        .expect("request boundary");
    service
        .clone()
        .run_worker(admitted.run_id.clone(), "ignored".to_string())
        .await;
    let provider = ScriptedProvider::new();
    provider.push_ok(json!({"content": [{"type": "text", "text": "should not run"}]}));
    assert_eq!(
        service
            .recover_pending_provider(&admitted.run_id, 1, &json!({"prompt": "hi"}))
            .expect("terminal refusal"),
        ProviderPendingDecision::RefusedTerminal
    );
    assert_eq!(provider.call_count(), 0);
    assert_eq!(
        service
            .run_events(&admitted.run_id)
            .iter()
            .filter(|event| event["event"] == "model.completed")
            .count(),
        0
    );
    drop(state);
    std::fs::remove_file(path).expect("temporary SQLite state should be removed");
}

#[test]
fn oversized_tool_result_and_error_are_redacted_not_rejected() {
    let blob = "x".repeat(70_000);
    let encoded = encode_message_content(&[LlmContentBlock {
        block_type: "tool_result".to_string(),
        tool_call_id: Some("c-bound".to_string()),
        name: Some("read_file".to_string()),
        result: Some(json!({"blob": blob})),
        error: Some(json!({"code": "tool_failed", "message": "y".repeat(70_000)})),
        ..LlmContentBlock::default()
    }]);
    let block = encoded
        .as_array()
        .and_then(|blocks| blocks.first())
        .expect("encoded block");
    assert_eq!(block["result"]["redacted"], json!(true));
    assert_eq!(block["result"]["truncated"], json!(true));
    assert!(block["result"].get("blob").is_none());
    assert_eq!(block["error"]["redacted"], json!(true));
    assert_eq!(block["error"]["code"], json!("tool_failed"));
    assert!(block["error"].get("message").is_none());
    assert_eq!(block["truncated"], json!(true));
}

fn assistant_count(service: &rustscript_agent::AgentService, session_id: &str) -> usize {
    service
        .session_messages(session_id)
        .iter()
        .filter(|message| message["role"] == "assistant")
        .count()
}

fn event_count(service: &rustscript_agent::AgentService, run_id: &str, name: &str) -> usize {
    service
        .run_events(run_id)
        .iter()
        .filter(|event| event["event"] == name)
        .count()
}

#[tokio::test]
async fn commit_provider_request_persists_sanitized_model_requested() {
    let path = temporary_db_path();
    let state = AgentGatewayState::with_agent_source_and_sqlite(
        AgentGatewayConfig::default(),
        test_source(),
        &path,
    )
    .expect("SQLite gateway should open");
    let service = state.service();
    let admitted = service
        .admit(admit_request(None))
        .await
        .expect("admit should succeed");
    service
        .commit_provider_request(
            &admitted.run_id,
            1,
            1,
            true,
            &json!({
                "model": "gpt-test",
                "provider": "openai",
                "prompt": "SECRET_PROMPT",
                "messages": [{"role": "user", "content": "SECRET_MSG"}],
                "request": "SECRET_REQ",
                "provider_options": {"api_key": "SECRET_KEY"},
                "api_key": "SECRET_KEY",
                "headers": {"authorization": "SECRET_AUTH"},
                "body": "SECRET_BODY",
                "authorization": "SECRET_AUTH",
                "system": "SECRET_SYS",
                "instructions": "SECRET_INS",
                "content": "SECRET_CONTENT"
            }),
        )
        .expect("sanitized request boundary");
    let requested = service
        .run_events(&admitted.run_id)
        .into_iter()
        .find(|event| event["event"] == "model.requested")
        .expect("model.requested");
    let serialized = serde_json::to_string(&requested).expect("serialize requested");
    for needle in [
        "SECRET_PROMPT",
        "SECRET_MSG",
        "SECRET_REQ",
        "SECRET_KEY",
        "SECRET_AUTH",
        "SECRET_BODY",
        "SECRET_SYS",
        "SECRET_INS",
        "SECRET_CONTENT",
    ] {
        assert!(
            !serialized.contains(needle),
            "model.requested leaked {needle}: {serialized}"
        );
    }
    for key in [
        "request",
        "messages",
        "prompt",
        "provider_options",
        "api_key",
        "headers",
        "body",
        "authorization",
        "system",
        "instructions",
        "content",
    ] {
        assert!(
            requested["data"].get(key).is_none(),
            "model.requested retained secret key {key}"
        );
    }
    assert_eq!(requested["data"]["retry_safe"], json!(true));
    assert_eq!(requested["data"]["attempt"], json!(1));
    assert_eq!(
        requested["data"]["request_fingerprint"],
        json!("sha256:84f36ce2b6ba7b471a73b3bffa624bf004ceaa4f91d9e160161806c31613ba68")
    );
    drop(state);
    std::fs::remove_file(path).expect("temporary SQLite state should be removed");
}

#[tokio::test]
async fn unsafe_pending_provider_is_interrupted_without_assistant() {
    let path = temporary_db_path();
    let state = AgentGatewayState::with_agent_source_and_sqlite(
        AgentGatewayConfig::default(),
        test_source(),
        &path,
    )
    .expect("SQLite gateway should open");
    let service = state.service();
    let admitted = service
        .admit(admit_request(None))
        .await
        .expect("admit should succeed");
    service
        .commit_provider_request(&admitted.run_id, 1, 1, false, &json!({"model": "gpt-test"}))
        .expect("unsafe request boundary");
    drop(state);
    let resumed = AgentGatewayState::with_agent_source_and_sqlite(
        AgentGatewayConfig::default(),
        test_source(),
        &path,
    )
    .expect("reopen");
    let service = resumed.service();
    let provider = ScriptedProvider::new();
    provider.push_ok(json!({"content": [{"type": "text", "text": "should not run"}]}));
    assert_eq!(
        service
            .recover_pending_provider(&admitted.run_id, 1, &json!({"prompt": "hi"}))
            .expect("interrupt"),
        ProviderPendingDecision::Interrupted
    );
    assert_eq!(provider.call_count(), 0);
    assert_eq!(assistant_count(&service, &admitted.session_id), 0);
    assert_eq!(
        event_count(&service, &admitted.run_id, "model.completed"),
        0
    );
    assert_eq!(
        service
            .run_events(&admitted.run_id)
            .iter()
            .filter(|event| {
                event["event"] == "model.failed"
                    && event["data"]["error_code"] == "interrupted_provider"
            })
            .count(),
        1
    );
    drop(resumed);
    std::fs::remove_file(path).expect("temporary SQLite state should be removed");
}

#[tokio::test]
async fn retryable_model_failed_stays_retryable_without_assistant() {
    let path = temporary_db_path();
    let state = AgentGatewayState::with_agent_source_and_sqlite(
        AgentGatewayConfig::default(),
        test_source(),
        &path,
    )
    .expect("SQLite gateway should open");
    let service = state.service();
    let admitted = service
        .admit(admit_request(None))
        .await
        .expect("admit should succeed");
    service
        .commit_provider_request(&admitted.run_id, 1, 1, true, &json!({"model": "gpt-test"}))
        .expect("request boundary");
    state
        .persistence()
        .expect("sqlite")
        .event_append(&json!({
            "run_id": admitted.run_id,
            "event_id": format!("{}:turn:1:model.failed:1", admitted.run_id),
            "event_type": "model.failed",
            "payload_json": "{\"turn\":1,\"attempt\":1,\"error_code\":\"unavailable\",\"retryable\":true}",
            "now_ms": 20,
            "max_events": 128
        }))
        .expect("retryable failure");
    drop(state);
    let resumed = AgentGatewayState::with_agent_source_and_sqlite(
        AgentGatewayConfig::default(),
        test_source(),
        &path,
    )
    .expect("reopen");
    let service = resumed.service();
    let provider = ScriptedProvider::new();
    provider.push_ok(json!({"content": [{"type": "text", "text": "should not run"}]}));
    assert_eq!(
        service
            .recover_pending_provider(&admitted.run_id, 1, &json!({"model": "gpt-test"}))
            .expect("retryable"),
        ProviderPendingDecision::Retry
    );
    assert_eq!(provider.call_count(), 0);
    assert_eq!(assistant_count(&service, &admitted.session_id), 0);
    assert_eq!(
        event_count(&service, &admitted.run_id, "model.completed"),
        0
    );
    assert_eq!(event_count(&service, &admitted.run_id, "model.failed"), 1);
    drop(resumed);
    std::fs::remove_file(path).expect("temporary SQLite state should be removed");
}

#[tokio::test]
async fn pending_provider_fingerprint_mismatch_or_missing_fails_closed() {
    let path = temporary_db_path();
    let state = AgentGatewayState::with_agent_source_and_sqlite(
        AgentGatewayConfig::default(),
        test_source(),
        &path,
    )
    .expect("SQLite gateway should open");
    let service = state.service();
    let admitted = service
        .admit(admit_request(None))
        .await
        .expect("admit should succeed");
    service
        .commit_provider_request(&admitted.run_id, 1, 1, true, &json!({"model": "gpt-test"}))
        .expect("request boundary");
    let provider = ScriptedProvider::new();
    provider.push_ok(json!({"content": [{"type": "text", "text": "should not run"}]}));
    assert_eq!(
        service
            .recover_pending_provider(&admitted.run_id, 1, &json!({"model": "other-model"}))
            .expect("mismatch"),
        ProviderPendingDecision::Interrupted
    );
    assert_eq!(provider.call_count(), 0);
    assert_eq!(assistant_count(&service, &admitted.session_id), 0);
    drop(state);
    std::fs::remove_file(path).expect("temporary SQLite state should be removed");

    let path = temporary_db_path();
    let state = AgentGatewayState::with_agent_source_and_sqlite(
        AgentGatewayConfig::default(),
        test_source(),
        &path,
    )
    .expect("SQLite gateway should open");
    let service = state.service();
    let admitted = service
        .admit(admit_request(None))
        .await
        .expect("admit should succeed");
    service
        .persist_run_event(
            &admitted.run_id,
            &format!("{}:turn:1:model.requested", admitted.run_id),
            "model.requested",
            json!({
                "turn": 1,
                "attempt": 1,
                "retry_safe": true
            }),
        )
        .expect("missing fingerprint");
    let provider = ScriptedProvider::new();
    provider.push_ok(json!({"content": [{"type": "text", "text": "should not run"}]}));
    assert_eq!(
        service
            .recover_pending_provider(&admitted.run_id, 1, &json!({"model": "gpt-test"}))
            .expect("missing fingerprint"),
        ProviderPendingDecision::Interrupted
    );
    assert_eq!(provider.call_count(), 0);
    drop(state);
    std::fs::remove_file(path).expect("temporary SQLite state should be removed");
}

#[tokio::test]
async fn invalid_and_truncated_tool_args_fail_closed() {
    let path = temporary_db_path();
    let state = AgentGatewayState::with_agent_source_and_sqlite(
        AgentGatewayConfig::default(),
        test_source(),
        &path,
    )
    .expect("SQLite gateway should open");
    let service = state.service();
    let admitted = service
        .admit(admit_request(None))
        .await
        .expect("admit should succeed");
    let cases = [
        LlmContentBlock {
            block_type: "tool_call".to_string(),
            tool_call_id: Some("c-trunc".to_string()),
            name: Some("read_file".to_string()),
            arguments_json: Some(r#"{"path":"a.rs"}"#.to_string()),
            truncated: Some(true),
            ..LlmContentBlock::default()
        },
        LlmContentBlock {
            block_type: "tool_call".to_string(),
            tool_call_id: Some("c-badjson".to_string()),
            name: Some("read_file".to_string()),
            arguments_json: Some("not-json".to_string()),
            ..LlmContentBlock::default()
        },
        LlmContentBlock {
            block_type: "tool_call".to_string(),
            tool_call_id: Some("c-array".to_string()),
            name: Some("read_file".to_string()),
            arguments_json: Some("[1]".to_string()),
            ..LlmContentBlock::default()
        },
        LlmContentBlock {
            block_type: "tool_call".to_string(),
            tool_call_id: Some("c-missing".to_string()),
            name: Some("read_file".to_string()),
            ..LlmContentBlock::default()
        },
        LlmContentBlock {
            block_type: "tool_call".to_string(),
            name: Some("read_file".to_string()),
            arguments_json: Some(r#"{"path":"a.rs"}"#.to_string()),
            ..LlmContentBlock::default()
        },
    ];
    for (index, block) in cases.into_iter().enumerate() {
        service
            .commit_provider_step(
                &admitted.run_id,
                (index as u64) + 1,
                &[block],
                None,
                Some("tool_calls"),
                None,
                None,
                None,
            )
            .expect_err("invalid tool args must fail closed");
    }
    assert_eq!(
        event_count(&service, &admitted.run_id, "model.completed"),
        0
    );
    assert_eq!(assistant_count(&service, &admitted.session_id), 0);
    drop(state);
    std::fs::remove_file(path).expect("temporary SQLite state should be removed");
}

#[tokio::test]
async fn provider_step_parent_is_derived_under_commit_gate() {
    let path = temporary_db_path();
    let state = AgentGatewayState::with_agent_source_and_sqlite(
        AgentGatewayConfig::default(),
        test_source(),
        &path,
    )
    .expect("SQLite gateway should open");
    let service = state.service();
    let admitted = service
        .admit(admit_request(None))
        .await
        .expect("admit should succeed");
    let expected_parent = service
        .session_messages(&admitted.session_id)
        .last()
        .and_then(|message| message["id"].as_str().map(str::to_string))
        .expect("admission parent");
    let inserted = service
        .commit_provider_step(
            &admitted.run_id,
            1,
            &[LlmContentBlock {
                block_type: "text".to_string(),
                text: Some("hello".to_string()),
                ..LlmContentBlock::default()
            }],
            None,
            Some("stop"),
            None,
            None,
            Some("forged-parent"),
        )
        .expect("provider step should commit");
    assert!(inserted.is_inserted());
    let assistant = service
        .session_messages(&admitted.session_id)
        .into_iter()
        .find(|message| message["role"] == "assistant")
        .expect("assistant");
    assert_eq!(assistant["id"], inserted.message_id());
    assert_eq!(assistant["parent_message_id"], expected_parent);
    assert_ne!(assistant["parent_message_id"], "forged-parent");
    drop(state);
    std::fs::remove_file(path).expect("temporary SQLite state should be removed");
}

#[tokio::test]
async fn production_lifecycle_commit_result_replays_after_restart_without_corruption() {
    let path = temporary_db_path();
    let workspace = path.with_file_name(format!("ws-cap-commit-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&workspace).expect("workspace");
    let state = AgentGatewayState::with_agent_source_and_sqlite(
        AgentGatewayConfig::default(),
        test_source(),
        &path,
    )
    .expect("SQLite gateway should open");
    let service = state.service();
    service
        .set_run_limits(RunLimits::new(8, 8, 65_536, &workspace).expect("limits"))
        .expect("set limits");
    let admitted = service
        .admit(admit_request(None))
        .await
        .expect("admit should succeed");
    let call = ToolCall {
        id: "call-cap-commit".to_string(),
        name: "read_file".to_string(),
        arguments: json!({"path": "note.txt"}),
    };
    commit_tool_parent(&service, &admitted.run_id, &call);
    let (lifecycle, owner) = service
        .capability_lifecycle(&admitted.run_id)
        .expect("production lifecycle");
    let registry_identity = service.tool_registry_snapshot().identity().to_string();
    let outcome = lifecycle
        .prepare(
            &owner,
            PrepareMetadata {
                run_id: admitted.run_id.clone(),
                call_id: call.id.clone(),
                tool_name: call.name.clone(),
                argument_digest: "digest-cap-commit".to_string(),
                registry_identity,
                risk_class: CapabilityRisk::Read,
                summary: "canonical commit".to_string(),
            },
        )
        .expect("prepare should issue a token");
    let PrepareOutcome::Execute {
        execution_token, ..
    } = outcome
    else {
        panic!("expected execute token, got {outcome:?}");
    };
    lifecycle
        .commit(
            &owner,
            &execution_token,
            json!({
                "ok": true,
                "content": "canonical-from-lifecycle",
                "data": {"n": 1}
            }),
        )
        .expect("production commit_result should persist");
    let first_events = service.run_events(&admitted.run_id);
    assert_eq!(event_type_count(&first_events, "tool.completed"), 1);
    let replayed = common::dispatch_rss(&service, &admitted.run_id, std::slice::from_ref(&call))
        .expect("restart replay must dispatch");
    assert_eq!(replayed.len(), 1);
    assert!(
        replayed[0].ok,
        "canonical lifecycle result must replay, not be treated as corrupt: {:?}",
        replayed[0]
    );
    assert_eq!(replayed[0].content, "canonical-from-lifecycle");
    assert_eq!(
        event_type_count(&service.run_events(&admitted.run_id), "tool.completed"),
        1
    );
    drop(state);

    let resumed = AgentGatewayState::with_agent_source_and_sqlite(
        AgentGatewayConfig::default(),
        test_source(),
        &path,
    )
    .expect("reopen");
    let messages = resumed.service().session_messages(&admitted.session_id);
    let replayed_block = messages.iter().rev().find_map(|message| {
        message["content"]
            .as_array()?
            .iter()
            .find(|block| block["type"] == "tool_result" && block["tool_call_id"] == call.id)
    });
    assert!(
        replayed_block.is_some(),
        "canonical tool_result must survive restart: {messages:?}"
    );
    assert_eq!(
        replayed_block.unwrap()["content"],
        json!("canonical-from-lifecycle")
    );
    drop(resumed);
    std::fs::remove_file(path).expect("temporary SQLite state should be removed");
    let _ = std::fs::remove_dir_all(&workspace);
}

#[tokio::test]
async fn production_lifecycle_commit_failure_replays_as_tool_failed_without_corruption() {
    let path = temporary_db_path();
    let workspace = path.with_file_name(format!("ws-cap-fail-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&workspace).expect("workspace");
    let state = AgentGatewayState::with_agent_source_and_sqlite(
        AgentGatewayConfig::default(),
        test_source(),
        &path,
    )
    .expect("SQLite gateway should open");
    let service = state.service();
    service
        .set_run_limits(RunLimits::new(8, 8, 65_536, &workspace).expect("limits"))
        .expect("set limits");
    let admitted = service
        .admit(admit_request(None))
        .await
        .expect("admit should succeed");
    let call = ToolCall {
        id: "call-cap-fail".to_string(),
        name: "read_file".to_string(),
        arguments: json!({"path": "missing.txt"}),
    };
    commit_tool_parent(&service, &admitted.run_id, &call);
    let (lifecycle, owner) = service
        .capability_lifecycle(&admitted.run_id)
        .expect("production lifecycle");
    let registry_identity = service.tool_registry_snapshot().identity().to_string();
    let outcome = lifecycle
        .prepare(
            &owner,
            PrepareMetadata {
                run_id: admitted.run_id.clone(),
                call_id: call.id.clone(),
                tool_name: call.name.clone(),
                argument_digest: "digest-cap-fail".to_string(),
                registry_identity,
                risk_class: CapabilityRisk::Read,
                summary: "canonical failure".to_string(),
            },
        )
        .expect("prepare should issue a token");
    let PrepareOutcome::Execute {
        execution_token, ..
    } = outcome
    else {
        panic!("expected execute token, got {outcome:?}");
    };
    lifecycle
        .commit(
            &owner,
            &execution_token,
            json!({
                "ok": false,
                "error": {
                    "code": "not_found",
                    "message": "missing fixture"
                }
            }),
        )
        .expect("production commit_result should persist failure");
    assert_eq!(
        event_type_count(&service.run_events(&admitted.run_id), "tool.failed"),
        1
    );
    assert_eq!(
        event_type_count(&service.run_events(&admitted.run_id), "tool.completed"),
        0
    );
    let replayed = common::dispatch_rss(&service, &admitted.run_id, std::slice::from_ref(&call))
        .expect("failure replay must dispatch");
    assert_eq!(
        replayed[0].error.as_ref().map(|error| error.code.as_str()),
        Some("not_found"),
        "typed failure must replay, not be treated as corrupt: {:?}",
        replayed[0]
    );
    assert_eq!(
        event_type_count(&service.run_events(&admitted.run_id), "tool.failed"),
        1
    );
    drop(state);
    std::fs::remove_file(path).expect("temporary SQLite state should be removed");
    let _ = std::fs::remove_dir_all(&workspace);
}

#[tokio::test]
async fn production_lifecycle_interrupt_replays_interrupted_effect_without_corruption() {
    let path = temporary_db_path();
    let workspace = path.with_file_name(format!("ws-cap-interrupt-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&workspace).expect("workspace");
    let state = AgentGatewayState::with_agent_source_and_sqlite(
        AgentGatewayConfig::default(),
        test_source(),
        &path,
    )
    .expect("SQLite gateway should open");
    let service = state.service();
    service
        .set_run_limits(RunLimits::new(8, 8, 65_536, &workspace).expect("limits"))
        .expect("set limits");
    let admitted = service
        .admit(admit_request(None))
        .await
        .expect("admit should succeed");
    let call = ToolCall {
        id: "call-cap-interrupt".to_string(),
        name: "read_file".to_string(),
        arguments: json!({"path": "note.txt"}),
    };
    commit_tool_parent(&service, &admitted.run_id, &call);
    let (lifecycle, owner) = service
        .capability_lifecycle(&admitted.run_id)
        .expect("production lifecycle");
    let registry_identity = service.tool_registry_snapshot().identity().to_string();
    let outcome = lifecycle
        .prepare(
            &owner,
            PrepareMetadata {
                run_id: admitted.run_id.clone(),
                call_id: call.id.clone(),
                tool_name: call.name.clone(),
                argument_digest: "digest-cap-interrupt".to_string(),
                registry_identity,
                risk_class: CapabilityRisk::Read,
                summary: "open effect".to_string(),
            },
        )
        .expect("prepare should issue a token");
    assert!(matches!(outcome, PrepareOutcome::Execute { .. }));
    let recovered = lifecycle
        .recover_open_tokens()
        .expect("recovery must interrupt open tokens");
    assert_eq!(recovered, [call.id.as_str()]);
    let events = service.run_events(&admitted.run_id);
    let failed = events
        .iter()
        .find(|event| event["event"] == "tool.failed")
        .expect("interrupt must persist tool.failed");
    assert_eq!(failed["data"]["error_code"], json!("interrupted_effect"));
    let replayed = common::dispatch_rss(&service, &admitted.run_id, std::slice::from_ref(&call))
        .expect("interrupted replay must dispatch");
    assert_eq!(
        replayed[0].error.as_ref().map(|error| error.code.as_str()),
        Some("interrupted_effect"),
        "interrupted effect must replay, not be treated as corrupt: {:?}",
        replayed[0]
    );
    assert_eq!(
        event_type_count(&service.run_events(&admitted.run_id), "tool.failed"),
        1
    );
    drop(state);
    std::fs::remove_file(path).expect("temporary SQLite state should be removed");
    let _ = std::fs::remove_dir_all(&workspace);
}

#[tokio::test]
async fn production_stop_recovers_open_capability_tokens() {
    let path = temporary_db_path();
    let workspace = path.with_file_name(format!("ws-cap-stop-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&workspace).expect("workspace");
    let state = AgentGatewayState::with_agent_source_and_sqlite(
        AgentGatewayConfig::default(),
        test_source(),
        &path,
    )
    .expect("SQLite gateway should open");
    let service = state.service();
    service
        .set_run_limits(RunLimits::new(8, 8, 65_536, &workspace).expect("limits"))
        .expect("set limits");
    let admitted = service
        .admit(admit_request(None))
        .await
        .expect("admit should succeed");
    let call = ToolCall {
        id: "call-cap-stop".to_string(),
        name: "read_file".to_string(),
        arguments: json!({"path": "note.txt"}),
    };
    commit_tool_parent(&service, &admitted.run_id, &call);
    let (lifecycle, owner) = service
        .capability_lifecycle(&admitted.run_id)
        .expect("production lifecycle");
    let registry_identity = service.tool_registry_snapshot().identity().to_string();
    let outcome = lifecycle
        .prepare(
            &owner,
            PrepareMetadata {
                run_id: admitted.run_id.clone(),
                call_id: call.id.clone(),
                tool_name: call.name.clone(),
                argument_digest: "digest-cap-stop".to_string(),
                registry_identity,
                risk_class: CapabilityRisk::Read,
                summary: "open effect".to_string(),
            },
        )
        .expect("prepare should issue a token");
    assert!(matches!(outcome, PrepareOutcome::Execute { .. }));
    assert_eq!(service.stop(&admitted.run_id).as_deref(), Some("stopping"));
    let events = service.run_events(&admitted.run_id);
    let failed = events
        .iter()
        .find(|event| event["event"] == "tool.failed")
        .expect("stop must persist interrupted_effect");
    assert_eq!(failed["data"]["error_code"], json!("interrupted_effect"));
    let replayed = common::dispatch_rss(&service, &admitted.run_id, std::slice::from_ref(&call))
        .expect("stop recovery must dispatch");
    assert_eq!(
        replayed[0].error.as_ref().map(|error| error.code.as_str()),
        Some("interrupted_effect"),
        "stop must recover open tokens without corruption: {:?}",
        replayed[0]
    );
    drop(state);
    std::fs::remove_file(path).expect("temporary SQLite state should be removed");
    let _ = std::fs::remove_dir_all(&workspace);
}

#[tokio::test]
async fn production_stop_interrupts_a_published_capability_token_like_base() {
    let path = temporary_db_path();
    let workspace = path.with_file_name(format!("ws-cap-published-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&workspace).expect("workspace");
    let state = AgentGatewayState::with_agent_source_and_sqlite(
        AgentGatewayConfig::default(),
        test_source(),
        &path,
    )
    .expect("SQLite gateway should open");
    let service = state.service();
    service
        .set_run_limits(RunLimits::new(8, 8, 65_536, &workspace).expect("limits"))
        .expect("set limits");
    let admitted = service
        .admit(admit_request(None))
        .await
        .expect("admit should succeed");
    let call = ToolCall {
        id: "call-cap-published".to_string(),
        name: "read_file".to_string(),
        arguments: json!({"path": "unread.txt"}),
    };
    commit_tool_parent(&service, &admitted.run_id, &call);
    let (lifecycle, owner) = service
        .capability_lifecycle(&admitted.run_id)
        .expect("production lifecycle");
    let registry_identity = service.tool_registry_snapshot().identity().to_string();
    let token = match lifecycle
        .prepare(
            &owner,
            PrepareMetadata {
                run_id: admitted.run_id.clone(),
                call_id: call.id.clone(),
                tool_name: call.name.clone(),
                argument_digest: "digest-cap-published".to_string(),
                registry_identity,
                risk_class: CapabilityRisk::Read,
                summary: "published effect".to_string(),
            },
        )
        .expect("prepare should issue a token")
    {
        PrepareOutcome::Execute {
            execution_token, ..
        } => execution_token,
        other => panic!("expected execute, got {other:?}"),
    };
    let artifacts = rustscript_agent::capabilities::ArtifactCapability::new(
        lifecycle.as_ref().clone(),
        owner.clone(),
        rustscript_agent::capabilities::ArtifactLimits::default(),
    )
    .expect("artifacts");
    let stored = artifacts
        .put_result(&token, b"published artifact\n", &json!({}))
        .expect("real published artifact");
    assert_eq!(stored.len, "published artifact\n".len());

    assert_eq!(service.stop(&admitted.run_id).as_deref(), Some("stopping"));
    let replayed = common::dispatch_rss(&service, &admitted.run_id, std::slice::from_ref(&call))
        .expect("stop recovery must dispatch");
    assert!(
        !replayed[0].ok,
        "the managed lifecycle must keep base abort semantics: {:?}",
        replayed[0]
    );
    assert_eq!(
        replayed[0].error.as_ref().map(|error| error.code.as_str()),
        Some("interrupted_effect"),
        "base recovery interrupts even a token whose artifact crossed the fence: {:?}",
        replayed[0]
    );
    assert!(
        replayed[0].artifacts.is_empty(),
        "an interrupted receipt must not claim a settled artifact: {:?}",
        replayed[0]
    );
    assert!(
        artifacts.stored(&stored.id).is_none(),
        "the managed interrupt must retract the inserted artifact like base"
    );
    assert_eq!(
        artifacts.stored_len(),
        0,
        "the interrupted result artifact must not stay visible"
    );
    drop(state);
    std::fs::remove_file(path).expect("temporary SQLite state should be removed");
    let _ = std::fs::remove_dir_all(&workspace);
}

fn cache_script(tag: &str) -> String {
    format!("pub fn run(context: map) -> map {{ {{status: \"completed\", output: \"{tag}\"}}; }}")
}

fn wait_completed(service: &rustscript_agent::AgentService, run_id: &str) -> Value {
    for _ in 0..200 {
        let events = service.run_events(run_id);
        if let Some(event) = events
            .iter()
            .find(|event| event["event"] == "run.completed")
        {
            return event.clone();
        }
        thread::sleep(Duration::from_millis(20));
    }
    panic!("run did not complete: {:?}", service.run_events(run_id));
}

fn wait_failed(service: &rustscript_agent::AgentService, run_id: &str) -> Value {
    for _ in 0..200 {
        let events = service.run_events(run_id);
        if let Some(event) = events.iter().find(|event| event["event"] == "run.failed") {
            return event.clone();
        }
        thread::sleep(Duration::from_millis(20));
    }
    panic!("run did not fail: {:?}", service.run_events(run_id));
}

fn stub_completed_output(service: &rustscript_agent::AgentService, run_id: &str) -> Value {
    let events = service.run_events(run_id);
    let delta = events
        .iter()
        .find(|event| event["event"] == "message.delta")
        .and_then(|event| event["data"]["delta"].as_str())
        .unwrap_or_else(|| panic!("missing message.delta: {events:?}"));
    serde_json::from_str(delta).expect("message.delta should be JSON")
}

#[tokio::test]
async fn agent_file_cache_same_len_mutation_refreshes_runner() {
    let dir = std::env::temp_dir().join(format!(
        "svc-cache-{}-{}",
        std::process::id(),
        Uuid::new_v4()
    ));
    std::fs::create_dir_all(&dir).expect("dir");
    let path = dir.join("main.rss");
    let first = cache_script("AAAA");
    let second = cache_script("BBBB");
    assert_eq!(first.len(), second.len());
    std::fs::write(&path, &first).expect("write");
    let state = AgentGatewayState::with_agent_file(AgentGatewayConfig::default(), &path)
        .expect("compile first");
    let service = state.service();
    let admitted = service
        .admit(admit_request(None))
        .await
        .expect("admit first");
    service
        .clone()
        .run_worker(admitted.run_id.clone(), "ignored".to_string())
        .await;
    let completed = wait_completed(&service, &admitted.run_id);
    assert_eq!(completed["event"], json!("run.completed"));
    assert_eq!(
        stub_completed_output(&service, &admitted.run_id),
        json!({"status": "completed", "output": "AAAA"})
    );
    std::fs::write(&path, &second).expect("rewrite");
    let admitted = service
        .admit(admit_request(None))
        .await
        .expect("admit second");
    service
        .clone()
        .run_worker(admitted.run_id.clone(), "ignored".to_string())
        .await;
    let completed = wait_completed(&service, &admitted.run_id);
    assert_eq!(completed["event"], json!("run.completed"));
    assert_eq!(
        stub_completed_output(&service, &admitted.run_id),
        json!({"status": "completed", "output": "BBBB"})
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn agent_file_cache_invalid_tree_after_install_does_not_hit_stale() {
    let dir = std::env::temp_dir().join(format!(
        "svc-stale-{}-{}",
        std::process::id(),
        Uuid::new_v4()
    ));
    std::fs::create_dir_all(&dir).expect("dir");
    let path = dir.join("main.rss");
    std::fs::write(&path, cache_script("STALE")).expect("write");
    let state =
        AgentGatewayState::with_agent_file(AgentGatewayConfig::default(), &path).expect("compile");
    let service = state.service();
    let admitted = service.admit(admit_request(None)).await.expect("admit");
    service
        .clone()
        .run_worker(admitted.run_id.clone(), "ignored".to_string())
        .await;
    let completed = wait_completed(&service, &admitted.run_id);
    assert_eq!(completed["event"], json!("run.completed"));
    assert_eq!(
        stub_completed_output(&service, &admitted.run_id),
        json!({"status": "completed", "output": "STALE"})
    );
    let backup = dir.join("backup.rss");
    std::fs::rename(&path, &backup).expect("rename");
    std::os::unix::fs::symlink(&backup, &path).expect("symlink");
    let admitted = service
        .admit(admit_request(None))
        .await
        .expect("admit after");
    service
        .clone()
        .run_worker(admitted.run_id.clone(), "ignored".to_string())
        .await;
    let events = service.run_events(&admitted.run_id);
    let failed = events.iter().any(|event| {
        event["event"] == "run.failed"
            || event["data"]["status"] == json!("failed")
            || (event["event"] == "run.completed" && event["data"]["status"] == json!("failed"))
    });
    assert!(failed, "invalid tree should fail closed: {events:?}");
    assert!(
        events.iter().all(|event| event["event"] != "run.completed"),
        "invalid tree must not complete: {events:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn agent_file_cache_concurrent_refresh_sees_new_bytes() {
    let dir = std::env::temp_dir().join(format!(
        "svc-conc-{}-{}",
        std::process::id(),
        Uuid::new_v4()
    ));
    std::fs::create_dir_all(&dir).expect("dir");
    let path = dir.join("main.rss");
    let first = cache_script("CCCC");
    let second = cache_script("DDDD");
    assert_eq!(first.len(), second.len());
    std::fs::write(&path, &first).expect("write");
    let state =
        AgentGatewayState::with_agent_file(AgentGatewayConfig::default(), &path).expect("compile");
    let service = state.service();
    let admitted = service.admit(admit_request(None)).await.expect("warm");
    service
        .clone()
        .run_worker(admitted.run_id.clone(), "ignored".to_string())
        .await;
    wait_completed(&service, &admitted.run_id);
    std::fs::write(&path, &second).expect("rewrite");
    let left = service.admit(admit_request(None)).await.expect("left");
    let right = service.admit(admit_request(None)).await.expect("right");
    let left_worker = service.clone();
    let right_worker = service.clone();
    let left_id = left.run_id.clone();
    let right_id = right.run_id.clone();
    let _ = tokio::join!(
        left_worker.run_worker(left_id.clone(), "ignored".to_string()),
        right_worker.run_worker(right_id.clone(), "ignored".to_string())
    );
    let left_done = wait_completed(&service, &left_id);
    let right_done = wait_completed(&service, &right_id);
    assert_eq!(left_done["event"], json!("run.completed"));
    assert_eq!(right_done["event"], json!("run.completed"));
    assert_eq!(
        stub_completed_output(&service, &left_id),
        json!({"status": "completed", "output": "DDDD"})
    );
    assert_eq!(
        stub_completed_output(&service, &right_id),
        json!({"status": "completed", "output": "DDDD"})
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn agent_file_cache_retries_until_postcheck_matches_compiled_snapshot() {
    let dir = std::env::temp_dir().join(format!(
        "rss-service-digest-retry-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("time")
            .as_nanos()
    ));
    let rss = dir.join("rss");
    let agent = rss.join("agent");
    std::fs::create_dir_all(&agent).expect("agent dir");
    let path = agent.join("main.rss");
    std::fs::write(&path, cache_script("AAAA")).expect("write AAAA");
    let state = AgentGatewayState::with_agent_file(AgentGatewayConfig::default(), &path)
        .expect("compile AAAA");
    let service = state.service();
    let mutated = path.clone();
    let lookup_once = std::sync::atomic::AtomicBool::new(false);
    let postcheck_once = std::sync::atomic::AtomicBool::new(false);
    service.inject_agent_compile_lookup_observer(std::sync::Arc::new(move || {
        if !lookup_once.swap(true, std::sync::atomic::Ordering::SeqCst) {
            std::fs::write(&mutated, cache_script("BBBB")).expect("mutate after lookup");
        }
    }));
    let mutated = path.clone();
    service.inject_agent_compile_postcheck_observer(std::sync::Arc::new(move || {
        if !postcheck_once.swap(true, std::sync::atomic::Ordering::SeqCst) {
            std::fs::write(&mutated, cache_script("CCCC")).expect("mutate after compile");
        }
    }));
    let admitted = service.admit(admit_request(None)).await.expect("admit");
    service
        .clone()
        .run_worker(admitted.run_id.clone(), "ignored".to_string())
        .await;
    wait_completed(&service, &admitted.run_id);
    assert_eq!(
        stub_completed_output(&service, &admitted.run_id),
        json!({"status": "completed", "output": "CCCC"})
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn agent_file_cache_fails_typed_when_digest_never_stabilizes() {
    let dir = std::env::temp_dir().join(format!(
        "rss-service-digest-unstable-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("time")
            .as_nanos()
    ));
    let rss = dir.join("rss");
    let agent = rss.join("agent");
    std::fs::create_dir_all(&agent).expect("agent dir");
    let path = agent.join("main.rss");
    std::fs::write(&path, cache_script("AAAA")).expect("write AAAA");
    let state = AgentGatewayState::with_agent_file(AgentGatewayConfig::default(), &path)
        .expect("compile AAAA");
    let service = state.service();
    let mutated = path.clone();
    service.inject_agent_compile_lookup_observer(std::sync::Arc::new(move || {
        std::fs::write(&mutated, cache_script("XXXX")).expect("mutate after lookup");
    }));
    let mutated = path.clone();
    service.inject_agent_compile_postcheck_observer(std::sync::Arc::new(move || {
        std::fs::write(&mutated, cache_script("YYYY")).expect("mutate after compile");
    }));
    let admitted = service.admit(admit_request(None)).await.expect("admit");
    service
        .clone()
        .run_worker(admitted.run_id.clone(), "ignored".to_string())
        .await;
    let failed = wait_failed(&service, &admitted.run_id);
    assert_eq!(failed["event"], json!("run.failed"));
    assert_eq!(failed["data"]["error_code"], json!("agent_failed"));
    let message = failed["data"]["error_message"]
        .as_str()
        .expect("error_message");
    assert_eq!(
        message,
        "compile RSS run source: RustScript compile error: module tree changed during compile"
    );
    assert!(
        !message.contains(dir.to_string_lossy().as_ref()),
        "failure must not leak host path: {message}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// Prepare pair uses ONE durable StorageOp and publishes requested-before-started.
#[tokio::test]
async fn prepare_pair_single_storage_op_and_ordered_events() {
    use rustscript_agent::capabilities::LifecycleError;
    use rustscript_agent::metrics::StorageOp;
    let path = temporary_db_path();
    let workspace = path.with_file_name(format!("ws-pair-op-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&workspace).expect("workspace");
    let state = AgentGatewayState::with_agent_source_and_sqlite(
        AgentGatewayConfig::default(),
        test_source(),
        &path,
    )
    .expect("SQLite gateway should open");
    let service = state.service();
    service
        .set_run_limits(RunLimits::new(8, 8, 65_536, &workspace).expect("limits"))
        .expect("set limits");
    let admitted = service
        .admit(admit_request(None))
        .await
        .expect("admit should succeed");
    let call = ToolCall {
        id: "call-pair-op".to_string(),
        name: "read_file".to_string(),
        arguments: json!({"path": "note.txt"}),
    };
    commit_tool_parent(&service, &admitted.run_id, &call);
    let (lifecycle, owner) = service
        .capability_lifecycle(&admitted.run_id)
        .expect("production lifecycle");
    let registry_identity = service.tool_registry_snapshot().identity().to_string();
    let before = service
        .metrics()
        .snapshot()
        .storage_op_successes(StorageOp::EventAppend);
    let outcome = lifecycle
        .prepare(
            &owner,
            PrepareMetadata {
                run_id: admitted.run_id.clone(),
                call_id: call.id.clone(),
                tool_name: call.name.clone(),
                argument_digest: "digest-pair-op".to_string(),
                registry_identity,
                risk_class: CapabilityRisk::Read,
                summary: "pair op".to_string(),
            },
        )
        .expect("prepare should issue a token");
    let PrepareOutcome::Execute {
        execution_token, ..
    } = outcome
    else {
        panic!("expected execute token, got {outcome:?}");
    };
    let _ = execution_token;
    let after = service
        .metrics()
        .snapshot()
        .storage_op_successes(StorageOp::EventAppend);
    assert_eq!(
        after,
        before + 1,
        "one prepare must use exactly one durable StorageOp (was two)"
    );
    let events = service.run_events(&admitted.run_id);
    let requested_pos = events
        .iter()
        .position(|event| event["event"] == "tool.requested")
        .expect("requested must be durable");
    let started_pos = events
        .iter()
        .position(|event| event["event"] == "tool.started")
        .expect("started must be durable");
    assert!(
        requested_pos < started_pos,
        "requested must broadcast before started: {events:?}"
    );
    let requested_seq = events[requested_pos]["seq"]
        .as_u64()
        .expect("requested seq");
    let started_seq = events[started_pos]["seq"].as_u64().expect("started seq");
    assert_eq!(
        started_seq,
        requested_seq + 1,
        "pair seqs must be contiguous: {events:?}"
    );
    let _ = LifecycleError::Cancelled;
    drop(state);
    std::fs::remove_file(path).expect("temporary SQLite state should be removed");
    let _ = std::fs::remove_dir_all(&workspace);
}

/// Legacy requested-only completes with a pair retry that adds only started.
#[tokio::test]
async fn prepare_pair_legacy_requested_only_completes_with_single() {
    use rustscript_agent::metrics::StorageOp;
    let path = temporary_db_path();
    let workspace = path.with_file_name(format!("ws-pair-legacy-req-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&workspace).expect("workspace");
    let state = AgentGatewayState::with_agent_source_and_sqlite(
        AgentGatewayConfig::default(),
        test_source(),
        &path,
    )
    .expect("SQLite gateway should open");
    let service = state.service();
    service
        .set_run_limits(RunLimits::new(8, 8, 65_536, &workspace).expect("limits"))
        .expect("set limits");
    let admitted = service
        .admit(admit_request(None))
        .await
        .expect("admit should succeed");
    let call = ToolCall {
        id: "call-legacy-req".to_string(),
        name: "read_file".to_string(),
        arguments: json!({"path": "note.txt"}),
    };
    commit_tool_parent(&service, &admitted.run_id, &call);
    let requested_id = format!("{}:tool:{}:tool.requested", admitted.run_id, call.id);
    service
        .persist_run_event(
            &admitted.run_id,
            &requested_id,
            "tool.requested",
            json!({"tool_call_id": call.id}),
        )
        .expect("seed requested-only in both memory and durable");
    let (lifecycle, owner) = service
        .capability_lifecycle(&admitted.run_id)
        .expect("production lifecycle");
    let registry_identity = service.tool_registry_snapshot().identity().to_string();
    let before_ops = service
        .metrics()
        .snapshot()
        .storage_op_successes(StorageOp::EventAppend);
    lifecycle
        .prepare(
            &owner,
            PrepareMetadata {
                run_id: admitted.run_id.clone(),
                call_id: call.id.clone(),
                tool_name: call.name.clone(),
                argument_digest: "digest-legacy-req".to_string(),
                registry_identity,
                risk_class: CapabilityRisk::Read,
                summary: "legacy requested".to_string(),
            },
        )
        .expect("legacy requested-only must complete");
    let after_ops = service
        .metrics()
        .snapshot()
        .storage_op_successes(StorageOp::EventAppend);
    assert_eq!(
        after_ops,
        before_ops + 1,
        "legacy path uses one single append"
    );
    let events = service.run_events(&admitted.run_id);
    assert_eq!(
        event_type_count(&events, "tool.requested"),
        1,
        "no duplicate requested: {events:?}"
    );
    assert_eq!(
        event_type_count(&events, "tool.started"),
        1,
        "missing started added: {events:?}"
    );
    drop(state);
    std::fs::remove_file(path).expect("temporary SQLite state should be removed");
    let _ = std::fs::remove_dir_all(&workspace);
}

/// Legacy started-only completes with a pair retry that adds only requested.
#[tokio::test]
async fn prepare_pair_legacy_started_only_no_duplicate() {
    let path = temporary_db_path();
    let workspace = path.with_file_name(format!("ws-pair-legacy-started-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&workspace).expect("workspace");
    let state = AgentGatewayState::with_agent_source_and_sqlite(
        AgentGatewayConfig::default(),
        test_source(),
        &path,
    )
    .expect("SQLite gateway should open");
    let service = state.service();
    service
        .set_run_limits(RunLimits::new(8, 8, 65_536, &workspace).expect("limits"))
        .expect("set limits");
    let admitted = service
        .admit(admit_request(None))
        .await
        .expect("admit should succeed");
    let call = ToolCall {
        id: "call-legacy-started".to_string(),
        name: "read_file".to_string(),
        arguments: json!({"path": "note.txt"}),
    };
    commit_tool_parent(&service, &admitted.run_id, &call);
    let started_id = format!("{}:tool:{}:tool.started", admitted.run_id, call.id);
    service
        .persist_run_event(
            &admitted.run_id,
            &started_id,
            "tool.started",
            json!({"tool_call_id": call.id}),
        )
        .expect("seed started-only in both memory and durable");
    let (lifecycle, owner) = service
        .capability_lifecycle(&admitted.run_id)
        .expect("production lifecycle");
    let registry_identity = service.tool_registry_snapshot().identity().to_string();
    lifecycle
        .prepare(
            &owner,
            PrepareMetadata {
                run_id: admitted.run_id.clone(),
                call_id: call.id.clone(),
                tool_name: call.name.clone(),
                argument_digest: "digest-legacy-started".to_string(),
                registry_identity,
                risk_class: CapabilityRisk::Read,
                summary: "legacy started".to_string(),
            },
        )
        .expect("legacy started-only must complete");
    let events = service.run_events(&admitted.run_id);
    assert_eq!(
        event_type_count(&events, "tool.started"),
        1,
        "no duplicate started: {events:?}"
    );
    assert_eq!(
        event_type_count(&events, "tool.requested"),
        1,
        "missing requested added: {events:?}"
    );
    drop(state);
    std::fs::remove_file(path).expect("temporary SQLite state should be removed");
    let _ = std::fs::remove_dir_all(&workspace);
}

/// Pair failpoint after partial write: no token, no publish, retry succeeds.
#[tokio::test]
async fn prepare_pair_fail_after_partial_write_no_token_no_publish() {
    use rustscript_agent::capabilities::LifecycleError;
    let path = temporary_db_path();
    let workspace = path.with_file_name(format!("ws-pair-partial-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&workspace).expect("workspace");
    let state = AgentGatewayState::with_agent_source_and_sqlite(
        AgentGatewayConfig::default(),
        test_source(),
        &path,
    )
    .expect("SQLite gateway should open");
    let service = state.service();
    service
        .set_run_limits(RunLimits::new(8, 8, 65_536, &workspace).expect("limits"))
        .expect("set limits");
    let admitted = service
        .admit(admit_request(None))
        .await
        .expect("admit should succeed");
    let call = ToolCall {
        id: "call-pair-partial".to_string(),
        name: "read_file".to_string(),
        arguments: json!({"path": "note.txt"}),
    };
    commit_tool_parent(&service, &admitted.run_id, &call);
    state
        .persistence()
        .expect("persistence")
        .inject_fail_after_partial_write();
    let (lifecycle, owner) = service
        .capability_lifecycle(&admitted.run_id)
        .expect("production lifecycle");
    let registry_identity = service.tool_registry_snapshot().identity().to_string();
    let error = lifecycle
        .prepare(
            &owner,
            PrepareMetadata {
                run_id: admitted.run_id.clone(),
                call_id: call.id.clone(),
                tool_name: call.name.clone(),
                argument_digest: "digest-pair-partial".to_string(),
                registry_identity: registry_identity.clone(),
                risk_class: CapabilityRisk::Read,
                summary: "pair partial".to_string(),
            },
        )
        .expect_err("partial-write pair must fail");
    assert!(
        matches!(error, LifecycleError::StartedCommitFailed(_)),
        "must surface StartedCommitFailed, got {error:?}"
    );
    let events = service.run_events(&admitted.run_id);
    assert_eq!(
        event_type_count(&events, "tool.requested"),
        0,
        "no partial publish: {events:?}"
    );
    assert_eq!(event_type_count(&events, "tool.started"), 0);
    lifecycle
        .prepare(
            &owner,
            PrepareMetadata {
                run_id: admitted.run_id.clone(),
                call_id: call.id.clone(),
                tool_name: call.name.clone(),
                argument_digest: "digest-pair-partial".to_string(),
                registry_identity,
                risk_class: CapabilityRisk::Read,
                summary: "pair partial".to_string(),
            },
        )
        .expect("retry after rollback must issue a token");
    let events = service.run_events(&admitted.run_id);
    assert_eq!(event_type_count(&events, "tool.requested"), 1);
    assert_eq!(event_type_count(&events, "tool.started"), 1);
    drop(state);
    std::fs::remove_file(path).expect("temporary SQLite state should be removed");
    let _ = std::fs::remove_dir_all(&workspace);
}

/// Pair failpoint after commit: durable yet unpublished; reopen replays both once.
#[tokio::test]
async fn prepare_pair_fail_after_commit_before_publish_replayable_once() {
    use rustscript_agent::capabilities::LifecycleError;
    let path = temporary_db_path();
    let workspace = path.with_file_name(format!("ws-pair-after-commit-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&workspace).expect("workspace");
    let state = AgentGatewayState::with_agent_source_and_sqlite(
        AgentGatewayConfig::default(),
        test_source(),
        &path,
    )
    .expect("SQLite gateway should open");
    let service = state.service();
    service
        .set_run_limits(RunLimits::new(8, 8, 65_536, &workspace).expect("limits"))
        .expect("set limits");
    let admitted = service
        .admit(admit_request(None))
        .await
        .expect("admit should succeed");
    let call = ToolCall {
        id: "call-pair-crash".to_string(),
        name: "read_file".to_string(),
        arguments: json!({"path": "note.txt"}),
    };
    commit_tool_parent(&service, &admitted.run_id, &call);
    state
        .persistence()
        .expect("persistence")
        .inject_fail_after_commit_before_publish();
    let (lifecycle, owner) = service
        .capability_lifecycle(&admitted.run_id)
        .expect("production lifecycle");
    let registry_identity = service.tool_registry_snapshot().identity().to_string();
    let error = lifecycle
        .prepare(
            &owner,
            PrepareMetadata {
                run_id: admitted.run_id.clone(),
                call_id: call.id.clone(),
                tool_name: call.name.clone(),
                argument_digest: "digest-pair-crash".to_string(),
                registry_identity: registry_identity.clone(),
                risk_class: CapabilityRisk::Read,
                summary: "pair crash".to_string(),
            },
        )
        .expect_err("after-commit pair must report failure");
    assert!(
        matches!(error, LifecycleError::StartedCommitFailed(_)),
        "must surface StartedCommitFailed, got {error:?}"
    );
    assert_eq!(
        event_type_count(&service.run_events(&admitted.run_id), "tool.requested"),
        0,
        "live view stays on the pre-commit snapshot"
    );
    let session_id = admitted.session_id.clone();
    let run_id = admitted.run_id.clone();
    drop(state);
    let resumed = AgentGatewayState::with_agent_source_and_sqlite(
        AgentGatewayConfig::default(),
        test_source(),
        &path,
    )
    .expect("reopen");
    let events = resumed.service().run_events(&run_id);
    assert_eq!(
        event_type_count(&events, "tool.requested"),
        1,
        "durable requested survives: {events:?}"
    );
    assert_eq!(
        event_type_count(&events, "tool.started"),
        1,
        "durable started survives: {events:?}"
    );
    let _ = session_id;
    drop(resumed);
    std::fs::remove_file(path).expect("temporary SQLite state should be removed");
    let _ = std::fs::remove_dir_all(&workspace);
}

/// Terminal runs persist nothing and publish nothing.
#[tokio::test]
async fn prepare_pair_terminal_no_persist_no_publish() {
    use rustscript_agent::capabilities::LifecycleError;
    let path = temporary_db_path();
    let workspace = path.with_file_name(format!("ws-pair-terminal-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&workspace).expect("workspace");
    let state = AgentGatewayState::with_agent_source_and_sqlite(
        AgentGatewayConfig::default(),
        test_source(),
        &path,
    )
    .expect("SQLite gateway should open");
    let service = state.service();
    service
        .set_run_limits(RunLimits::new(8, 8, 65_536, &workspace).expect("limits"))
        .expect("set limits");
    let admitted = service
        .admit(admit_request(None))
        .await
        .expect("admit should succeed");
    let call = ToolCall {
        id: "call-pair-terminal".to_string(),
        name: "read_file".to_string(),
        arguments: json!({"path": "note.txt"}),
    };
    commit_tool_parent(&service, &admitted.run_id, &call);
    service.mark_terminal(&admitted.run_id);
    match service.capability_lifecycle(&admitted.run_id) {
        Err(error) => {
            assert!(
                matches!(
                    error,
                    rustscript_agent::service::RunContextError::InvalidMetadata { .. }
                ),
                "terminal must close the capability host: {error:?}"
            );
        }
        Ok((lifecycle, owner)) => {
            let registry_identity = service.tool_registry_snapshot().identity().to_string();
            let error = lifecycle
                .prepare(
                    &owner,
                    PrepareMetadata {
                        run_id: admitted.run_id.clone(),
                        call_id: call.id.clone(),
                        tool_name: call.name.clone(),
                        argument_digest: "digest-pair-terminal".to_string(),
                        registry_identity,
                        risk_class: CapabilityRisk::Read,
                        summary: "pair terminal".to_string(),
                    },
                )
                .expect_err("terminal prepare must fail");
            assert!(
                matches!(
                    error,
                    LifecycleError::InactiveRun | LifecycleError::Cancelled
                ),
                "terminal must block prepare, got {error:?}"
            );
        }
    }
    let events = service.run_events(&admitted.run_id);
    assert_eq!(event_type_count(&events, "tool.requested"), 0);
    assert_eq!(event_type_count(&events, "tool.started"), 0);
    drop(state);
    std::fs::remove_file(path).expect("temporary SQLite state should be removed");
    let _ = std::fs::remove_dir_all(&workspace);
}
