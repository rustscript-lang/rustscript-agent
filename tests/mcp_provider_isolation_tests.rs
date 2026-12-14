//! Provider-isolation proof for the provider-free MCP tool core.
//!
//! The MCP executor and the bundled registry/dispatch runners must never
//! instantiate the default RSS provider adapter, load provider credentials, or
//! invoke `agent::provider_call` through a provider-enabled runner. Runtime
//! checks verify the provider-disabled path fails closed.

use std::fs;

use rustscript_agent::AgentRunner;
use rustscript_agent::runtime::rss_runner::ProviderMode;
use rustscript_agent::{AgentConfig, mcp::executor::McpToolExecutorConfig};
use rustscript_vm::Value as VmValue;

#[test]
fn provider_disabled_runner_fails_closed_without_provider_or_credentials() {
    let source = r#"
        use agent;
        pub fn run(context: map) -> map {
            let request: string = context["request"];
            agent::provider_call(request)
        }
    "#;
    let runner = AgentRunner::from_source_provider_disabled(source, AgentConfig::default())
        .expect("compile provider-disabled probe");
    assert_eq!(runner.provider_mode(), ProviderMode::Disabled);
    let result = runner
        .run_with_context(VmValue::map(vec![(
            VmValue::string("request"),
            VmValue::string("{}"),
        )]))
        .expect("provider-disabled run has a typed envelope, not a setup failure");
    assert_eq!(map_get(&result, "ok"), Some(&VmValue::Bool(false)));
    let error = map_get(&result, "error").expect("error envelope");
    let VmValue::String(encoded) = error else {
        panic!("expected encoded provider error, got {error:?}");
    };
    let error: serde_json::Value =
        serde_json::from_str(encoded.as_str()).expect("provider error JSON");
    assert_eq!(error["code"], "provider_disabled");
}

fn map_get<'a>(value: &'a VmValue, key: &str) -> Option<&'a VmValue> {
    let VmValue::Map(fields) = value else {
        return None;
    };
    fields
        .iter()
        .find(|(field, _)| matches!(field, VmValue::String(name) if name.as_str() == key))
        .map(|(_, value)| value)
}

#[test]
fn legacy_runner_construction_remains_provider_enabled() {
    let runner = AgentRunner::from_source(
        "pub fn run(context: map) -> bool { true }",
        AgentConfig::default(),
    )
    .expect("compile legacy runner");
    assert_eq!(runner.provider_mode(), ProviderMode::Enabled);
}

#[test]
fn executor_reports_a_provider_disabled_runner() {
    let fixture = std::env::temp_dir().join(format!(
        "mcp-provider-isolation-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0)
    ));
    fs::create_dir_all(&fixture).expect("create workspace");
    let executor =
        rustscript_agent::mcp::executor::McpToolExecutor::new(McpToolExecutorConfig::new(&fixture))
            .expect("construct executor");
    assert_eq!(executor.provider_mode(), ProviderMode::Disabled);
    drop(executor);
    let _ = fs::remove_dir_all(&fixture);
}
