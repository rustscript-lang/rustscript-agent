//! Provider-isolation proof for the provider-free MCP tool core.
//!
//! The MCP executor and the bundled registry/dispatch runners must never
//! instantiate the default RSS provider adapter, load provider credentials, or
//! invoke `agent::provider_call` through a provider-enabled runner. These are
//! static source proofs plus a runtime fail-closed proof for the narrow
//! provider-disabled runner path.

use std::fs;
use std::path::{Path, PathBuf};

use rustscript_agent::AgentRunner;
use rustscript_agent::runtime::rss_runner::ProviderMode;
use rustscript_agent::{AgentConfig, mcp::executor::McpToolExecutorConfig};
use rustscript_vm::Value as VmValue;

fn manifest(relative: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(relative)
}

fn source(relative: &str) -> String {
    fs::read_to_string(manifest(relative))
        .unwrap_or_else(|error| panic!("read {relative}: {error}"))
}

fn function_body(source: &str, signature: &str) -> String {
    let start = source
        .find(signature)
        .unwrap_or_else(|| panic!("missing function signature: {signature}"));
    let rest = &source[start..];
    let end = rest
        .find("\n}\n")
        .map(|offset| offset + 3)
        .unwrap_or(rest.len());
    rest[..end].to_string()
}

fn code_lines(source: &str) -> String {
    source
        .lines()
        .filter(|line| {
            let trimmed = line.trim_start();
            !trimmed.starts_with("//")
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn executor_source_uses_only_the_provider_disabled_dispatch_runner() {
    let executor = source("src/mcp/executor.rs");
    let code = code_lines(&executor);
    assert!(
        code.contains("from_bundled_provider_disabled"),
        "executor must construct the provider-disabled dispatch runner"
    );
    for forbidden in [
        "RssAdapterProvider",
        "new_default_agent_provider_host",
        "default_agent_provider_host",
        "AgentService",
        "rss/agent/main.rss",
    ] {
        assert!(
            !code.contains(forbidden),
            "executor source must not reference {forbidden}"
        );
    }
}

#[test]
fn bundled_registry_loader_uses_the_provider_disabled_runner() {
    let runner = source("src/runtime/rss_runner.rs");
    let registry = function_body(&runner, "fn load_bundled_tool_registry()");
    assert!(
        registry.contains("from_bundled_provider_disabled"),
        "registry loader must not use the provider-enabled default runner: {registry}"
    );
    assert!(
        !registry.contains("from_bundled(\"rss/tools/registry.rss\""),
        "registry loader still uses the legacy provider-enabled constructor"
    );
}

#[test]
fn bundled_tool_programs_do_not_import_provider_dispatch() {
    for resource in [
        "rss/tools/registry.rss",
        "rss/tools/dispatch_entry.rss",
        "rss/tools/dispatch.rss",
    ] {
        let text = source(resource);
        assert!(
            !text.contains("provider_call"),
            "{resource} must not import or call agent::provider_call"
        );
    }
}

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
