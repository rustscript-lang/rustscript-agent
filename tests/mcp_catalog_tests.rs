//! Pure registry-to-MCP catalog and canonical result conversion.
//!
//! These tests do not execute tools or open a transport. They pin the exact
//! mapping from the admitted `ToolRegistrySnapshot` to `rmcp` models and back
//! from a canonical `ToolResult` to an MCP tool result.

use rustscript_agent::ToolResult;
use rustscript_agent::mcp::ToolProfile;
use rustscript_agent::mcp::catalog::{
    McpCatalogError, RISK_META_KEY, TOOLSET_META_KEY, catalog_from_descriptors,
    catalog_from_registry,
};
use rustscript_agent::mcp::result::{
    ARTIFACTS_META_KEY, ERROR_CODE_META_KEY, TRUNCATED_META_KEY, to_call_tool_result,
};
use rustscript_agent::registry::ToolRegistrySnapshot;
use rustscript_agent::tool_schema::{ToolDescriptor, Toolset};
use serde_json::{Value, json};

fn snapshot() -> ToolRegistrySnapshot {
    rustscript_agent::bundled_tool_registry()
        .expect("bundled registry")
        .snapshot()
}

fn descriptor(name: &str, risk_class: &str, toolset: &str) -> ToolDescriptor {
    ToolDescriptor::new(
        name,
        "test descriptor",
        toolset,
        risk_class,
        json!({
            "type": "object",
            "properties": {"path": {"type": "string"}},
            "required": ["path"],
            "additionalProperties": false
        }),
    )
}

#[test]
fn catalog_matches_the_registry_exactly_in_deterministic_order() {
    let snapshot = snapshot();
    let coding = catalog_from_registry(&snapshot, ToolProfile::Coding).expect("coding catalog");
    let coding_again =
        catalog_from_registry(&snapshot, ToolProfile::Coding).expect("coding catalog again");

    let names: Vec<&str> = coding.iter().map(|tool| tool.name.as_ref()).collect();
    let expected: Vec<&str> = snapshot.names().iter().map(String::as_str).collect();
    assert_eq!(names, expected, "catalog order must follow the registry");
    assert_eq!(
        serde_json::to_value(&coding).expect("serialize catalog"),
        serde_json::to_value(&coding_again).expect("serialize catalog again"),
        "catalog output must be deterministic"
    );

    for (tool, descriptor) in coding.iter().zip(snapshot.descriptors()) {
        assert_eq!(tool.name.as_ref(), descriptor.name);
        assert_eq!(
            tool.description.as_deref(),
            Some(descriptor.description.as_str())
        );
        assert_eq!(
            tool.schema_as_json_value(),
            descriptor.schema,
            "tool {} must reuse the admitted descriptor schema",
            descriptor.name
        );
        let meta = tool.meta.as_ref().expect("risk metadata");
        assert_eq!(meta.0[RISK_META_KEY], json!(descriptor.risk_class));
        assert_eq!(meta.0[TOOLSET_META_KEY], json!(descriptor.toolset));
        let annotations = tool.annotations.as_ref().expect("annotations");
        match descriptor.risk_class.as_str() {
            "read" => {
                assert_eq!(annotations.read_only_hint, Some(true));
                assert_eq!(annotations.destructive_hint, Some(false));
                assert_eq!(annotations.idempotent_hint, Some(true));
                assert_eq!(annotations.open_world_hint, Some(false));
            }
            "write" => {
                assert_eq!(annotations.read_only_hint, Some(false));
                assert_eq!(annotations.destructive_hint, Some(true));
                assert_eq!(annotations.idempotent_hint, Some(false));
                assert_eq!(annotations.open_world_hint, Some(false));
            }
            "execute" => {
                assert_eq!(annotations.read_only_hint, Some(false));
                assert_eq!(annotations.destructive_hint, Some(true));
                assert_eq!(annotations.idempotent_hint, Some(false));
                assert_eq!(annotations.open_world_hint, Some(true));
            }
            other => panic!("unexpected admitted risk class {other}"),
        }
    }
}

#[test]
fn mixed_gateway_catalog_does_not_export_delegate_acp() {
    let default = snapshot();
    let mut descriptors = default.descriptors().to_vec();
    descriptors.push(descriptor("delegate_acp", "execute", Toolset::PROCESS));
    let mixed = rustscript_agent::registry::ToolRegistry::from_descriptors(descriptors)
        .expect("mixed registry")
        .snapshot();
    assert!(mixed.descriptor("delegate_acp").is_some());
    for profile in [ToolProfile::Coding, ToolProfile::ReadOnly] {
        assert_eq!(
            serde_json::to_value(catalog_from_registry(&mixed, profile).unwrap()).unwrap(),
            serde_json::to_value(catalog_from_registry(&default, profile).unwrap()).unwrap(),
        );
    }
}

#[test]
fn read_only_catalog_exports_only_the_two_read_tools() {
    let catalog =
        catalog_from_registry(&snapshot(), ToolProfile::ReadOnly).expect("read-only catalog");
    let names: Vec<&str> = catalog.iter().map(|tool| tool.name.as_ref()).collect();
    assert_eq!(names, ["read_file", "search_files"]);
    for tool in &catalog {
        let annotations = tool.annotations.as_ref().expect("annotations");
        assert_eq!(annotations.read_only_hint, Some(true));
        assert_eq!(annotations.destructive_hint, Some(false));
        let meta = tool.meta.as_ref().expect("risk metadata");
        assert_eq!(meta.0[RISK_META_KEY], json!("read"));
    }
}

#[test]
fn unsupported_registry_risk_toolset_and_profile_mismatch_cannot_be_exported() {
    let unknown_risk = catalog_from_descriptors(
        &[descriptor("read_file", "network", Toolset::CODING)],
        ToolProfile::Coding,
    )
    .expect_err("unknown risk class must not be exported");
    assert!(
        matches!(
            unknown_risk,
            McpCatalogError::UnsupportedRiskClass { ref name, ref value }
                if name == "read_file" && value == "network"
        ),
        "error={unknown_risk:?}"
    );

    let unknown_toolset = catalog_from_descriptors(
        &[descriptor("read_file", "read", "network")],
        ToolProfile::Coding,
    )
    .expect_err("unknown toolset must not be exported");
    assert!(
        matches!(
            unknown_toolset,
            McpCatalogError::UnsupportedToolset { ref name, ref value }
                if name == "read_file" && value == "network"
        ),
        "error={unknown_toolset:?}"
    );

    let profile_mismatch = catalog_from_descriptors(
        &[descriptor("read_file", "write", Toolset::CODING)],
        ToolProfile::ReadOnly,
    )
    .expect_err("read-only profile must reject a write-risk read_file");
    assert!(
        matches!(
            profile_mismatch,
            McpCatalogError::ProfileViolation { ref name, ref risk_class }
                if name == "read_file" && risk_class == "write"
        ),
        "error={profile_mismatch:?}"
    );

    let boolean_schema = ToolDescriptor::new(
        "read_file",
        "test descriptor",
        Toolset::CODING,
        "read",
        json!(true),
    );
    let non_object_schema = catalog_from_descriptors(&[boolean_schema], ToolProfile::Coding)
        .expect_err("MCP inputSchema must be an object");
    assert!(
        matches!(
            non_object_schema,
            McpCatalogError::ObjectSchemaRequired { ref name } if name == "read_file"
        ),
        "error={non_object_schema:?}"
    );
}

#[test]
fn canonical_success_result_preserves_text_data_truncation_and_artifacts() {
    let mut result = ToolResult::success("exact text\n", json!({"path": "a.txt", "count": 2}));
    result.truncated = true;
    result.artifacts = vec!["artifact-abc".to_string()];

    let converted = to_call_tool_result(&result);

    assert_eq!(converted.is_error, Some(false));
    assert_eq!(converted.content.len(), 1);
    assert_eq!(
        converted.content[0].as_text().expect("text block").text,
        "exact text\n"
    );
    assert_eq!(
        converted.structured_content,
        Some(json!({"path": "a.txt", "count": 2}))
    );
    let meta = converted.meta.as_ref().expect("result metadata");
    assert_eq!(meta.0[TRUNCATED_META_KEY], json!(true));
    assert_eq!(meta.0[ARTIFACTS_META_KEY], json!(["artifact-abc"]));
    assert!(!meta.0.contains_key(ERROR_CODE_META_KEY));
}

#[test]
fn canonical_failure_result_preserves_error_state_and_bounded_content() {
    let result = ToolResult::failure_with(
        "path_denied",
        "workspace path denied",
        "partial text",
        json!({"path": "../outside"}),
        true,
    );

    let converted = to_call_tool_result(&result);

    assert_eq!(converted.is_error, Some(true));
    let texts: Vec<&str> = converted
        .content
        .iter()
        .map(|block| block.as_text().expect("text block").text.as_str())
        .collect();
    assert_eq!(
        texts,
        ["partial text", "path_denied: workspace path denied"],
        "both canonical text and the typed error message must survive"
    );
    assert_eq!(
        converted.structured_content,
        Some(json!({"path": "../outside"}))
    );
    let meta = converted.meta.as_ref().expect("result metadata");
    assert_eq!(meta.0[TRUNCATED_META_KEY], json!(true));
    assert_eq!(meta.0[ARTIFACTS_META_KEY], json!([]));
    assert_eq!(meta.0[ERROR_CODE_META_KEY], json!("path_denied"));
}

#[test]
fn empty_failure_content_still_carries_the_typed_error_message() {
    let converted = to_call_tool_result(&ToolResult::failure("budget_exceeded", "too large"));

    assert_eq!(converted.is_error, Some(true));
    assert_eq!(converted.content.len(), 1);
    assert_eq!(
        converted.content[0].as_text().expect("text block").text,
        "budget_exceeded: too large"
    );
    assert_eq!(
        converted.structured_content,
        Some(Value::Object(Default::default()))
    );
}

#[test]
fn empty_success_content_stays_empty_while_structured_data_survives() {
    let converted = to_call_tool_result(&ToolResult::success("", json!({"ok": 1})));

    assert_eq!(converted.is_error, Some(false));
    assert!(converted.content.is_empty());
    assert_eq!(converted.structured_content, Some(json!({"ok": 1})));
}
