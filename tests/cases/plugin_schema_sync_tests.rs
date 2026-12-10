//! Parser and YAML schema must describe the same contract.
//!
//! Negative documents that the strict YAML layer rejects before JSON are
//! parser obligations. Structural negatives must fail both the schema and the
//! parser. Schema identifiers are local and are not fetched.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use rustscript_agent::plugins::{
    EFFECT_KINDS, EFFECT_RECOVERY, GRAPH_LOCK_FIELDS, MANIFEST_FIELDS, PLUGIN_KINDS,
    parse_plugin_manifest, strict_yaml_to_json,
};

fn schema_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("schemas")
}

fn load(name: &str) -> serde_json::Value {
    let text = fs::read_to_string(schema_dir().join(name))
        .unwrap_or_else(|err| panic!("missing {name}: {err}"));
    strict_yaml_to_json(&text).unwrap_or_else(|err| panic!("{name} is not strict YAML: {err:?}"))
}

fn schema_accepts(name: &str, value: &serde_json::Value) -> bool {
    let mut registry = jsonschema::Registry::new();
    for filename in [
        "plugin-manifest.schema.yaml",
        "effect-contract.schema.yaml",
        "plugin-graph-lock.schema.yaml",
        "plugin-extension-tool.schema.yaml",
    ] {
        let schema = load(filename);
        jsonschema::draft202012::meta::validate(&schema).expect("draft 2020-12 meta");
        let id = schema["$id"].as_str().expect("schema ID").to_owned();
        registry = registry.add(&id, schema).expect("register local schema");
    }
    let registry = registry.prepare().expect("local registry");
    let selected = load(name);
    let validator = jsonschema::options()
        .with_registry(&registry)
        .build(&selected)
        .expect("schema builds offline");
    validator.validate(value).is_ok()
}

fn assert_schema_and_parser(name: &str, yaml: &str, accept: bool) {
    let value = strict_yaml_to_json(yaml).expect("fixture is strict YAML");
    let schema_ok = schema_accepts(name, &value);
    let parser_ok = parse_plugin_manifest(yaml).is_ok();
    assert_eq!(schema_ok, accept, "schema acceptance drifted for {yaml}");
    assert_eq!(parser_ok, accept, "parser acceptance drifted for {yaml}");
}

fn assert_property_keys(schema: &serde_json::Value, expected: &[&str]) {
    // Schema object member order is not part of the field contract.
    let mut actual: Vec<_> = schema["properties"]
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    let mut expected = expected.to_vec();
    actual.sort_unstable();
    expected.sort_unstable();
    assert_eq!(
        actual, expected,
        "property keys drifted for {}",
        schema["$id"]
    );
}

#[test]
fn schema_enums_and_fields_match_the_parser_contract() {
    let manifest = load("plugin-manifest.schema.yaml");
    assert_property_keys(&manifest, MANIFEST_FIELDS);
    let kinds: Vec<String> = manifest["properties"]["kind"]["enum"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item.as_str().unwrap().to_string())
        .collect();
    assert_eq!(
        kinds,
        PLUGIN_KINDS
            .iter()
            .map(|item| (*item).to_string())
            .collect::<Vec<_>>()
    );
    let effects = load("effect-contract.schema.yaml");
    let effect_kinds: Vec<String> = effects["$defs"]["effect"]["properties"]["kind"]["enum"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item.as_str().unwrap().to_string())
        .collect();
    assert_eq!(
        effect_kinds,
        EFFECT_KINDS
            .iter()
            .map(|item| (*item).to_string())
            .collect::<Vec<_>>()
    );
    let recovery: Vec<String> = effects["$defs"]["effect"]["properties"]["recovery"]["enum"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item.as_str().unwrap().to_string())
        .collect();
    assert_eq!(
        recovery,
        EFFECT_RECOVERY
            .iter()
            .map(|item| (*item).to_string())
            .collect::<Vec<_>>()
    );
    let lock = load("plugin-graph-lock.schema.yaml");
    assert_property_keys(&lock, GRAPH_LOCK_FIELDS);
    assert!(
        fs::read_to_string(schema_dir().join("README.md"))
            .unwrap()
            .contains("not fetched")
    );
}

#[test]
fn positive_and_negative_examples_agree() {
    assert_schema_and_parser(
        "plugin-manifest.schema.yaml",
        r#"format: rustscript.plugin/v1
id: org.rustscript.lib.text
version: 1.0.0
kind: library
runtime: ">=0.1.0, <0.2.0"
contract: agent.library/v1
host_abi: agent.cap/v1
entry:
  path: normalize.rss
  export: normalize
dependencies: []
capabilities: []
effects:
  contract: agent.effects/v1
  entries:
    normalize:
      direct: []
      delegated: []
"#,
        true,
    );
    assert_schema_and_parser(
        "plugin-manifest.schema.yaml",
        r#"format: rustscript.plugin/v1
id: org.rustscript.lib.text
version: 1.0.0
kind: service
runtime: ">=0.1.0, <0.2.0"
contract: agent.library/v1
host_abi: agent.cap/v1
entry:
  path: normalize.rss
  export: normalize
dependencies: []
capabilities: []
effects:
  contract: agent.effects/v1
  entries:
    normalize:
      direct: []
      delegated: []
"#,
        false,
    );
    assert_schema_and_parser(
        "plugin-manifest.schema.yaml",
        r#"format: rustscript.plugin/v1
id: org.rustscript.tools.files
version: 1.0.0
kind: tool
runtime: ">=0.1.0, <0.2.0"
contract: agent.tool/v1
host_abi: agent.cap/v1
entry:
  path: invoke.rss
  export: invoke
dependencies: []
capabilities:
  - workspace.write
effects:
  contract: agent.effects/v1
  entries:
    invoke:
      direct:
        - kind: filesystem
          scope: bound_workspace
          recovery: none
      delegated: []
"#,
        false,
    );
}

fn tool_effect(kind: &str, scope: &str, recovery: &str, capability: &str, path: &str) -> String {
    format!(
        r#"format: rustscript.plugin/v1
id: org.rustscript.tools.sample
version: 1.0.0
kind: tool
runtime: ">=0.1.0, <0.2.0"
contract: agent.tool/v1
host_abi: agent.cap/v1
entry:
  path: {path}
  export: invoke
dependencies: []
capabilities:
  - {capability}
effects:
  contract: agent.effects/v1
  entries:
    invoke:
      direct:
        - kind: {kind}
          scope: {scope}
          recovery: {recovery}
      delegated: []
"#
    )
}

#[test]
fn recovery_scope_and_path_pairs_are_rejected_by_schema_and_parser() {
    assert_schema_and_parser(
        "plugin-manifest.schema.yaml",
        &tool_effect(
            "remote.write",
            "bound_run",
            "checkpoint",
            "remote.write",
            "invoke.rss",
        ),
        false,
    );
    assert_schema_and_parser(
        "plugin-manifest.schema.yaml",
        &tool_effect(
            "process.spawn",
            "bound_process",
            "checkpoint",
            "process.spawn",
            "invoke.rss",
        ),
        false,
    );
    assert_schema_and_parser(
        "plugin-manifest.schema.yaml",
        &tool_effect(
            "clock.read",
            "bound_run",
            "replay",
            "clock.read",
            "invoke.rss",
        ),
        false,
    );
    assert_schema_and_parser(
        "plugin-manifest.schema.yaml",
        &tool_effect(
            "workspace.fs.write",
            "bound_run",
            "checkpoint",
            "workspace.write",
            "invoke.rss",
        ),
        false,
    );
    assert_schema_and_parser(
        "plugin-manifest.schema.yaml",
        &tool_effect(
            "workspace.fs.read",
            "bound_workspace",
            "none",
            "workspace.read",
            "../secret.rss",
        ),
        false,
    );
    assert_schema_and_parser(
        "plugin-manifest.schema.yaml",
        &tool_effect(
            "remote.write",
            "bound_run",
            "none",
            "remote.write",
            "invoke.rss",
        ),
        true,
    );
    assert_schema_and_parser(
        "plugin-manifest.schema.yaml",
        &tool_effect(
            "process.spawn",
            "bound_process",
            "none",
            "process.spawn",
            "invoke.rss",
        ),
        true,
    );
    assert_schema_and_parser(
        "plugin-manifest.schema.yaml",
        &tool_effect(
            "workspace.fs.write",
            "bound_workspace",
            "checkpoint",
            "workspace.write",
            "invoke.rss",
        ),
        true,
    );
}

#[test]
fn cross_field_and_malformed_constraints_stay_native_semantic_checks() {
    let mismatch = r#"format: rustscript.plugin/v1
id: org.rustscript.tools.files
version: 1.0.0
kind: tool
runtime: ">=0.1.0, <0.2.0"
contract: agent.tool/v1
host_abi: agent.cap/v1
entry:
  path: invoke.rss
  export: invoke
dependencies: []
capabilities:
  - workspace.write
effects:
  contract: agent.effects/v1
  entries:
    invoke:
      direct:
        - kind: workspace.fs.read
          scope: bound_workspace
          recovery: none
      delegated: []
"#;
    let value = strict_yaml_to_json(mismatch).unwrap();
    assert!(
        schema_accepts("plugin-manifest.schema.yaml", &value),
        "capability/effect equality is not a schema claim"
    );
    assert!(parse_plugin_manifest(mismatch).is_err());
    let bad_runtime =
        mismatch.replace("runtime: \">=0.1.0, <0.2.0\"", "runtime: \"not-a-version\"");
    let runtime_value = strict_yaml_to_json(&bad_runtime).unwrap();
    assert!(
        schema_accepts("plugin-manifest.schema.yaml", &runtime_value),
        "semver constraint satisfaction is not a schema claim"
    );
    assert!(parse_plugin_manifest(&bad_runtime).is_err());
    let bad_format = mismatch.replace(
        "format: rustscript.plugin/v1",
        "format: rustscript.plugin/v9",
    );
    assert_schema_and_parser("plugin-manifest.schema.yaml", &bad_format, false);
}

#[test]
fn bundled_schema_ids_and_cross_document_refs_use_the_agent_namespace() {
    const NAMESPACE: &str = "https://schemas.rustscript.org/";

    fn check_refs(
        source: &str,
        value: &serde_json::Value,
        by_id: &BTreeMap<String, serde_json::Value>,
    ) {
        match value {
            serde_json::Value::Object(fields) => {
                if let Some(reference) = fields.get("$ref") {
                    let reference = reference
                        .as_str()
                        .expect("schema reference must be a string");
                    if !reference.starts_with('#') {
                        let (id, pointer) = reference.split_once('#').unwrap_or((reference, ""));
                        assert!(id.starts_with(NAMESPACE), "{source}: {reference}");
                        let target = by_id.get(id).unwrap_or_else(|| {
                            panic!("{source}: unbundled schema reference {reference}")
                        });
                        assert!(
                            target.pointer(pointer).is_some(),
                            "{source}: unresolved schema pointer {reference}"
                        );
                    }
                }
                for child in fields.values() {
                    check_refs(source, child, by_id);
                }
            }
            serde_json::Value::Array(items) => {
                for child in items {
                    check_refs(source, child, by_id);
                }
            }
            _ => {}
        }
    }

    let documents =
        rustscript_agent::plugins::canonical_schema_documents().expect("bundled schemas");
    assert_eq!(documents.len(), 11, "bundled schema inventory");
    let mut by_id = BTreeMap::new();
    for (name, text) in documents {
        let document: serde_json::Value = serde_json::from_str(&text).expect("canonical JSON");
        let id = document["$id"]
            .as_str()
            .expect("bundled schema ID")
            .to_owned();
        let filename = name.replace(".json", ".yaml");
        let path = match filename.as_str() {
            "managed-checkpoint.schema.yaml" | "managed-restore.schema.yaml" => filename,
            _ => format!("v1/{filename}"),
        };
        assert_eq!(id, format!("{NAMESPACE}{path}"), "schema ID for {name}");
        assert!(
            by_id.insert(id.clone(), document).is_none(),
            "duplicate schema ID {id}"
        );
    }
    for (id, document) in &by_id {
        check_refs(id, document, &by_id);
    }
}

#[test]
fn canonical_snapshots_match_and_a_mutated_copy_is_rejected() {
    let dir = schema_dir().join("canonical");
    rustscript_agent::plugins::schema_snapshot_drift(&dir).expect("checked-in snapshots");
    let produced = rustscript_agent::plugins::canonical_schema_documents().expect("producer");
    let checkpoint = produced
        .get("checkpoint.schema.json")
        .expect("joined producer covers schemas/v1/checkpoint.schema.yaml");
    let projected: serde_json::Value = serde_json::from_str(checkpoint).expect("canonical json");
    assert_eq!(
        projected["properties"]["plugin_state"]["$ref"],
        "#/$defs/not_in_scope"
    );
    let source = fs::read_to_string(schema_dir().join("v1/checkpoint.schema.yaml")).unwrap();
    assert!(
        source.contains("additionalProperties: false"),
        "projection must follow the existing checkpoint YAML, not a rewritten contract"
    );
    let tmp =
        PathBuf::from(std::env::var("RUSTSCRIPT_AGENT_TEST_TMP").expect("assigned test temp"));
    let drift = tmp.join(format!(
        "schema-drift-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir(&drift).unwrap();
    for name in produced.keys().copied() {
        fs::copy(dir.join(name), drift.join(name)).unwrap();
        let copied = drift.join(name);
        let mut perms = fs::metadata(&copied).unwrap().permissions();
        perms.set_mode(0o644);
        fs::set_permissions(&copied, perms).unwrap();
    }
    rustscript_agent::plugins::schema_snapshot_drift(&drift)
        .expect("the untouched copy of the snapshot set must match the producer");
    let mut mutated = fs::read_to_string(drift.join("plugin-manifest.schema.json")).unwrap();
    mutated.push_str(" \n");
    fs::write(drift.join("plugin-manifest.schema.json"), mutated).unwrap();
    let drift_error = rustscript_agent::plugins::schema_snapshot_drift(&drift).unwrap_err();
    assert_eq!(
        drift_error, "schema snapshot drifted: plugin-manifest.schema.json",
        "the copied set must be rejected for the one mutated snapshot only"
    );
    let _ = fs::remove_dir_all(&drift);
}

fn control_schema_accepts(name: &str, value: &serde_json::Value) -> bool {
    let schema = load(name);
    jsonschema::draft202012::meta::validate(&schema).expect("draft 2020-12 meta");
    let validator = jsonschema::validator_for(&schema).expect("schema builds offline");
    validator.validate(value).is_ok()
}

#[test]
fn activation_and_graph_ref_schemas_reject_authority_and_guest_owners() {
    let activation = serde_json::json!({
        "graph_id": "graph-exact",
        "generation": 1,
        "previous_graph_id": "",
        "activated_at_ms": 10
    });
    assert!(control_schema_accepts(
        "plugin-activation.schema.yaml",
        &activation
    ));
    let mut forged = activation.clone();
    forged["program"] = serde_json::json!("rebuilt");
    assert!(!control_schema_accepts(
        "plugin-activation.schema.yaml",
        &forged
    ));
    let reference = serde_json::json!({
        "graph_id": "graph-held",
        "owner_kind": "run",
        "owner_id": "run-1",
        "ref_id": "ref-1"
    });
    assert!(control_schema_accepts(
        "plugin-graph-ref.schema.yaml",
        &reference
    ));
    let mut guest = reference.clone();
    guest["owner_kind"] = serde_json::json!("guest");
    assert!(!control_schema_accepts(
        "plugin-graph-ref.schema.yaml",
        &guest
    ));
    let mut authority = reference.clone();
    authority["host_catalog"] = serde_json::json!(true);
    assert!(!control_schema_accepts(
        "plugin-graph-ref.schema.yaml",
        &authority
    ));
}

fn pure_library(entries: &str) -> String {
    let mut text = r#"format: rustscript.plugin/v1
id: org.rustscript.lib.text
version: 1.0.0
kind: library
runtime: ">=0.1.0, <0.2.0"
contract: agent.library/v1
host_abi: agent.cap/v1
entry:
  path: normalize.rss
  export: normalize
dependencies: []
capabilities: []
effects:
  contract: agent.effects/v1
  entries:
"#
    .to_string();
    text.push_str(entries);
    text
}

#[test]
fn entry_cardinality_one_or_three_is_shared_by_schema_and_parser() {
    let one_library = pure_library("    normalize:\n      direct: []\n      delegated: []\n");
    assert_schema_and_parser("plugin-manifest.schema.yaml", &one_library, true);
    let one_tool = r#"format: rustscript.plugin/v1
id: org.rustscript.tools.files
version: 1.0.0
kind: tool
runtime: ">=0.1.0, <0.2.0"
contract: agent.tool/v1
host_abi: agent.cap/v1
entry:
  path: invoke.rss
  export: invoke
dependencies: []
capabilities:
  - workspace.read
effects:
  contract: agent.effects/v1
  entries:
    invoke:
      direct:
        - kind: workspace.fs.read
          scope: bound_workspace
          recovery: none
      delegated: []
"#;
    assert_schema_and_parser("plugin-manifest.schema.yaml", one_tool, true);
    let three_library = pure_library(
        "    normalize:\n      direct: []\n      delegated: []\n    fold:\n      direct: []\n      delegated: []\n    scan:\n      direct: []\n      delegated: []\n",
    );
    assert_schema_and_parser("plugin-manifest.schema.yaml", &three_library, true);
    let two_library = pure_library(
        "    normalize:\n      direct: []\n      delegated: []\n    fold:\n      direct: []\n      delegated: []\n",
    );
    assert_schema_and_parser("plugin-manifest.schema.yaml", &two_library, false);
}
