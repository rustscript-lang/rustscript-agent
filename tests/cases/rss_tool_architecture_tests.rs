//! Task 0F architecture tests: RSS owns static tool dispatch.
//!
//! These tests exercise the real host catalog, RSS dispatch wiring and the
//! production compile/registry path. The executable route coverage lives in
//! `tests/cases/rss_tool_dispatch_tests.rs`; the source-shape assertions that
//! duplicated it were development scaffolding and are not retained.

use std::path::PathBuf;

use rustscript_agent::{AgentConfig, AgentRunner, agent_host_catalog, bundled_tool_entries};

fn crate_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

#[test]
fn production_host_catalog_has_no_name_keyed_tool_dispatch() {
    let catalog = agent_host_catalog();
    let names: Vec<&str> = catalog
        .functions()
        .iter()
        .map(|schema| schema.name.as_str())
        .collect();
    let dispatch = names
        .iter()
        .copied()
        .filter(|name| name.contains("tool_dispatch") || *name == "agent::tool_dispatch")
        .collect::<Vec<_>>();
    assert!(
        dispatch.is_empty(),
        "host catalog still exposes name-keyed tool dispatch: {dispatch:?} (full={names:?})"
    );
    for required in [
        "agent_runtime::tool_prepare",
        "agent_runtime::tool_commit",
        "cap::fs_read_range",
        "cap::process_spawn",
        "cap::artifact_put",
        "agent::control_check",
        "agent::provider_call",
    ] {
        assert!(
            names.contains(&required),
            "missing generic host function {required}; have {names:?}"
        );
    }
}

#[test]
fn production_agent_compiles_dispatch_and_tool_modules_from_file() {
    let path = crate_root().join("rss/agent/main.rss");
    AgentRunner::from_file(&path, AgentConfig::default()).unwrap_or_else(|error| {
        panic!("production agent must compile dispatch + tool modules from file: {error}");
    });
}

#[test]
fn production_registry_exposes_six_public_tools() {
    let names: Vec<String> = bundled_tool_entries()
        .into_iter()
        .map(|entry| entry.descriptor.name.clone())
        .collect();
    assert_eq!(
        names,
        [
            "read_file",
            "search_files",
            "write_file",
            "patch",
            "terminal",
            "process"
        ]
    );
}
