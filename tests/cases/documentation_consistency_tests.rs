//! Source-grounded packaged setup/migration documentation guards.
//!
//! These tests keep the *packaged* setup surface truthful against the current
//! immutable BASE source. They are deliberately independent of the A9
//! `docs_consistency_tests.rs` env/field scanner and only assert claims that
//! are decided by concrete artifacts in this revision:
//!
//! - the pinned core revision and the `[[bin]]` set are derived from
//!   `Cargo.toml` / `Cargo.lock`, not hard-coded in the docs;
//! - `docs/configuration.md` documents the authoritative RSS agent-source
//!   selection contract (`RUSTSCRIPT_AGENT_SOURCE` / legacy
//!   `RUSTSCRIPT_AGENT_SCRIPT`), whose precedence, validation, and migration
//!   semantics are owned by `rss/agent/source_policy.rss`;
//! - the production auth host module really registers `config::load_snapshot`,
//!   so the docs must not claim the production bridge is absent;
//! - the shipped `docs/examples/*.yaml` decode through the real bounded
//!   `ConfigFile` / `AuthConfig` loaders and the real RSS source-selection
//!   entry — no fabricated protocol hosts, no live home access.
//!
//! Every expected token is read from source at test time so a source change
//! fails here instead of silently drifting.

use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use rustscript_agent::auth::host::AuthHost;
use rustscript_agent::{AuthConfig, ConfigFile, RunCancellation};
use rustscript_vm::{
    CompileSourceFileOptions, HostApiCatalog, HostFunctionRegistry, InvocationItem, InvocationPoll,
    Program, SourceFlavor, Value, Vm, VmStatus, catalog_named_struct_schemas,
    compile_source_with_flavor_and_options, option,
};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read_relative(path: &str) -> String {
    std::fs::read_to_string(repo_root().join(path))
        .unwrap_or_else(|error| panic!("read {path}: {error}"))
}

fn source_section<'a>(source: &'a str, signature: &str, next_signature: &str) -> &'a str {
    let start = source
        .find(signature)
        .unwrap_or_else(|| panic!("source is missing function `{signature}`"));
    let rest = &source[start..];
    let end = rest
        .find(next_signature)
        .unwrap_or_else(|| panic!("source is missing boundary `{next_signature}`"));
    &rest[..end]
}

/// The full 40-character revision pinned for the core Git dependency in
/// `Cargo.toml` (`rustscript-vm = { … rev = "<sha>" … }`).
fn manifest_core_revision() -> String {
    let manifest = read_relative("Cargo.toml");
    let line = manifest
        .lines()
        .find(|line| line.trim_start().starts_with("rustscript-vm = {"))
        .expect("Cargo.toml must declare the rustscript-vm dependency");
    let rev = line
        .split("rev = \"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .expect("rustscript-vm must pin a rev");
    assert_eq!(
        rev.len(),
        40,
        "the pinned core rev must be the full SHA: {rev}"
    );
    rev.to_string()
}

fn manifest_package_version() -> String {
    let manifest = read_relative("Cargo.toml");
    let package = manifest
        .split_once("[package]")
        .map(|(_, rest)| rest)
        .expect("Cargo.toml must declare [package]");
    let version = package
        .lines()
        .take_while(|line| !line.trim_start().starts_with('['))
        .find_map(|line| line.trim().strip_prefix("version = \""))
        .and_then(|rest| rest.split('"').next())
        .expect("[package] must declare a version");
    version.to_string()
}

/// Every `[package] name` declared under a `[[bin]]` section.
fn manifest_binary_names() -> Vec<String> {
    let manifest = read_relative("Cargo.toml");
    let mut names = Vec::new();
    for block in manifest.split("[[bin]]").skip(1) {
        let name = block
            .lines()
            .find_map(|line| line.trim().strip_prefix("name = \""))
            .and_then(|rest| rest.split('"').next())
            .expect("[[bin]] block must declare a name");
        names.push(name.to_string());
    }
    assert!(
        !names.is_empty(),
        "Cargo.toml must declare at least one binary"
    );
    names
}

#[test]
fn deployment_documents_the_manifest_pinned_core_revision() {
    let rev = manifest_core_revision();
    let deployment = read_relative("docs/deployment.md");
    assert!(
        deployment.contains(&rev),
        "docs/deployment.md must quote the core revision pinned in Cargo.toml ({rev})"
    );
    // The lockfile records the canonical git source at the same full rev.
    let lock = read_relative("Cargo.lock");
    let canonical =
        format!("git+https://github.com/rustscript-lang/rustscript.git?rev={rev}#{rev}");
    assert!(
        lock.contains(&canonical),
        "Cargo.lock must resolve the core to the canonical HTTPS source at {rev}"
    );
    // The stale revision this guide previously quoted must never return.
    assert!(
        !deployment.contains("fd4b570d08d7cc90cc29e3b05df59c9e9bf3b88e"),
        "docs/deployment.md still quotes the stale core revision fd4b570d…"
    );
}

const DEPLOYMENT_RELEASE_HEADING: &str = "## 1. Release delivery:";

fn markdown_section<'a>(document: &'a str, path: &str, heading: &str, boundary: &str) -> &'a str {
    let (start, _) = document
        .match_indices(heading)
        .find(|(offset, _)| *offset == 0 || document.as_bytes()[*offset - 1] == b'\n')
        .unwrap_or_else(|| panic!("{path} must retain the `{heading}` section"));
    let rest = &document[start..];
    let end = rest[heading.len()..]
        .find(boundary)
        .map(|offset| heading.len() + offset)
        .unwrap_or(rest.len());
    &rest[..end]
}

fn current_changelog_entry<'a>(changelog: &'a str, version: &str) -> &'a str {
    markdown_section(
        changelog,
        "CHANGELOG.md",
        &format!("## [{version}]"),
        "\n## ",
    )
}

fn canonical_release_delivery_statement(tag: &str) -> String {
    format!(
        "The `{tag}` release remains source-only on package registries: no `rustscript-agent` \
         crates.io package is published, and this release does not claim that RustScript Core \
         crates are published. Its GitHub Release attaches \
         `rustscript-agent-{tag}-x86_64-unknown-linux-gnu.tar.gz` with both Linux x86_64 GNU \
         binaries and production assets."
    )
}

fn validate_release_delivery_contract(section: &str, tag: &str) -> Result<(), String> {
    let canonical = canonical_release_delivery_statement(tag);
    let normalized = section.split_whitespace().collect::<Vec<_>>().join(" ");
    if !normalized.contains(&canonical) {
        return Err(format!(
            "release section must contain the canonical delivery contract: {canonical}"
        ));
    }

    let claims_outside_canonical = normalized.replace(&canonical, "").to_ascii_lowercase();
    for contradictory_claim in [
        "release is not source-only on package registries",
        "windows binary archive",
        "macos binary archive",
    ] {
        if claims_outside_canonical.contains(contradictory_claim) {
            return Err(format!(
                "release section contradicts the canonical delivery contract with: {contradictory_claim}"
            ));
        }
    }
    Ok(())
}

#[test]
fn source_release_documentation_distinguishes_delivery_channels() {
    let version = manifest_package_version();
    let tag = format!("v{version}");
    let core_rev = manifest_core_revision();
    let changelog = read_relative("CHANGELOG.md");
    let deployment = read_relative("docs/deployment.md");
    let status = read_relative("docs/status.md");
    let notes_path = format!("docs/releases/{tag}.md");
    let notes = read_relative(&notes_path);
    let notes_heading = format!("# rustscript-agent {tag}");
    assert_eq!(
        notes.lines().next(),
        Some(notes_heading.as_str()),
        "{notes_path} must identify the current release"
    );

    let documents = [
        (
            "CHANGELOG.md",
            current_changelog_entry(&changelog, &version),
            "### Current limits",
            "\n### ",
        ),
        (
            "docs/deployment.md",
            deployment.as_str(),
            DEPLOYMENT_RELEASE_HEADING,
            "\n## ",
        ),
        (
            "docs/status.md",
            status.as_str(),
            "## Jobs, release, and exclusions",
            "\n## ",
        ),
        (
            notes_path.as_str(),
            notes.as_str(),
            "## Distribution",
            "\n## ",
        ),
    ];

    for (path, document, heading, boundary) in &documents {
        let section = markdown_section(document, path, heading, boundary);
        validate_release_delivery_contract(section, &tag)
            .unwrap_or_else(|error| panic!("{path}: {error}"));
        assert!(
            section.contains(&core_rev),
            "{path} release section must identify the pinned RustScript Core revision {core_rev}"
        );
    }

    let canonical = canonical_release_delivery_statement(&tag);
    validate_release_delivery_contract(&canonical, &tag)
        .expect("canonical statement must validate");
    for (label, contradictory) in [
        (
            "wrong binary target",
            canonical.replace("x86_64-unknown-linux-gnu", "x86_64-pc-windows-msvc"),
        ),
        (
            "agent crates.io publication",
            canonical.replace(
                "no `rustscript-agent` crates.io package is published",
                "a `rustscript-agent` crates.io package is published",
            ),
        ),
        (
            "published Core crates claim",
            canonical.replace(
                "does not claim that RustScript Core crates are published",
                "claims that RustScript Core crates are published",
            ),
        ),
    ] {
        assert_ne!(
            contradictory, canonical,
            "negative control must mutate {label}"
        );
        assert!(
            validate_release_delivery_contract(&contradictory, &tag).is_err(),
            "validator accepted contradictory {label}: {contradictory}"
        );
    }

    let checkout = format!("git checkout {tag}");
    assert!(
        deployment.lines().any(|line| line.trim() == checkout),
        "docs/deployment.md must build the current tag: {checkout}"
    );
    assert!(deployment.contains("cargo build --release --locked"));
    assert!(deployment.contains("GitHub source release"));
    assert!(deployment.contains("share/rustscript-agent/rss"));
    assert!(
        !deployment.contains("Do not claim a \"release\""),
        "deployment docs must not contradict the GitHub source-release claim"
    );

    assert!(status.contains("GitHub source release"));
    assert!(
        !status.contains("No release claim"),
        "status docs must not retain the blanket no-release wording"
    );
}

#[test]
fn historical_v0_1_0_release_documentation_keeps_its_delivery_contract() {
    let path = "docs/releases/v0.1.0.md";
    let notes = read_relative(path);
    let section = markdown_section(
        &notes,
        path,
        "# rustscript-agent v0.1.0",
        "\n## Shipped capabilities",
    );
    validate_release_delivery_contract(section, "v0.1.0")
        .unwrap_or_else(|error| panic!("{path}: {error}"));
    assert!(
        section.contains("11c9ee908a29365bd02573311f56e9308eb7dbe6"),
        "{path} must identify the original pinned RustScript Core revision"
    );
}

#[test]
fn filesystem_platform_documentation_matches_source_boundaries() {
    let confined_io = read_relative("src/capabilities/confined_io.rs");
    for required in [
        "#[cfg(unix)]\n        {\n            unix::read_range",
        "#[cfg(unix)]\n        {\n            unix::list_page",
        "#[cfg(not(unix))]",
        "\"unsupported_platform\"",
    ] {
        assert!(
            confined_io.contains(required),
            "confined_io must retain the Unix read/list boundary `{required}`"
        );
    }

    let confined_fs = read_relative("src/capabilities/vm_io/confined_fs.rs");
    for required in [
        "pub const fn publication_supported() -> bool {\n    cfg!(target_os = \"linux\")",
        "#[cfg(not(target_os = \"linux\"))]",
        "Err(unsupported_error(\"fs::temp_create\"))",
        "Err(unsupported_error(\"fs::replace\"))",
        "libc::SYS_renameat2",
    ] {
        assert!(
            confined_fs.contains(required),
            "confined_fs must retain the Linux mutation/publication boundary `{required}`"
        );
    }

    let changelog = read_relative("CHANGELOG.md");
    let version = manifest_package_version();
    let deployment = read_relative("docs/deployment.md");
    let status = read_relative("docs/status.md");
    let documents = [
        (
            "CHANGELOG.md",
            current_changelog_entry(&changelog, &version),
            "### Current limits",
            "\n### ",
        ),
        (
            "docs/deployment.md",
            deployment.as_str(),
            DEPLOYMENT_RELEASE_HEADING,
            "\n## ",
        ),
        (
            "docs/status.md",
            status.as_str(),
            "## Tools, approvals, and authority",
            "\n## ",
        ),
    ];
    let required = [
        "Confined read/list filesystem inspection requires Unix.",
        "Confined mutation and publication currently require Linux because atomic publication uses Linux `renameat2`.",
        "On other Unix targets, confined mutation paths return `unsupported_platform`; non-Unix confined filesystem paths remain unsupported.",
        "This platform boundary does not classify unrelated runtime or gateway components as platform-limited.",
    ];

    for (path, document, heading, boundary) in &documents {
        let section = markdown_section(document, path, heading, boundary);
        let normalized = section.split_whitespace().collect::<Vec<_>>().join(" ");
        for contract in required {
            assert!(
                normalized.contains(contract),
                "{path} must state the source-grounded filesystem platform boundary: {contract}"
            );
        }
        assert!(
            !normalized.contains("inspection/mutation paths that use them require Unix"),
            "{path} must not classify confined mutation as available across Unix"
        );
    }
}

#[test]
fn deployment_documents_exactly_the_manifest_binary_set() {
    let bins = manifest_binary_names();
    let deployment = read_relative("docs/deployment.md");
    for bin in &bins {
        assert!(
            deployment.contains(bin.as_str()),
            "docs/deployment.md must name the manifest binary `{bin}`"
        );
        assert!(
            deployment.contains(&format!("target/release/{bin}")),
            "docs/deployment.md must name the release artifact target/release/{bin}"
        );
    }
    // The guide must not advertise a release artifact that is not built.
    for invented in ["rustscript-agent-cli", "rustscript-agent-daemon"] {
        assert!(
            !deployment.contains(invented),
            "docs/deployment.md must not invent an unbuilt binary `{invented}`"
        );
    }
}

fn gateway_startup_example<'a>(document: &'a str, path: &str) -> &'a str {
    document
        .split("```bash")
        .skip(1)
        .filter_map(|fenced| fenced.split_once("```").map(|(example, _)| example))
        .find(|example| {
            example
                .lines()
                .any(|line| line.trim() == "cargo run --release --bin rustscript-agent-gateway")
        })
        .unwrap_or_else(|| panic!("{path} must include its gateway startup bash example"))
}

#[test]
fn gateway_startup_examples_use_admitted_bundled_coding_source() {
    for (path, document) in [
        ("README.md", read_relative("README.md")),
        (
            "docs/configuration.md",
            read_relative("docs/configuration.md"),
        ),
    ] {
        let example = gateway_startup_example(&document, path);
        assert!(
            example.lines().any(|line| {
                line.trim_end_matches('\\').trim() == "RUSTSCRIPT_AGENT_SOURCE=bundled:coding"
            }),
            "{path} gateway startup example must select the admitted bundled coding source"
        );
        assert!(
            !example
                .lines()
                .any(|line| line.trim_start().starts_with("RUSTSCRIPT_AGENT_SCRIPT=")),
            "{path} gateway startup example must not use the rejected relative legacy script"
        );
    }
}

#[test]
fn gateway_home_documentation_matches_workspace_host_contract() {
    let gateway = read_relative("src/bin/rustscript-agent-gateway.rs");
    assert!(gateway.contains("var_os(\"RUSTSCRIPT_AGENT_HOME\")"));
    assert!(gateway.contains("state.with_workspace_home(home)"));
    let gateway_module = read_relative("src/gateway/mod.rs");
    assert!(gateway_module.contains("set_workspace_host_factory"));
    assert!(gateway_module.contains("AuthHost::new(home.clone(), cancellation)"));
    let config_paths = read_relative("src/config_file.rs");
    assert!(config_paths.contains("home.join(STATE_FILE_NAME)"));
    assert!(config_paths.contains("home.is_relative()"));
    assert!(config_paths.contains("Component::ParentDir"));

    let configuration = read_relative("docs/configuration.md");
    let source_start = configuration
        .find("## Configuration sources")
        .expect("configuration.md must document its source table");
    let source_rest = &configuration[source_start..];
    let source_end = source_rest
        .find("\n## ")
        .expect("configuration source section must end before the next section");
    let source_section = &source_rest[..source_end];
    assert!(
        source_section.contains("workspace host"),
        "the source table must include the gateway's workspace-host HOME use"
    );
    assert!(
        !source_section.contains("library-only `RUSTSCRIPT_AGENT_HOME`"),
        "the source table must not classify HOME as library-only"
    );
    let start = configuration
        .find("### Agent home (library bootstrap and gateway workspace host)")
        .expect("configuration.md must retain the HOME section");
    let rest = &configuration[start..];
    let end = rest
        .find("\n### Gateway variables")
        .expect("HOME section must end before gateway variables");
    let home_section = &rest[..end];
    assert!(
        home_section.contains("workspace host"),
        "HOME docs must describe the gateway's workspace-host use"
    );
    assert!(
        !home_section.contains("It is not consumed by the current gateway binary"),
        "HOME docs must not claim the gateway ignores RUSTSCRIPT_AGENT_HOME"
    );
    assert!(
        home_section.contains("absolute") && home_section.contains("parent-directory"),
        "HOME docs must retain source-backed path validation"
    );
    assert!(
        home_section.contains("RUSTSCRIPT_AGENT_STATE_DB"),
        "HOME docs must distinguish the SQLite path selector"
    );
}

#[test]
fn auth_storage_documentation_matches_secret_and_unix_file_contract() {
    let auth_config = read_relative("src/auth/config.rs");
    assert!(auth_config.contains("pub(crate) access_token: SecretText"));
    assert!(auth_config.contains("pub(crate) refresh_token: Option<SecretText>"));
    assert!(auth_config.contains("has_refresh_token: self.refresh_token.is_some()"));
    let auth_store = read_relative("src/auth/store.rs");
    for required in [
        "stat.st_nlink != 1",
        "stat.st_uid != unsafe { libc::geteuid() }",
        "mode != 0o600",
        "libc::S_IFREG",
    ] {
        assert!(
            auth_store.contains(required),
            "AuthStore must retain the Unix file guard `{required}`"
        );
    }

    let configuration = read_relative("docs/configuration.md");
    for required in [
        "secret slots",
        "access",
        "refresh",
        "sanitized",
        "opaque",
        "has_refresh_token",
        "expires_at_ms: 0",
        "kind: api-key",
        "until it is revoked",
        "clear_api_key_expiry_if_generation",
        "explicit `0`",
    ] {
        assert!(
            configuration.contains(required),
            "configuration docs must distinguish stored secrets from public metadata (`{required}`)"
        );
    }
    assert!(
        !configuration.contains("the two secrets in this revision"),
        "configuration docs must include provider credentials stored in auth.yaml"
    );

    let deployment = read_relative("docs/deployment.md");
    for required in [
        "auth.yaml",
        "offline",
        "regular file",
        "exactly one link",
        "effective user",
        "0600",
        "rotation",
    ] {
        assert!(
            deployment.contains(required),
            "deployment docs must cover protected auth backup/restore (`{required}`)"
        );
    }
    let example = read_relative("docs/examples/auth.yaml");
    assert!(example.contains("credentials: {}"));
    assert!(example.contains("secret slots"));
    assert!(example.contains("access") && example.contains("refresh"));
    assert!(!example.contains("only structural metadata"));
}

#[test]
fn status_source_and_protocol_matrix_matches_current_rss_paths() {
    let gateway = read_relative("src/bin/rustscript-agent-gateway.rs");
    assert!(gateway.contains("source_env_value(\"RUSTSCRIPT_AGENT_SOURCE\""));
    assert!(gateway.contains("source_env_value(\"RUSTSCRIPT_AGENT_SCRIPT\""));
    let source_policy = read_relative("rss/agent/source_policy.rss");
    assert!(source_policy.contains("decision: map = bundled_success()"));
    assert!(source_policy.contains("field_present(context, \"source\")"));
    assert!(source_policy.contains("field_present(context, \"legacy_script\")"));

    let dispatch = read_relative("rss/llm/provider_dispatch.rss");
    assert!(dispatch.contains("provider == \"openai-codex\" && protocol == \"codex-responses\""));
    assert!(dispatch.contains("dispatch_openai_chat(context, request, credential_id)"));
    let openai_chat = read_relative("rss/llm/openai_opaque_chat.rss");
    assert!(openai_chat.contains("chat_send_buffered"));
    assert!(openai_chat.contains("chat_send_stream"));
    assert!(openai_chat.contains("provider_runtime::call"));
    let codex_responses = read_relative("rss/providers/opaque_responses.rss");
    assert!(codex_responses.contains("Task8 access-only scope"));
    assert!(codex_responses.contains("run_responses_stream"));
    let custom_responses = read_relative("rss/llm/openai_responses.rss");
    assert!(custom_responses.contains("\"not_implemented\""));
    assert!(custom_responses.contains("never sends"));
    let anthropic = read_relative("rss/llm/anthropic_messages.rss");
    assert!(anthropic.contains("\"not_implemented\""));

    let status = read_relative("docs/status.md");
    for required in [
        "RUSTSCRIPT_AGENT_SOURCE",
        "RUSTSCRIPT_AGENT_SCRIPT",
        "bundled:coding",
        "agent.source",
        "OpenAI Chat Completions",
        "Codex Responses",
        "custom Responses",
        "Anthropic Messages",
        "Access-only",
        "refresh",
        "not_implemented",
    ] {
        assert!(
            status.contains(required),
            "docs/status.md must state the current source/protocol boundary (`{required}`)"
        );
    }
    assert!(
        !status.contains("blocked by core (A3)"),
        "docs/status.md must not retain the obsolete blanket A3-blocked status"
    );
    assert!(
        !status.contains("gateway binary still runs `RUSTSCRIPT_AGENT_SCRIPT`"),
        "docs/status.md must not claim the legacy script variable is authoritative"
    );
}

#[test]
fn legacy_chat_documentation_matches_source_selected_gateway_behavior() {
    let status = read_relative("docs/status.md");
    let row = status
        .lines()
        .find(|line| {
            line.starts_with("| Legacy chat completion path (`/api/sessions/{id}/chat`) |")
        })
        .expect("docs/status.md must retain the legacy chat status row");
    let normalized_row = row.to_ascii_lowercase();
    for required in [
        "legacy-constructor-only",
        "rustscript_agent_source",
        "rustscript_agent_script",
        "bundled:coding",
        "501",
        "agent_source_not_configured",
        "post /v1/runs",
    ] {
        assert!(
            normalized_row.contains(required),
            "docs/status.md legacy chat row must state `{required}`"
        );
    }
    assert!(
        !normalized_row.contains("runs the currently selected gateway agent source"),
        "docs/status.md must not claim source-selected production chat is available"
    );

    let gateway = read_relative("src/gateway/mod.rs");
    let selection = source_section(
        &gateway,
        "    pub fn with_agent_selection(",
        "    pub fn with_agent_source(",
    );
    for required in [
        "run_source_policy(&selection)?",
        "AgentSourceDecision::File",
        "Self::assemble(",
        "AgentSourceDecision::BundledCoding",
        "Self::assemble_bundled(",
    ] {
        assert!(
            selection.contains(required),
            "production source-selection method must retain `{required}`"
        );
    }

    let assembly = source_section(&gateway, "    fn assemble(\n", "    fn assemble_bundled(");
    assert!(
        assembly.contains("agent_source: None"),
        "file-source assembly must leave the legacy chat source unset"
    );
    let bundled_assembly = source_section(
        &gateway,
        "    fn assemble_bundled(",
        "\n}\n\n/// The in-memory or SQLite-backed store",
    );
    assert!(
        bundled_assembly.contains("agent_source: None"),
        "bundled-source assembly must leave the legacy chat source unset"
    );

    let api_server = read_relative("src/gateway/api_server.rs");
    let chat_handler = source_section(&api_server, "async fn session_chat_handler(", "\nasync fn ");
    for required in [
        "let Some(source) = state.agent_source.clone() else",
        "StatusCode::NOT_IMPLEMENTED",
        "agent_source_not_configured",
    ] {
        assert!(
            chat_handler.contains(required),
            "legacy chat handler must retain `{required}`"
        );
    }
}

#[test]
fn status_distinguishes_config_bridge_from_composed_package_acceptance() {
    let auth_host = read_relative("src/auth/host.rs");
    assert!(auth_host.contains("\"config::load_snapshot\""));
    let status = read_relative("docs/status.md");
    let normalized_status = status.split_whitespace().collect::<Vec<_>>().join(" ");
    for required in [
        "config::load_snapshot",
        "Package-level end-to-end config/auth/provider acceptance",
        "final composed-candidate acceptance",
        "remote delivery remain open",
    ] {
        assert!(
            normalized_status.contains(required),
            "docs/status.md must separate the current bridge from later acceptance (`{required}`)"
        );
    }
}

#[test]
fn configuration_documents_authoritative_source_selection_semantics() {
    // Derive the exact contract tokens from the owning RSS policy so the docs
    // and the policy cannot diverge.
    let policy = read_relative("rss/agent/source_policy.rss");
    assert!(
        policy.contains("bundled:coding"),
        "source policy must admit the bundled coding token"
    );
    for code in ["invalid_agent_source", "unsupported_agent_source"] {
        assert!(
            policy.contains(code),
            "source policy must own the static error code {code}"
        );
    }

    let configuration = read_relative("docs/configuration.md");
    for required in [
        "RUSTSCRIPT_AGENT_SOURCE",
        "PD_EDGE_AGENT_SOURCE",
        "RUSTSCRIPT_AGENT_SCRIPT",
        "bundled:coding",
        "invalid_agent_source",
        "unsupported_agent_source",
        "file:",
    ] {
        assert!(
            configuration.contains(required),
            "docs/configuration.md must document the source-selection token `{required}`"
        );
    }
    // A relative `file:` path is rejected by the policy (absolute only) and a
    // legacy bare path migrates with the deprecated-override indicator; both
    // must be described, not left as an implied default.
    let normalized = configuration.to_lowercase();
    assert!(
        normalized.contains("absolute"),
        "source-selection docs must state the absolute-path requirement"
    );
    assert!(
        normalized.contains("deprecat"),
        "source-selection docs must describe the legacy deprecation/override"
    );
}

#[test]
fn configuration_does_not_claim_production_lacks_the_config_bridge() {
    // The production auth host module registers `config::load_snapshot`; the
    // docs must not state the opposite (the previous Stage-A-only wording).
    let host = read_relative("src/auth/host.rs");
    assert!(
        host.contains("config::load_snapshot"),
        "auth_host_module must register config::load_snapshot"
    );
    let configuration = read_relative("docs/configuration.md");
    assert!(
        configuration.contains("config::load_snapshot"),
        "docs/configuration.md must name the production config bridge"
    );
    for stale in [
        "do not register that bridge",
        "do not register the bridge",
        "AgentRunner` do not register",
    ] {
        assert!(
            !configuration.contains(stale),
            "docs/configuration.md must not claim the production bridge is absent ({stale:?})"
        );
    }
}

#[test]
fn configuration_qualifies_the_internal_test_input_as_non_production() {
    // `RUSTSCRIPT_AGENT_TEST_TMP` is a test-only helper read from `#[cfg(test)]`
    // code, not a gateway setting. It must be documented as internal test input
    // (never renamed away or silently skipped) with an explicit qualifier.
    let configuration = read_relative("docs/configuration.md");
    let start = configuration
        .find("## Environment variables (gateway binary)")
        .expect("configuration.md must keep the canonical env table heading");
    let rest = &configuration[start..];
    let end = rest[1..]
        .find("\n## ")
        .map(|offset| offset + 1)
        .unwrap_or(rest.len());
    let section = &rest[..end];
    assert!(
        section.contains("RUSTSCRIPT_AGENT_TEST_TMP"),
        "the canonical env section must document the internal test input"
    );
    let lowered = section.to_lowercase();
    let window = lowered
        .find("rustscript_agent_test_tmp")
        .map(|index| &lowered[index..])
        .expect("present");
    let head: String = window.chars().take(240).collect();
    assert!(
        head.contains("test") && (head.contains("not") || head.contains("internal")),
        "the internal test input must be qualified as non-production: {head:?}"
    );
}

#[test]
fn docs_examples_decode_through_the_bounded_config_and_auth_loaders() {
    let config_yaml = read_relative("docs/examples/config.yaml");
    let auth_yaml = read_relative("docs/examples/auth.yaml");

    let config = ConfigFile::from_str(&config_yaml).expect("docs/examples/config.yaml must load");
    let auth = AuthConfig::from_str(&auth_yaml).expect("docs/examples/auth.yaml must load");

    assert_eq!(config.version, 1, "example config must be version 1");
    assert_eq!(
        config.agent.source, "bundled:coding",
        "example config must select the bundled coding default"
    );
    assert!(
        !config.model.provider.is_empty() && !config.model.model.is_empty(),
        "example config must name a provider and model"
    );
    // Every provider credential reference must resolve; an empty credential
    // store only validates when no example provider references a credential.
    config
        .validate_auth_references(&auth)
        .expect("example config references must resolve against the example auth store");
    assert!(
        auth.credentials.is_empty(),
        "the shipped example auth store must stay empty (no synthetic credentials)"
    );
    for provider in config.providers.values() {
        assert!(
            provider.auth.is_none(),
            "no example provider may reference a credential ID"
        );
    }
}

#[test]
fn docs_example_auth_has_no_secret_material() {
    let auth_yaml = read_relative("docs/examples/auth.yaml");
    let lowered = auth_yaml.to_lowercase();
    for forbidden in [
        "access_token",
        "refresh_token",
        "api_key",
        "authorization",
        "bearer ",
        "password",
        "client_secret",
    ] {
        assert!(
            !lowered.contains(forbidden),
            "docs/examples/auth.yaml must not contain credential material ({forbidden:?})"
        );
    }
    // No long opaque token-like literal.
    for line in auth_yaml.lines() {
        let value = line.split_once(':').map(|(_, value)| value.trim());
        if let Some(value) = value {
            assert!(
                value.len() <= 64 || value.starts_with('#'),
                "docs/examples/auth.yaml must not embed a token-like literal: {line:?}"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Real RSS source-selection gate over the shipped example.
// ---------------------------------------------------------------------------

struct SelectionHome(PathBuf);

impl Drop for SelectionHome {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn documentation_auth_catalog() -> &'static Arc<HostApiCatalog> {
    static CATALOG: OnceLock<Arc<HostApiCatalog>> = OnceLock::new();
    CATALOG.get_or_init(rustscript_agent::auth::host::auth_host_catalog)
}

fn selection_program() -> &'static Arc<Program> {
    static PROGRAM: OnceLock<Arc<Program>> = OnceLock::new();
    PROGRAM.get_or_init(|| {
        let selection = read_relative("rss/config/selection.rss");
        let source = format!(
            "use config;\n{selection}\n{}",
            r#"
pub fn example_snapshot(home: resource<auth.host_home>) -> ConfigSnapshotEnvelope {
    config::load_snapshot(&home)
}
"#,
        );
        let options = CompileSourceFileOptions::default()
            .with_host_api_catalog(Arc::clone(documentation_auth_catalog()));
        Arc::new(
            compile_source_with_flavor_and_options(&source, SourceFlavor::RustScript, options)
                .expect("selection and snapshot probe must compile against the auth host catalog")
                .program,
        )
    })
}

fn source_policy_program() -> &'static Arc<Program> {
    static PROGRAM: OnceLock<Arc<Program>> = OnceLock::new();
    PROGRAM.get_or_init(|| {
        let source = read_relative("rss/agent/source_policy.rss");
        let options = CompileSourceFileOptions::default()
            .with_host_api_catalog(Arc::clone(documentation_auth_catalog()));
        Arc::new(
            compile_source_with_flavor_and_options(&source, SourceFlavor::RustScript, options)
                .expect("rss/agent/source_policy.rss must compile against the auth host catalog")
                .program,
        )
    })
}

/// Load the documented example through the production snapshot bridge and
/// return its typed public config for calls to the real selection export.
fn selection_vm(config_yaml: &str) -> (SelectionHome, Vm, Value) {
    let root = std::env::var_os("RUSTSCRIPT_AGENT_TEST_TMP")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let path = root.join(format!("docs-selection-{}", uuid::Uuid::new_v4()));
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
        .create(&path)
        .expect("create private selection home");
    let home = SelectionHome(path);
    std::fs::write(home.0.join("config.yaml"), config_yaml).expect("write example config");

    let catalog = Arc::clone(documentation_auth_catalog());
    let mut vm = Vm::new_shared(Arc::clone(selection_program()));
    let auth = AuthHost::new(
        &home.0,
        RunCancellation::with_timeout(Duration::from_secs(10)),
    )
    .expect("load example config in the auth host");
    let mut registry = HostFunctionRegistry::restricted();
    auth.register(&mut registry, &catalog)
        .expect("register typed auth host");
    registry
        .bind_vm_cached(&mut vm)
        .expect("bind selection VM registry");
    assert_eq!(
        vm.run().expect("run selection module root"),
        VmStatus::Halted
    );
    let context = auth.bind_vm(&mut vm).expect("bind selection fixture home");
    let host_home = field(&context, "host_home").clone();
    let snapshot = invoke_selection_export(&mut vm, "example_snapshot", vec![host_home]);
    assert_eq!(field(&snapshot, "ok"), &Value::Bool(true));
    let public = field(&snapshot, "public_config").clone();
    (home, vm, public)
}

fn invoke_selection_export(vm: &mut Vm, name: &str, args: Vec<Value>) -> Value {
    let callable = vm
        .resolve_exported_callable(name)
        .unwrap_or_else(|error| panic!("resolve {name}: {error:?}"));
    vm.set_fuel(5_000_000);
    let mut invocation = vm
        .start_invocation(callable, args)
        .unwrap_or_else(|error| panic!("start {name}: {error:?}"));
    loop {
        match invocation.poll_next().expect("poll invocation") {
            InvocationPoll::Pending => std::thread::sleep(std::time::Duration::from_millis(1)),
            InvocationPoll::Ready(Some(Ok(InvocationItem::Complete(value)))) => return value,
            InvocationPoll::Ready(Some(Ok(InvocationItem::Event(value)))) => {
                panic!("{name} emitted an unexpected event: {value:?}")
            }
            InvocationPoll::Ready(Some(Err(error))) => {
                panic!("{name} invocation failed: {error:?}")
            }
            InvocationPoll::Ready(None) => panic!("{name} stream ended early"),
        }
    }
}

fn field<'a>(value: &'a Value, key: &str) -> &'a Value {
    let Value::Map(entries) = value else {
        panic!("expected a map, got {value:?}");
    };
    entries
        .iter()
        .find_map(|(k, v)| match k {
            Value::String(name) if name.as_ref() == key => Some(v),
            _ => None,
        })
        .unwrap_or_else(|| panic!("map is missing field {key}: {value:?}"))
}

fn text(value: &Value) -> String {
    match value {
        Value::String(value) => value.to_string(),
        other => panic!("expected a string, got {other:?}"),
    }
}

#[test]
fn docs_example_selection_runs_through_the_real_rss_source_selection() {
    let config_yaml = read_relative("docs/examples/config.yaml");
    let config = ConfigFile::from_str(&config_yaml).expect("example config must load");
    let (_home, mut vm, public) = selection_vm(&config_yaml);
    let mut select = |provider_override| {
        invoke_selection_export(
            &mut vm,
            "effective_selection",
            vec![public.clone(), provider_override],
        )
    };

    // No override: the example's configured model.provider is selected by the
    // real RSS entry (the shipped example configures that provider entry).
    let selected = select(option::none_carrier());
    assert_eq!(field(&selected, "ok"), &Value::Bool(true), "{selected:?}");
    assert_eq!(text(field(&selected, "provider")), config.model.provider);
    assert_eq!(text(field(&selected, "model")), config.model.model);
    assert_eq!(text(field(&selected, "source")), config.agent.source);
    assert_eq!(field(&selected, "error"), &option::none_carrier());
    // The selection must be for a provider the example actually admits.
    assert!(
        config.providers.contains_key(&config.model.provider),
        "example model.provider must name a configured provider"
    );

    // An explicit non-empty override that is not admitted fails static.
    let missing = select(option::some_carrier(Value::string("not-admitted")));
    assert_eq!(field(&missing, "ok"), &Value::Bool(false), "{missing:?}");
    assert_eq!(
        field(&missing, "error"),
        &option::some_carrier(Value::string("provider_not_found"))
    );

    // An explicit empty override requires a provider.
    let empty_override = select(option::some_carrier(Value::string("")));
    assert_eq!(
        field(&empty_override, "ok"),
        &Value::Bool(false),
        "{empty_override:?}"
    );
    assert_eq!(
        field(&empty_override, "error"),
        &option::some_carrier(Value::string("provider_required"))
    );
}

/// Runs the real `rss/agent/source_policy.rss` `run` entry with the given
/// selection-fact context. The policy performs no host calls, so the proven
/// pure-RSS pattern (fresh VM, module root driven to halt, exported callable
/// invoked) is sufficient.
fn run_agent_source_policy(context: Vec<(Value, Value)>) -> Value {
    let catalog = Arc::clone(documentation_auth_catalog());
    let mut registry = HostFunctionRegistry::new();
    registry
        .install_named_struct_schemas(catalog_named_struct_schemas(catalog.as_ref()))
        .expect("install catalog named-struct schemas");
    let mut vm = Vm::new_shared(Arc::clone(source_policy_program()));
    registry
        .bind_vm_cached(&mut vm)
        .expect("bind source-policy VM registry");
    assert_eq!(
        vm.run().expect("run source-policy module root"),
        VmStatus::Halted
    );
    let callable = vm
        .resolve_exported_callable("run")
        .expect("source-policy module must export run");
    vm.set_fuel(5_000_000);
    let mut invocation = vm
        .start_invocation(callable, vec![Value::map(context)])
        .expect("start source-policy invocation");
    loop {
        match invocation.poll_next().expect("poll invocation") {
            InvocationPoll::Pending => std::thread::sleep(std::time::Duration::from_millis(1)),
            InvocationPoll::Ready(Some(Ok(InvocationItem::Complete(value)))) => return value,
            InvocationPoll::Ready(Some(Ok(InvocationItem::Event(value)))) => {
                panic!("source policy emitted an unexpected event: {value:?}")
            }
            InvocationPoll::Ready(Some(Err(error))) => {
                panic!("source-policy invocation failed: {error:?}")
            }
            InvocationPoll::Ready(None) => panic!("source-policy stream ended early"),
        }
    }
}

#[test]
fn gateway_source_and_home_docs_match_config_load_and_rss_priority() {
    // The gateway binary loads `config.yaml` from the resolved agent home and
    // forwards the loaded facts; RSS owns the priority, never Rust.
    let gateway = read_relative("src/bin/rustscript-agent-gateway.rs");
    for required in [
        "ConfigFile::load(paths.config_path())",
        "\"config_present\"",
        "\"config_source\"",
        "with_operator_auth_home(home.clone())",
        "if explicit_home",
        "state.with_workspace_home(home)",
    ] {
        assert!(
            gateway.contains(required),
            "gateway binary must retain the config-load/selection wiring `{required}`"
        );
    }
    // The owning RSS policy resolves a present config to its validated source
    // (fail closed, no env fallback) and a missing config to legacy facts.
    let policy = read_relative("rss/agent/source_policy.rss");
    for required in ["select_config_source", "select_legacy_facts"] {
        assert!(
            policy.contains(required),
            "source policy must own the config/legacy selection entry `{required}`"
        );
    }
    fn fact(key: &str, value: Value) -> (Value, Value) {
        (Value::string(key), value)
    }
    // A present valid config source is authoritative over legacy env facts.
    let authoritative = run_agent_source_policy(vec![
        fact("config_present", Value::Bool(true)),
        fact("config_source", Value::string("file:/srv/agent.rss")),
        fact("source", Value::string("file:/legacy/agent.rss")),
    ]);
    assert_eq!(
        field(&authoritative, "ok"),
        &Value::Bool(true),
        "{authoritative:?}"
    );
    assert_eq!(
        text(field(&authoritative, "source")),
        "file:/srv/agent.rss",
        "{authoritative:?}"
    );
    assert_eq!(
        field(&authoritative, "deprecated_override"),
        &Value::Bool(false),
        "{authoritative:?}"
    );
    // A present but invalid config source fails closed: no legacy fallback.
    let fail_closed = run_agent_source_policy(vec![
        fact("config_present", Value::Bool(true)),
        fact("config_source", Value::string("bogus-token")),
        fact("source", Value::string("file:/legacy/agent.rss")),
    ]);
    assert_eq!(
        field(&fail_closed, "ok"),
        &Value::Bool(false),
        "{fail_closed:?}"
    );
    // A missing config falls back to the source env fact ...
    let legacy = run_agent_source_policy(vec![
        fact("config_present", Value::Bool(false)),
        fact("source", Value::string("file:/legacy/agent.rss")),
    ]);
    assert_eq!(field(&legacy, "ok"), &Value::Bool(true), "{legacy:?}");
    assert_eq!(
        text(field(&legacy, "source")),
        "file:/legacy/agent.rss",
        "{legacy:?}"
    );
    // ... then the deprecated legacy script fact (with the override marker)
    // ... then the bundled coding entry.
    let script = run_agent_source_policy(vec![
        fact("config_present", Value::Bool(false)),
        fact("legacy_script", Value::string("/legacy/agent.rss")),
    ]);
    assert_eq!(field(&script, "ok"), &Value::Bool(true), "{script:?}");
    assert_eq!(
        text(field(&script, "source")),
        "file:/legacy/agent.rss",
        "{script:?}"
    );
    assert_eq!(
        field(&script, "deprecated_override"),
        &Value::Bool(true),
        "{script:?}"
    );
    let bundled = run_agent_source_policy(vec![fact("config_present", Value::Bool(false))]);
    assert_eq!(field(&bundled, "ok"), &Value::Bool(true), "{bundled:?}");
    assert_eq!(
        text(field(&bundled, "source")),
        "bundled:coding",
        "{bundled:?}"
    );

    // Both docs must state the config-load/RSS-priority facts and the
    // operator-always / workspace-explicit home wiring ...
    for (path, document) in [
        ("docs/deployment.md", read_relative("docs/deployment.md")),
        (
            "docs/configuration.md",
            read_relative("docs/configuration.md"),
        ),
    ] {
        for required in [
            "config_present",
            "config_source",
            "fails closed",
            "operator auth home",
            "explicitly set",
        ] {
            assert!(
                document.contains(required),
                "{path} must document the current gateway source/home contract (`{required}`)"
            );
        }
        // ... and must not retain the stale config-ignored clauses.
        for stale in [
            "does not choose the gateway entry",
            "not from `agent.source`",
        ] {
            assert!(
                !document.contains(stale),
                "{path} must not claim the gateway ignores config.yaml agent.source ({stale:?})"
            );
        }
    }

    // The shipped sample is the same document the gateway binary loads from
    // the resolved home (`config.agent.source` bootstrap and `compaction`
    // settings), not a loader-only fixture: its header must say so and must
    // not claim the packaged gateway is configured through env instead.
    let sample = read_relative("docs/examples/config.yaml");
    for required in ["config.agent.source", "compaction", "gateway binary loads"] {
        assert!(
            sample.contains(required),
            "docs/examples/config.yaml header must describe the gateway bootstrap contract (`{required}`)"
        );
    }
    for stale in [
        "configured through\n# environment variables instead",
        "rather than a gateway setting",
    ] {
        assert!(
            !sample.contains(stale),
            "docs/examples/config.yaml must not claim the gateway ignores the sample ({stale:?})"
        );
    }
}
