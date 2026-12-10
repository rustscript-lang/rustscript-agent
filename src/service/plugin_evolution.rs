//! Host-provided plugin evolution control tools (`plugin_stage`,
//! `plugin_activate`, `plugin_status`, `plugin_disable`,
//! `plugin_rollback`). Off by default: the descriptors are registered only
//! when the trusted host installs this capability, mirroring ACP delegation.
//! The model may only ask for a staged candidate and reference its durable
//! approval; deployment, generation, artifact, graph and workspace bindings
//! are all computed and re-verified server-side. Publication reuses the
//! admin activation transaction (`plugin.activate`) extended with a durable
//! receipt row keyed by the canonical request key. Disable and rollback
//! stage their candidate internally and then publish it in the same call
//! through the same approval wait, commit-gate linearization, transaction
//! and receipt path as `plugin_activate`.

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use serde_json::{Value, json};

use super::AgentService;
use crate::domain::MAX_DURABLE_TEXT_CHARS;
use crate::plugins::{
    GraphRetention, HarnessSelection, HarnessSelectionRequest, PackageRequirement,
    PluginControlStore, ResolveRequest,
};
use crate::runtime::agent_host::{PluginEvolutionInvoke, pinned_outcome};
use crate::runtime::rss_runner::RunCancellation;
use crate::tool_result::ToolResult;

pub const PLUGIN_STAGE_TOOL: &str = "plugin_stage";
pub const PLUGIN_ACTIVATE_TOOL: &str = "plugin_activate";
pub const PLUGIN_STATUS_TOOL: &str = "plugin_status";
pub const PLUGIN_DISABLE_TOOL: &str = "plugin_disable";
pub const PLUGIN_ROLLBACK_TOOL: &str = "plugin_rollback";

/// Longest extension description a `plugin_status` report repeats, in
/// characters. The schema allows 512-byte descriptions (`MAX_DESCRIPTION_BYTES`
/// in `plugins::extension`) and a status window of seventeen entries with eight
/// tools each, which together exceed the durable text bound; the schema tool
/// keeps the exact description for previews and activations, while status
/// reports an excerpt and flags it.
const STATUS_DESCRIPTION_CHARS: usize = 120;

/// Byte budget for a status report. The durable structured result is bounded at
/// [`MAX_DURABLE_TEXT_CHARS`] serialized bytes and the model content at the same
/// count in characters, so this leaves headroom for encoding differences and
/// keeps both channels inside their bounds whatever the description's Unicode
/// width. Descriptions are shortened and, if that is still not enough, dropped
/// until the report fits; names, package ids, versions, artifact ids,
/// generations and rollback verdicts are kept exactly.
const STATUS_BYTE_BUDGET: usize = 48 * 1024;

/// Headroom kept while shrinking so the flags written afterwards
/// (`truncated`, `history_entries_kept`, `history_entries_truncated`) cannot
/// push the final report back over [`STATUS_BYTE_BUDGET`].
const STATUS_FLAG_RESERVE: usize = 512;

/// Size the shrink loop aims for: the budget minus the flag reserve.
const STATUS_SHRINK_TARGET: usize = STATUS_BYTE_BUDGET - STATUS_FLAG_RESERVE;

fn status_serialized_bytes(data: &Value) -> usize {
    serde_json::to_vec(data)
        .map(|encoded| encoded.len())
        .unwrap_or(usize::MAX)
}

/// Shortens (or drops) the free-text descriptions of one tool list. Returns
/// whether anything changed. `description_chars` records the original length
/// once, so a second pass cannot overwrite it with the excerpt length.
fn trim_tool_descriptions(tools: &mut [Value], limit: Option<usize>) -> bool {
    let mut changed = false;
    for tool in tools {
        let Some(object) = tool.as_object_mut() else {
            continue;
        };
        let Some(limit) = limit else {
            changed |= object.remove("description").is_some();
            continue;
        };
        let (chars, excerpt) = match object.get("description").and_then(Value::as_str) {
            Some(text) if text.chars().count() > limit => {
                let chars = text.chars().count();
                (chars, text.chars().take(limit).collect::<String>())
            }
            _ => continue,
        };
        if !object.contains_key("description_chars") {
            object.insert("description_chars".to_string(), Value::from(chars as u64));
        }
        object.insert("description".to_string(), Value::String(excerpt));
        object.insert("description_truncated".to_string(), Value::Bool(true));
        changed = true;
    }
    changed
}

fn trim_status_descriptions(data: &mut Value, limit: Option<usize>) -> bool {
    let Some(object) = data.as_object_mut() else {
        return false;
    };
    let mut changed = false;
    if let Some(tools) = object.get_mut("tools").and_then(Value::as_array_mut) {
        changed |= trim_tool_descriptions(tools, limit);
    }
    if let Some(history) = object.get_mut("history").and_then(Value::as_array_mut) {
        for entry in history {
            if let Some(tools) = entry.get_mut("tools").and_then(Value::as_array_mut) {
                changed |= trim_tool_descriptions(tools, limit);
            }
        }
    }
    changed
}

/// Drops one optional field from a tool list and reports whether anything
/// changed.
fn drop_tool_field(tools: &mut [Value], field: &str) -> bool {
    let mut changed = false;
    for tool in tools {
        let Some(object) = tool.as_object_mut() else {
            continue;
        };
        changed |= object.remove(field).is_some();
    }
    changed
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StatusScope {
    History,
    Current,
}

/// Drops one optional field from either the history tool lists or the current
/// tool list.
fn drop_status_field(data: &mut Value, field: &str, scope: StatusScope) -> bool {
    let Some(object) = data.as_object_mut() else {
        return false;
    };
    let mut changed = false;
    if scope == StatusScope::Current
        && let Some(tools) = object.get_mut("tools").and_then(Value::as_array_mut)
    {
        changed |= drop_tool_field(tools, field);
    }
    if scope == StatusScope::History
        && let Some(history) = object.get_mut("history").and_then(Value::as_array_mut)
    {
        for entry in history.iter_mut() {
            if let Some(tools) = entry.get_mut("tools").and_then(Value::as_array_mut) {
                changed |= drop_tool_field(tools, field);
            }
        }
    }
    changed
}

/// Removes the oldest history entry, if any, and reports whether one was
/// dropped. The window is newest-first, so the last element is the oldest
/// (the baseline row when present).
fn drop_oldest_history_entry(data: &mut Value) -> bool {
    let Some(object) = data.as_object_mut() else {
        return false;
    };
    let Some(history) = object.get_mut("history").and_then(Value::as_array_mut) else {
        return false;
    };
    if history.len() < 2 {
        return false;
    }
    history.pop();
    true
}

fn status_history_len(data: &Value) -> usize {
    data.get("history")
        .and_then(Value::as_array)
        .map(|entries| entries.len())
        .unwrap_or(0)
}

/// Bounds a status report by serialized bytes so it fits the model content and
/// the durable result. It excerpts descriptions first, halves the excerpt until
/// the report fits, then drops descriptions, then artifact ids, then the oldest
/// history entries, and finally reports `truncated` plus what was shortened so
/// the model and the stored metadata agree with what they received.
fn bounded_status_payload(mut data: Value) -> Value {
    let mut truncated = trim_status_descriptions(&mut data, Some(STATUS_DESCRIPTION_CHARS));
    let mut limit = STATUS_DESCRIPTION_CHARS;
    while status_serialized_bytes(&data) > STATUS_SHRINK_TARGET && limit > 0 {
        limit /= 2;
        truncated |= trim_status_descriptions(&mut data, Some(limit));
    }
    if status_serialized_bytes(&data) > STATUS_SHRINK_TARGET {
        truncated |= trim_status_descriptions(&mut data, None);
    }
    if status_serialized_bytes(&data) > STATUS_SHRINK_TARGET
        && drop_status_field(&mut data, "artifact_id", StatusScope::History)
    {
        truncated = true;
    }
    if status_serialized_bytes(&data) > STATUS_SHRINK_TARGET
        && drop_status_field(&mut data, "artifact_id", StatusScope::Current)
    {
        truncated = true;
    }
    let mut history_dropped = 0usize;
    while status_serialized_bytes(&data) > STATUS_SHRINK_TARGET
        && drop_oldest_history_entry(&mut data)
    {
        history_dropped += 1;
        truncated = true;
    }
    let kept = status_history_len(&data);
    if truncated && let Some(object) = data.as_object_mut() {
        object.insert("truncated".to_string(), Value::Bool(true));
        if history_dropped > 0 {
            object.insert("history_entries_kept".to_string(), Value::from(kept as u64));
            object.insert(
                "history_entries_truncated".to_string(),
                Value::from(history_dropped as u64),
            );
        }
    }
    debug_assert!(
        status_serialized_bytes(&data) <= STATUS_BYTE_BUDGET,
        "bounded status must stay inside the byte budget"
    );
    data
}

/// Builds a plugin control tool result. The `content` string is what the agent
/// replays into the next provider request, so it carries the same JSON payload
/// as the durable result: a bare tool name hides the approval id, candidate id
/// and generation facts and leaves a live model unable to continue the
/// stage/approve/activate chain inside one run.
///
/// Both channels are bounded: content at [`MAX_DURABLE_TEXT_CHARS`] characters
/// and the structured result at the same bound in serialized bytes. Status
/// reports are bounded at the source ([`bounded_status_payload`]); anything
/// else that would not fit either bound is replaced wholesale by a small marker
/// carrying the top-level facts a model needs, with `truncated` set on the
/// result so persistence and metrics agree. A payload that already reports
/// itself truncated keeps that flag even when its text fits.
fn plugin_tool_result(data: Value) -> ToolResult {
    let payload_truncated = data.get("truncated") == Some(&Value::Bool(true));
    let canonical = serde_json::to_string(&data).unwrap_or_default();
    if canonical.chars().count() <= MAX_DURABLE_TEXT_CHARS
        && status_serialized_bytes(&data) <= MAX_DURABLE_TEXT_CHARS
    {
        let mut result = ToolResult::success(canonical, data);
        result.truncated = payload_truncated;
        return result;
    }
    let mut marker = json!({
        "truncated": true,
        "note": "tool payload exceeds the text bound; only the top-level facts are repeated",
    });
    if let Some(object) = data.as_object() {
        for key in [
            "deployment_space",
            "generation",
            "activation_id",
            "graph_id",
            "expected_generation",
            "target_generation",
            "approval_id",
        ] {
            if let Some(value) = object.get(key) {
                marker[key] = value.clone();
            }
        }
        if let Some(entries) = object.get("history").and_then(Value::as_array) {
            marker["history_entries"] = Value::from(entries.len() as u64);
        }
        if let Some(tools) = object.get("tools").and_then(Value::as_array) {
            marker["tools_count"] = Value::from(tools.len() as u64);
        }
    }
    let mut result = ToolResult::success(marker.to_string(), data);
    result.truncated = true;
    result
}

pub const DEFAULT_STAGE_TTL_MS: u64 = 15 * 60 * 1000;
const MAX_PENDING_PER_RUN: usize = 4;
const STATUS_HISTORY_LIMIT: u64 = 16;
const MAX_PREVIEW_BYTES: usize = 2048;
const MAX_SCAN_ENTRIES: usize = 1024;
const MAX_PACKAGE_FILES: usize = 32;
const MAX_PACKAGE_FILE_BYTES: u64 = 1_048_576;
const MAX_PACKAGE_TOTAL_BYTES: u64 = 4_194_304;

pub(crate) struct EvolutionFacts {
    run_id: String,
    session_id: String,
    workspace_root: PathBuf,
    deadline_ms: u64,
    cancellation: RunCancellation,
}

/// Server-bound fields parsed from one durable staged approval. Built only
/// after the run, session, kind and deployment checks pass; from that point
/// the caller owns releasing the staged reference on every exit.
struct ParsedPluginApproval {
    approval_id: String,
    /// Approval tool name, equal to the binding `kind` (`plugin_stage`,
    /// `plugin_disable` or `plugin_rollback`).
    kind: String,
    graph_id: String,
    artifact_id: String,
    package_id: String,
    version: String,
    tool_name: String,
    /// Removed extension tool name for a disable binding; empty otherwise.
    disabled_tool_name: String,
    /// Target graph the candidate was derived from (current graph for a
    /// disable, the historical graph itself for a rollback).
    source_graph_id: String,
    /// Canonical historical activation id for a rollback binding.
    rollback_from_activation_id: String,
    /// Historical generation a rollback binding targets; 0 is the
    /// built-in baseline. Unused for stage and disable bindings.
    rollback_from_generation: u64,
    expected_generation: u64,
    binding_expires: u64,
    deployment_space: String,
    receipt_key: String,
    fingerprint: String,
}

/// A validated publication ready to run inside the commit gate.
struct PreparedPluginPublish {
    graph_id: String,
    approval_id: String,
    expected_generation: u64,
    refs: Vec<crate::plugins::PackageArtifactRef>,
    receipt_key: String,
    fingerprint: String,
    receipt: Value,
}

enum PluginPublishPreparation {
    Receipt(Value),
    Prepared(Box<PreparedPluginPublish>),
}

fn plugin_approval_row(
    persistence: &crate::GatewayPersistence,
    approval_id: &str,
) -> Result<Vec<Value>, &'static str> {
    let current = persistence
        .approval_get(approval_id)
        .map_err(|_| "plugin_control_unavailable")?;
    let rows = current
        .get("rows")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    approval_row(&rows)
        .map(|row| row.to_vec())
        .ok_or("plugin_approval_not_found")
}

fn lock_ref<T>(mutex: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|error| error.into_inner())
}

fn lock_mut<T>(mutex: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|error| error.into_inner())
}

fn now_ms() -> u64 {
    crate::domain::timestamp()
}

fn row_text(row: &[Value], index: usize) -> Option<&str> {
    row.get(index).and_then(Value::as_str)
}

fn row_int(row: &[Value], index: usize) -> Option<i64> {
    row.get(index).and_then(Value::as_i64)
}

fn approval_row(rows: &[Value]) -> Option<&[Value]> {
    rows.first().and_then(Value::as_array).map(Vec::as_slice)
}

fn exact_keys(arguments: &Value, expected: &[&str]) -> bool {
    let Some(object) = arguments.as_object() else {
        return false;
    };
    object.len() == expected.len() && expected.iter().all(|key| object.contains_key(*key))
}

fn bounded_text(value: &Value, max: usize) -> Option<String> {
    let text = value.as_str()?;
    if text.is_empty()
        || text.len() > max
        || text
            .chars()
            .any(|ch| ch.is_control() || ch == '/' || ch == '\\')
    {
        return None;
    }
    Some(text.to_string())
}

fn plain_id(value: &str, max: usize) -> bool {
    !value.is_empty()
        && value.len() <= max
        && !value.contains('/')
        && !value.contains('\\')
        && !value.contains("..")
        && value.chars().all(|ch| !ch.is_control())
}

fn json_escape(value: &str) -> String {
    serde_json::to_string(value).unwrap_or_else(|_| "\"\"".to_string())
}

/// Reads one top-level `key: value` manifest field without a YAML parser; the
/// authoritative parse remains `PackageStore::install`.
fn manifest_field(text: &str, key: &str) -> Option<String> {
    for line in text.lines() {
        let Some(rest) = line.trim().strip_prefix(key) else {
            continue;
        };
        let Some(rest) = rest.strip_prefix(':') else {
            continue;
        };
        let value = rest.trim().trim_matches('"').trim_matches('\'');
        if !value.is_empty() {
            return Some(value.to_string());
        }
    }
    None
}

/// Bounded, symlink-free scan for the single workspace package directory whose
/// manifest matches the canonical package identity. Read-only.
fn find_workspace_package(
    root: &Path,
    package_id: &str,
    version: &str,
) -> Result<(PathBuf, String), &'static str> {
    let root_meta = std::fs::symlink_metadata(root).map_err(|_| "plugin_source_rejected")?;
    if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
        return Err("plugin_source_rejected");
    }
    let mut matches: Vec<PathBuf> = Vec::new();
    let mut stack: Vec<(PathBuf, usize)> = vec![(root.to_path_buf(), 0)];
    let mut visited: usize = 0;
    while let Some((dir, depth)) = stack.pop() {
        visited += 1;
        if visited > MAX_SCAN_ENTRIES {
            return Err("plugin_source_rejected");
        }
        let manifest = dir.join("manifest.yaml");
        if let Ok(meta) = std::fs::symlink_metadata(&manifest)
            && !meta.file_type().is_symlink()
            && meta.is_file()
            && meta.len() <= 65_536
            && let Ok(text) = std::fs::read_to_string(&manifest)
            && manifest_field(&text, "id").as_deref() == Some(package_id)
            && manifest_field(&text, "version").as_deref() == Some(version)
        {
            matches.push(dir.clone());
        }
        if depth >= 3 {
            continue;
        }
        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(_) => continue,
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_dir() {
                continue;
            }
            let name = entry.file_name();
            if name.to_string_lossy().starts_with('.') {
                continue;
            }
            stack.push((path, depth + 1));
        }
    }
    if matches.is_empty() {
        return Err("plugin_package_not_found");
    }
    if matches.len() > 1 {
        return Err("plugin_package_ambiguous");
    }
    let dir = matches.pop().expect("one match");
    let rel = dir
        .strip_prefix(root)
        .map(|rel| {
            rel.components()
                .map(|component| component.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/")
        })
        .unwrap_or_default();
    Ok((dir, rel))
}

/// Bounded read of one package directory for the post-approval tamper check.
fn read_package_dir(dir: &Path) -> Result<BTreeMap<String, Vec<u8>>, &'static str> {
    let meta = std::fs::symlink_metadata(dir).map_err(|_| "plugin_source_rejected")?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err("plugin_source_rejected");
    }
    let mut files = BTreeMap::new();
    let mut total: u64 = 0;
    for entry in std::fs::read_dir(dir).map_err(|_| "plugin_source_rejected")? {
        let entry = entry.map_err(|_| "plugin_source_rejected")?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.is_empty() || name.contains('/') || name.contains('\\') || name.starts_with('.') {
            return Err("plugin_source_rejected");
        }
        let path = entry.path();
        let meta = std::fs::symlink_metadata(&path).map_err(|_| "plugin_source_rejected")?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err("plugin_source_rejected");
        }
        if meta.len() > MAX_PACKAGE_FILE_BYTES {
            return Err("plugin_source_rejected");
        }
        total += meta.len();
        if total > MAX_PACKAGE_TOTAL_BYTES || files.len() >= MAX_PACKAGE_FILES {
            return Err("plugin_source_rejected");
        }
        let bytes = std::fs::read(&path).map_err(|_| "plugin_source_rejected")?;
        files.insert(name, bytes);
    }
    Ok(files)
}

pub(crate) fn truncate_preview(text: String) -> String {
    if text.len() <= MAX_PREVIEW_BYTES {
        return text;
    }
    let mut end = MAX_PREVIEW_BYTES;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_string()
}

/// Bounded plain text field of a durable staged binding. The exact
/// per-field equality checks in the rebuilt-preview validation below are
/// what reject a tampered binding; this only bounds the shape first.
fn preview_plain(value: &Value, max: usize) -> Option<String> {
    let text = value.as_str()?;
    if text.is_empty() || text.len() > max || text.chars().any(|ch| ch.is_control()) {
        return None;
    }
    Some(text.to_string())
}

fn preview_diff_names(document: &Value, key: &str) -> Option<Vec<String>> {
    let items = document.get("schema_diff")?.get(key)?.as_array()?;
    if items.len() > 128 {
        return None;
    }
    items.iter().map(|item| preview_plain(item, 512)).collect()
}

/// Extensions bound in one lock; non-extension selections have none.
fn extensions_of(lock: &crate::plugins::GraphLock) -> Vec<crate::plugins::LockedExtension> {
    match &lock.harness_selection {
        HarnessSelection::ToolExtensions { extensions, .. } => extensions.clone(),
        _ => Vec::new(),
    }
}

/// Schema diff between two extension sets, by tool name. `removed` is
/// sorted and deduplicated; `added` and `changed` follow candidate order.
fn extension_diff(
    previous: &[crate::plugins::LockedExtension],
    candidate: &[crate::plugins::LockedExtension],
) -> (Vec<String>, Vec<String>, Vec<String>) {
    let mut added_tools = Vec::new();
    let mut changed_tools = Vec::new();
    for extension in candidate {
        match previous.iter().find(|item| item.name == extension.name) {
            None => added_tools.push(extension.name.clone()),
            Some(item) => {
                let candidate_parameters =
                    serde_json::to_string(&extension.parameters.value()).unwrap_or_default();
                let previous_parameters =
                    serde_json::to_string(&item.parameters.value()).unwrap_or_default();
                if item.description != extension.description
                    || previous_parameters != candidate_parameters
                {
                    changed_tools.push(extension.name.clone());
                }
            }
        }
    }
    let mut removed_tools: Vec<String> = previous
        .iter()
        .map(|item| item.name.clone())
        .filter(|name| !candidate.iter().any(|item| &item.name == name))
        .collect();
    removed_tools.sort();
    removed_tools.dedup();
    (added_tools, removed_tools, changed_tools)
}

fn sorted_refs(
    refs: &[crate::plugins::PackageArtifactRef],
) -> Vec<crate::plugins::PackageArtifactRef> {
    let mut sorted = refs.to_vec();
    sorted.sort_by(|left, right| {
        left.package_id
            .cmp(&right.package_id)
            .then_with(|| left.version.cmp(&right.version))
            .then_with(|| left.kind.cmp(&right.kind))
            .then_with(|| left.artifact_id.cmp(&right.artifact_id))
    });
    sorted
}

fn extension_tools_json(lock: &crate::plugins::GraphLock) -> Vec<Value> {
    extensions_of(lock)
        .iter()
        .map(|extension| {
            let version = lock
                .packages
                .iter()
                .find(|package| package.id == extension.package_id)
                .map(|package| package.version.clone())
                .unwrap_or_default();
            json!({
                "name": extension.name,
                "package_id": extension.package_id,
                "version": version,
                "artifact_id": extension.artifact_id,
                "description": extension.description,
            })
        })
        .collect()
}

fn refs_json(refs: &[crate::plugins::PackageArtifactRef]) -> Vec<Value> {
    refs.iter()
        .map(|item| {
            json!({
                "package_id": item.package_id,
                "version": item.version,
                "kind": item.kind,
                "artifact_id": item.artifact_id,
            })
        })
        .collect()
}

/// One exact preview text shared by staging and by rebuilt-preview
/// reconstruction, so both paths present byte-identical previews.
#[allow(clippy::too_many_arguments)]
fn plugin_preview_text(
    kind: &str,
    package_id: &str,
    version: &str,
    tool_name: &str,
    artifact_id: &str,
    graph_id: &str,
    added_tools: &[String],
    removed_tools: &[String],
    changed_tools: &[String],
    target_generation: u64,
    expires_at_ms: u64,
    rollback_from: Option<&str>,
) -> String {
    if let Some(rollback_from) = rollback_from {
        return truncate_preview(format!(
            "Publish plugin candidate: tool {kind} rollback_from {rollback_from} graph {graph_id} changes added={} removed={} changed={} target generation {target_generation} expires {expires_at_ms}",
            added_tools.join(","),
            removed_tools.join(","),
            changed_tools.join(","),
        ));
    }
    truncate_preview(format!(
        "Publish plugin candidate: tool {kind} package {package_id} version {version} tool {tool_name} artifact {artifact_id} graph {graph_id} changes added={} removed={} changed={} target generation {target_generation} expires {expires_at_ms}",
        added_tools.join(","),
        removed_tools.join(","),
        changed_tools.join(","),
    ))
}

impl AgentService {
    /// Installs the opt-in plugin evolution tools into the service registry.
    /// Only the immutable bundled coding harness receives them, exactly like
    /// ACP delegation; call during Gateway startup, before runs are admitted.
    pub fn install_plugin_evolution(&self) -> Result<(), String> {
        if !self.plugin_control_configured() {
            return Err("plugin evolution requires a bound plugin control".to_string());
        }
        if self.inner.persistence.is_none() {
            return Err("plugin evolution requires the durable gateway store".to_string());
        }
        {
            let mut installed = lock_mut(&self.inner.plugin_evolution);
            if *installed {
                return Err("plugin evolution is already installed".to_string());
            }
            *installed = true;
        }
        if self.plugin_evolution_bundled_entry() {
            let mut registry = self.inner.tool_registry.write();
            let mut descriptors = registry.descriptors().to_vec();
            for descriptor in [
                crate::tool_schema::plugin_stage_descriptor(),
                crate::tool_schema::plugin_activate_descriptor(),
                crate::tool_schema::plugin_status_descriptor(),
                crate::tool_schema::plugin_disable_descriptor(),
                crate::tool_schema::plugin_rollback_descriptor(),
            ] {
                if !descriptors
                    .iter()
                    .any(|existing| existing.name == descriptor.name)
                {
                    descriptors.push(descriptor);
                }
            }
            *registry = crate::registry::ToolRegistry::from_descriptors(descriptors)
                .map_err(|error| error.to_string())?;
        }
        Ok(())
    }

    /// Host configuration for the staged candidate lifetime. The model
    /// cannot influence it; the approval expiry is sealed at stage time.
    pub fn set_plugin_stage_ttl_ms(&self, ttl_ms: u64) {
        *lock_mut(&self.inner.plugin_stage_ttl_ms) = ttl_ms.max(1);
    }

    pub fn plugin_evolution_installed(&self) -> bool {
        *lock_ref(&self.inner.plugin_evolution)
    }

    fn plugin_evolution_bundled_entry(&self) -> bool {
        use super::AgentEntry;
        matches!(
            self.inner.agent_entry.lock().expect("agent entry lock").as_ref(),
            Some(AgentEntry::Bundled(key)) if key == "rss/agent/main.rss"
        )
    }

    pub(crate) fn plugin_evolution_tool_for_run(
        &self,
        run_id: &str,
    ) -> Option<Arc<PluginEvolutionInvoke>> {
        if !self.plugin_evolution_installed() || !self.plugin_evolution_bundled_entry() {
            return None;
        }
        if !self.plugin_control_configured() {
            return None;
        }
        let registry = self
            .inner
            .context_registries
            .lock()
            .expect("context registries lock")
            .get(run_id)?
            .clone();
        for descriptor in [
            crate::tool_schema::plugin_stage_descriptor(),
            crate::tool_schema::plugin_activate_descriptor(),
            crate::tool_schema::plugin_status_descriptor(),
            crate::tool_schema::plugin_disable_descriptor(),
            crate::tool_schema::plugin_rollback_descriptor(),
        ] {
            if registry.descriptor(&descriptor.name) != Some(&descriptor) {
                return None;
            }
        }
        let context = self
            .inner
            .contexts
            .lock()
            .expect("contexts lock")
            .get(run_id)?
            .clone();
        if context.parent_run_id.is_some() || context.session_id.is_empty() {
            return None;
        }
        let handle = self.handle(run_id)?;
        let workspace_root = handle
            .workspace_authority
            .as_ref()
            .map(|authority| PathBuf::from(authority.canonical_path().to_string()))
            .or_else(|| handle.legacy_workspace_root.clone())
            .or_else(|| {
                context
                    .limits
                    .get("workspace_root")
                    .and_then(Value::as_str)
                    .filter(|path| !path.is_empty())
                    .map(PathBuf::from)
            })
            .unwrap_or_default();
        let deadline_ms = context
            .metadata
            .get("deadline_at_ms")
            .and_then(|value| {
                value
                    .as_u64()
                    .or_else(|| value.as_i64().map(|v| v.max(0) as u64))
            })
            .unwrap_or(0);
        let facts = EvolutionFacts {
            run_id: run_id.to_string(),
            session_id: context.session_id.clone(),
            workspace_root,
            deadline_ms,
            cancellation: handle.cancel.clone(),
        };
        let service = self.clone();
        Some(Arc::new(move |tool_name, call_id, arguments| {
            service.invoke_plugin_evolution(&facts, tool_name, call_id, arguments)
        }))
    }

    /// Test failpoint: the next successful `plugin.activate` transaction
    /// commits but its acknowledgement is dropped, so publication recovers
    /// the durable receipt by request key instead of a fresh activation.
    pub fn inject_plugin_activate_ack_loss(&self) {
        if let Some(persistence) = self.persistence_handle() {
            persistence.inject_plugin_activate_ack_loss();
        }
    }

    /// Test-visible readback of the durable staged binding for one approval.
    pub fn staged_plugin_binding(&self, approval_id: &str) -> Option<Value> {
        let persistence = self.persistence_handle()?;
        let current = persistence.approval_get(approval_id).ok()?;
        let rows = current.get("rows")?.as_array()?;
        let row = approval_row(rows)?;
        let encoded = row_text(row, 5)?;
        serde_json::from_str(encoded).ok()
    }

    /// Stage-only entry point kept for the approval listing and resolution
    /// call sites; it delegates to the generalized rebuilt-preview
    /// validation below.
    pub(crate) fn validated_rebuilt_plugin_stage_preview(
        &self,
        row: &[Value],
        now_ms: i64,
    ) -> Option<String> {
        self.validated_rebuilt_plugin_preview(row, now_ms)
    }

    /// Rebuilds a staged-candidate preview after the in-memory preview was
    /// lost, revalidating the durable binding at publish strength before
    /// anything is presentable. Every fact the publish path checks is
    /// required here and compared item by item: row and binding identity,
    /// deployment space, expected and target generations, binding expiry,
    /// candidate and graph identity, the executable graph lock
    /// (revocation, stored lock and stored package refs), the bound
    /// artifact refs, the exact staged retention, plus the kind-specific
    /// facts (stage: installed artifact and workspace bytes; disable: the
    /// source graph still binds the removed extension and the candidate is
    /// exactly the remaining set; rollback: the committed history row
    /// still names the target graph and live state stays compatible),
    /// `ensure_current` production preparation, and recomputed schema and
    /// permission diffs against the current activation. Any missing or
    /// mismatched fact returns `None`; nothing is inferred, defaulted or
    /// fallen back to.
    pub(crate) fn validated_rebuilt_plugin_preview(
        &self,
        row: &[Value],
        now_ms: i64,
    ) -> Option<String> {
        if now_ms < 0 {
            return None;
        }
        let now = now_ms as u64;
        let kind = row_text(row, 4)?;
        if ![PLUGIN_STAGE_TOOL, PLUGIN_DISABLE_TOOL, PLUGIN_ROLLBACK_TOOL].contains(&kind) {
            return None;
        }
        if row_text(row, 6) != Some("execute")
            || row_text(row, 7) != Some("pending")
            || row_int(row, 9) != Some(1)
        {
            return None;
        }
        let approval_id = row_text(row, 0)?;
        let run_id = row_text(row, 1)?;
        let session_id = row_text(row, 2)?;
        let tool_call_id = row_text(row, 3)?;
        if approval_id.is_empty()
            || approval_id.len() > 512
            || run_id.is_empty()
            || run_id.len() > 128
            || session_id.is_empty()
            || session_id.len() > 256
            || tool_call_id.is_empty()
            || tool_call_id.len() > 256
            || approval_id != format!("plugin-approval:{run_id}:{tool_call_id}")
        {
            return None;
        }
        let expires_at_ms = u64::try_from(row_int(row, 11)?).ok()?;
        if expires_at_ms == 0 || expires_at_ms <= now {
            return None;
        }
        let encoded = row_text(row, 5)?;
        let document: Value = serde_json::from_str(encoded).ok()?;
        if document.get("binding_version").and_then(Value::as_u64) != Some(1)
            || document.get("kind").and_then(Value::as_str) != Some(kind)
            || document.get("approval_id").and_then(Value::as_str) != Some(approval_id)
            || document.get("run_id").and_then(Value::as_str) != Some(run_id)
            || document.get("session_id").and_then(Value::as_str) != Some(session_id)
        {
            return None;
        }
        let graph_id = preview_plain(document.get("graph_id")?, 512)?;
        let candidate_id = preview_plain(document.get("candidate_id")?, 512)?;
        if candidate_id != graph_id {
            return None;
        }
        let plain_or_empty = |value: Option<&Value>, max: usize| -> Option<String> {
            match value {
                None => Some(String::new()),
                Some(item) if item.as_str() == Some("") => Some(String::new()),
                Some(item) => preview_plain(item, max),
            }
        };
        let (package_id, version, tool_name, artifact_id) = if kind == PLUGIN_ROLLBACK_TOOL {
            (
                plain_or_empty(document.get("package_id"), 128)?,
                plain_or_empty(document.get("version"), 32)?,
                plain_or_empty(document.get("tool_name"), 128)?,
                plain_or_empty(document.get("artifact_id"), 512)?,
            )
        } else {
            (
                preview_plain(document.get("package_id")?, 128)?,
                preview_plain(document.get("version")?, 32)?,
                preview_plain(document.get("tool_name")?, 128)?,
                preview_plain(document.get("artifact_id")?, 512)?,
            )
        };
        if kind != PLUGIN_ROLLBACK_TOOL && (!plain_id(&package_id, 128) || !plain_id(&version, 32))
        {
            return None;
        }
        let binding = self.host_binding().ok()?;
        let deployment_space = preview_plain(document.get("deployment_space")?, 128)?;
        if deployment_space != binding.deployment_space() {
            return None;
        }
        let expected_generation = document.get("expected_generation")?.as_u64()?;
        let target_generation = document.get("target_generation")?.as_u64()?;
        if expected_generation.checked_add(1) != Some(target_generation) {
            return None;
        }
        let binding_expires = document.get("expires_at_ms")?.as_u64()?;
        if binding_expires != expires_at_ms || binding_expires <= now {
            return None;
        }
        let bound_refs = document
            .get("packages")?
            .as_array()?
            .iter()
            .map(|item| {
                Some(crate::plugins::PackageArtifactRef {
                    package_id: preview_plain(item.get("package_id")?, 128)?,
                    version: preview_plain(item.get("version")?, 32)?,
                    kind: preview_plain(item.get("kind")?, 128)?,
                    artifact_id: preview_plain(item.get("artifact_id")?, 512)?,
                })
            })
            .collect::<Option<Vec<_>>>()?;
        if bound_refs.is_empty() {
            return None;
        }
        let doc_added_tools = preview_diff_names(&document, "added_tools")?;
        let doc_removed_tools = preview_diff_names(&document, "removed_tools")?;
        let doc_changed_tools = preview_diff_names(&document, "changed_tools")?;
        let doc_permission_diff = document.get("permission_diff")?;
        let persistence = self.inner.persistence.as_ref()?;
        let control = PluginControlStore::new(persistence);
        self.sync_published_package_policy();
        let current = control.activation().ok()?;
        if !current.graph_id.is_empty() && current.deployment_space != deployment_space {
            return None;
        }
        if current.generation != expected_generation {
            return None;
        }
        let lock = self.executable_lock(&graph_id).ok()?;
        let refs = super::plugin_admin::artifact_refs(&lock);
        if bound_refs != refs {
            return None;
        }
        let retention = GraphRetention {
            graph_id: graph_id.clone(),
            owner_kind: "run".to_string(),
            owner_id: approval_id.to_string(),
            ref_id: approval_id.to_string(),
        };
        if !control.retained(&graph_id).ok()?.contains(&retention) {
            return None;
        }
        let embedding_id = crate::runtime::native_tools::EMBEDDING_PACKAGE_ID;
        let rollback_from = if kind == PLUGIN_ROLLBACK_TOOL {
            let generation = document.get("rollback_from_generation")?.as_u64()?;
            let activation_id = format!("{deployment_space}.{generation}");
            if document
                .get("rollback_from_activation_id")
                .and_then(Value::as_str)
                != Some(activation_id.as_str())
                || document.get("source_graph_id").and_then(Value::as_str)
                    != Some(graph_id.as_str())
            {
                return None;
            }
            if generation == 0 {
                match &lock.harness_selection {
                    HarnessSelection::ToolOnly { tool_package } if tool_package == embedding_id => {
                    }
                    _ => return None,
                }
                if refs.len() != 1 || refs[0].package_id != embedding_id {
                    return None;
                }
            } else {
                let entry = control
                    .activation_history_entry_for_space(generation, &deployment_space)
                    .ok()??;
                if entry.graph_id != graph_id {
                    return None;
                }
            }
            if self
                .require_rollback_state_compatible(&lock, persistence)
                .is_err()
            {
                return None;
            }
            self.ensure_current(&lock).ok()?;
            Some(activation_id)
        } else if kind == PLUGIN_DISABLE_TOOL {
            let source_graph_id = preview_plain(document.get("source_graph_id")?, 512)?;
            let disabled_tool_name = preview_plain(document.get("disabled_tool_name")?, 128)?;
            if current.graph_id != source_graph_id || disabled_tool_name != tool_name {
                return None;
            }
            let current_lock = control.load_lock(&source_graph_id).ok()?.lock;
            if current_lock.graph_id != source_graph_id {
                return None;
            }
            let current_extensions = extensions_of(&current_lock);
            let target = current_extensions
                .iter()
                .find(|item| item.name == disabled_tool_name)?;
            if target.package_id != package_id || target.artifact_id != artifact_id {
                return None;
            }
            let target_package = current_lock
                .packages
                .iter()
                .find(|package| package.id == target.package_id)?;
            if target_package.version != version {
                return None;
            }
            let ref_of =
                |package: &crate::plugins::LockedPackage| crate::plugins::PackageArtifactRef {
                    package_id: package.id.clone(),
                    version: package.version.clone(),
                    kind: package.kind.clone(),
                    artifact_id: package.artifact_id.clone(),
                };
            let mut expected_refs = Vec::new();
            let embedding_package = current_lock
                .packages
                .iter()
                .find(|package| package.id == embedding_id)?;
            expected_refs.push(ref_of(embedding_package));
            for extension in current_extensions
                .iter()
                .filter(|item| item.name != disabled_tool_name)
            {
                let package = current_lock
                    .packages
                    .iter()
                    .find(|package| package.id == extension.package_id)?;
                expected_refs.push(ref_of(package));
            }
            if sorted_refs(&expected_refs) != sorted_refs(&refs) {
                return None;
            }
            let remaining_names: Vec<String> = current_extensions
                .iter()
                .filter(|item| item.name != disabled_tool_name)
                .map(|item| item.name.clone())
                .collect();
            let candidate_names: Vec<String> = extensions_of(&lock)
                .iter()
                .map(|item| item.name.clone())
                .collect();
            if candidate_names != remaining_names {
                return None;
            }
            self.ensure_current(&lock).ok()?;
            None
        } else {
            let workspace_root = document.get("workspace_root")?.as_str()?;
            if workspace_root.is_empty()
                || workspace_root.chars().any(|ch| ch.is_control())
                || !Path::new(workspace_root).is_absolute()
            {
                return None;
            }
            let package_dir_rel = document.get("package_dir_rel")?.as_str()?;
            let rel_path = Path::new(package_dir_rel);
            if !rel_path.is_relative()
                || rel_path
                    .components()
                    .any(|component| !matches!(component, Component::Normal(_)))
            {
                return None;
            }
            if !refs.iter().any(|item| {
                item.package_id == package_id
                    && item.version == version
                    && item.artifact_id == artifact_id
            }) {
                return None;
            }
            let extension = match &lock.harness_selection {
                HarnessSelection::ToolExtensions { extensions, .. } => extensions
                    .iter()
                    .find(|item| item.package_id == package_id)?
                    .clone(),
                _ => return None,
            };
            if extension.name != tool_name || extension.artifact_id != artifact_id {
                return None;
            }
            let store = self.tool_store()?;
            let installed = store.read_installed(&artifact_id).ok()?;
            if installed.manifest.id != package_id || installed.manifest.version != version {
                return None;
            }
            let package_dir = Path::new(workspace_root).join(package_dir_rel);
            let mut current_files = read_package_dir(&package_dir).ok()?;
            let manifest_bytes = current_files.remove("manifest.yaml")?;
            current_files.remove("signature.ed25519");
            let manifest_text = String::from_utf8(manifest_bytes).ok()?;
            if current_files != installed.sources
                || manifest_field(&manifest_text, "id").as_deref()
                    != Some(installed.manifest.id.as_str())
                || manifest_field(&manifest_text, "version").as_deref()
                    != Some(installed.manifest.version.as_str())
                || manifest_field(&manifest_text, "path").as_deref()
                    != Some(installed.manifest.entry.path.as_str())
            {
                return None;
            }
            self.ensure_current(&lock).ok()?;
            None
        };
        let previous_extensions = if current.graph_id.is_empty() {
            Vec::new()
        } else {
            extensions_of(&control.load_lock(&current.graph_id).ok()?.lock)
        };
        let (added_tools, removed_tools, changed_tools) =
            extension_diff(&previous_extensions, &extensions_of(&lock));
        if added_tools != doc_added_tools
            || removed_tools != doc_removed_tools
            || changed_tools != doc_changed_tools
        {
            return None;
        }
        if current.graph_id.is_empty() {
            if !doc_permission_diff.is_null() {
                return None;
            }
        } else {
            let diff = control.permission_diff(&current.graph_id, &graph_id).ok()?;
            let object = doc_permission_diff.as_object()?;
            if object.len() != 5
                || object.get("requires_reapproval").and_then(Value::as_bool)
                    != Some(diff.requires_reapproval)
                || object.get("change_count").and_then(Value::as_u64)
                    != Some(diff.changes.len() as u64)
                || object.get("edges_changed").and_then(Value::as_bool)
                    != Some(diff.metadata.edges_changed)
                || object.get("entries_changed").and_then(Value::as_bool)
                    != Some(diff.metadata.entries_changed)
                || object.get("host_contract_changed").and_then(Value::as_bool)
                    != Some(diff.metadata.host_contract_changed)
            {
                return None;
            }
        }
        let text = plugin_preview_text(
            kind,
            &package_id,
            &version,
            &tool_name,
            &artifact_id,
            &graph_id,
            &added_tools,
            &removed_tools,
            &changed_tools,
            target_generation,
            expires_at_ms,
            rollback_from.as_deref(),
        );
        if text.trim().is_empty() || text.len() > super::MAX_APPROVAL_PREVIEW_BYTES {
            return None;
        }
        Some(text)
    }

    fn invoke_plugin_evolution(
        &self,
        facts: &EvolutionFacts,
        tool_name: &str,
        call_id: &str,
        arguments: &Value,
    ) -> Value {
        if tool_name == PLUGIN_ACTIVATE_TOOL {
            return self.invoke_plugin_activate(facts, call_id, arguments);
        }
        if tool_name == PLUGIN_DISABLE_TOOL || tool_name == PLUGIN_ROLLBACK_TOOL {
            let staged = if tool_name == PLUGIN_DISABLE_TOOL {
                self.stage_plugin_disable_candidate(facts, call_id, arguments)
            } else {
                self.stage_plugin_rollback_candidate(facts, call_id, arguments)
            };
            return match staged {
                Ok(data) => {
                    let approval_id = data["approval_id"].as_str().unwrap_or_default();
                    let result_tool = if tool_name == PLUGIN_DISABLE_TOOL {
                        PLUGIN_DISABLE_TOOL
                    } else {
                        PLUGIN_ROLLBACK_TOOL
                    };
                    let publish_arguments = json!({"approval_id": approval_id});
                    self.invoke_plugin_publish(facts, result_tool, call_id, &publish_arguments)
                }
                Err(code) => {
                    self.finish_plugin_evolution_tool(facts, tool_name, call_id, Err(code))
                }
            };
        }
        let outcome = if tool_name == PLUGIN_STAGE_TOOL {
            self.stage_plugin_candidate(facts, call_id, arguments)
        } else if tool_name == PLUGIN_STATUS_TOOL {
            self.plugin_status(facts, arguments)
        } else {
            Err("plugin_evolution_unavailable")
        };
        self.finish_plugin_evolution_tool(facts, tool_name, call_id, outcome)
    }

    /// Commits one plugin-evolution tool outcome through the ordinary tool
    /// result path and returns the pinned invocation outcome.
    fn finish_plugin_evolution_tool(
        &self,
        facts: &EvolutionFacts,
        tool_name: &str,
        call_id: &str,
        outcome: Result<Value, &'static str>,
    ) -> Value {
        let (result, code) = match outcome {
            Ok(data) => (plugin_tool_result(data), ""),
            Err(code) => (
                ToolResult::failure_with(code, code, tool_name, json!({}), false),
                code,
            ),
        };
        let canonical = serde_json::to_string(&result).unwrap_or_default();
        let ok = result.ok;
        let invoked = pinned_outcome(ok, tool_name, "", code, code, &canonical);
        if canonical.is_empty()
            || self
                .handle(&facts.run_id)
                .is_some_and(|handle| handle.cancel.requested().is_some())
        {
            return invoked;
        }
        let event = if ok { "tool.completed" } else { "tool.failed" };
        let mut public = json!({
            "tool_call_id": call_id,
            "name": tool_name,
            "ok": ok,
            "truncated": result.truncated,
        });
        if !ok {
            public["error_code"] = json!(code);
        }
        if self
            .commit_tool_step(&facts.run_id, event, public, Some(&result))
            .is_err()
        {
            return pinned_outcome(
                false,
                "",
                "",
                "event_persist_failed",
                "plugin evolution observation could not be published",
                "",
            );
        }
        invoked
    }

    /// Publication with one linearization point: preparation validates the
    /// durable approval and freezes the candidate outside the gate; then a
    /// single continuous `commit_gate` hold reads the settled cancellation
    /// reason, runs the activation transaction with its request-keyed
    /// receipt, releases the staged reference, and commits the tool result
    /// through the already-held gate. Stop, disconnect and halt winners
    /// take the same gate to record their reason, so they land either
    /// before the settled read (zero writes) or after the durable tool
    /// result (the committed call stays successful) — never between the
    /// activation and its result.
    fn invoke_plugin_activate(
        &self,
        facts: &EvolutionFacts,
        call_id: &str,
        arguments: &Value,
    ) -> Value {
        self.invoke_plugin_publish(facts, PLUGIN_ACTIVATE_TOOL, call_id, arguments)
    }

    fn invoke_plugin_publish(
        &self,
        facts: &EvolutionFacts,
        result_tool: &'static str,
        call_id: &str,
        arguments: &Value,
    ) -> Value {
        let preparation = self.prepare_plugin_publish(facts, arguments);
        let prepared = match preparation {
            Ok(PluginPublishPreparation::Receipt(data)) => {
                return self.finish_plugin_evolution_tool(facts, result_tool, call_id, Ok(data));
            }
            Ok(PluginPublishPreparation::Prepared(prepared)) => prepared,
            Err(code) => {
                return self.finish_plugin_evolution_tool(facts, result_tool, call_id, Err(code));
            }
        };
        #[cfg(any(test, feature = "workspace-io-fault"))]
        self.fire_commit_prepublish_observer_for_test();
        let gate = self.inner.commit_gate.lock();
        if facts.cancellation.settled_reason().is_some() {
            drop(gate);
            self.release_staged_ref(&prepared.graph_id, &prepared.approval_id);
            return self.finish_plugin_evolution_tool(
                facts,
                result_tool,
                call_id,
                Err("cancelled"),
            );
        }
        let activated = self.activate_prepared_publish(&prepared);
        match activated {
            Ok(data) => {
                self.release_staged_ref(&prepared.graph_id, &prepared.approval_id);
                let result = plugin_tool_result(data);
                let canonical = serde_json::to_string(&result).unwrap_or_default();
                let public = json!({
                    "tool_call_id": call_id,
                    "name": result_tool,
                    "ok": true,
                    "truncated": result.truncated,
                });
                if canonical.is_empty()
                    || self
                        .commit_tool_step_with_gate_held(
                            &facts.run_id,
                            "tool.completed",
                            public,
                            Some(&result),
                        )
                        .is_err()
                {
                    drop(gate);
                    return pinned_outcome(
                        false,
                        "",
                        "",
                        "event_persist_failed",
                        "plugin evolution observation could not be published",
                        "",
                    );
                }
                drop(gate);
                pinned_outcome(true, result_tool, "", "", "", &canonical)
            }
            Err(code) => {
                drop(gate);
                self.release_staged_ref(&prepared.graph_id, &prepared.approval_id);
                self.finish_plugin_evolution_tool(facts, result_tool, call_id, Err(code))
            }
        }
    }

    /// Runs the activation transaction for a prepared publication and
    /// verifies the durable receipt by request key. The caller holds
    /// `commit_gate`; a lost acknowledgement is recovered only by reading
    /// that receipt row, never inferred from the activation pointer.
    fn activate_prepared_publish(
        &self,
        prepared: &PreparedPluginPublish,
    ) -> Result<Value, &'static str> {
        let persistence = self
            .inner
            .persistence
            .as_ref()
            .ok_or("plugin_control_unconfigured")?;
        let control = PluginControlStore::new(persistence);
        let generation = prepared.expected_generation + 1;
        let receipt_space = prepared
            .receipt
            .get("deployment_space")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        if receipt_space.is_empty() {
            return Err("plugin_deployment_space_mismatch");
        }
        let activation = control.activate_with_receipt_for_space(
            &prepared.graph_id,
            prepared.expected_generation,
            &prepared.refs,
            &prepared.receipt_key,
            &prepared.fingerprint,
            &prepared.approval_id,
            &prepared.receipt,
            &receipt_space,
        );
        match activation {
            Ok(pointer) => {
                if pointer.graph_id != prepared.graph_id || pointer.generation != generation {
                    return Err("plugin_control_unavailable");
                }
            }
            Err(error) => {
                if (error.code == "plugin_activation_conflict"
                    || error.code == "plugin_control_unavailable")
                    && let Ok(Some(existing)) = control.publish_receipt(&prepared.receipt_key)
                {
                    if existing.fingerprint == prepared.fingerprint
                        && existing.approval_id == prepared.approval_id
                    {
                        let mut data = existing.receipt.clone();
                        if let Some(object) = data.as_object_mut() {
                            object.insert("idempotent".to_string(), json!(true));
                        }
                        return Ok(data);
                    }
                    return Err("plugin_publish_receipt_conflict");
                }
                return Err(super::plugin_admin::map_control(error));
            }
        }
        match control.publish_receipt(&prepared.receipt_key) {
            Ok(Some(existing))
                if existing.fingerprint == prepared.fingerprint
                    && existing.approval_id == prepared.approval_id =>
            {
                Ok(prepared.receipt.clone())
            }
            _ => Err("plugin_publish_receipt_unavailable"),
        }
    }

    /// Reviewer topology gate shared by every staging kind. A topology
    /// with no manual approval path (Guardian-only, or no sealed reviewer)
    /// refuses before any capture, retention or approval row exists;
    /// staging first would strand the candidate in a wait nobody can
    /// resolve.
    fn plugin_reviewer_scope(&self, facts: &EvolutionFacts) -> Result<&'static str, &'static str> {
        match self.sealed_reviewer(&facts.run_id).as_deref() {
            Some("user") => Ok("single_call"),
            Some("auto") => Ok("human_pending"),
            _ => Err("plugin_human_review_required"),
        }
    }

    fn plugin_candidate_expiry(&self, facts: &EvolutionFacts) -> Result<u64, &'static str> {
        let now = now_ms();
        let mut expires_at_ms = now.saturating_add(*lock_ref(&self.inner.plugin_stage_ttl_ms));
        if facts.deadline_ms > now && facts.deadline_ms < expires_at_ms {
            expires_at_ms = facts.deadline_ms;
        }
        if expires_at_ms <= now {
            return Err("cancelled");
        }
        Ok(expires_at_ms)
    }

    fn plugin_approval_id_for(
        &self,
        facts: &EvolutionFacts,
        call_id: &str,
    ) -> Result<String, &'static str> {
        if !plain_id(call_id, 256) || !plain_id(&facts.run_id, 128) {
            return Err("plugin_stage_arguments_invalid");
        }
        let approval_id = format!("plugin-approval:{}:{}", facts.run_id, call_id);
        if approval_id.len() > 512 {
            return Err("plugin_stage_arguments_invalid");
        }
        Ok(approval_id)
    }

    /// The preview layer admits one pending preview per run, so a second
    /// staged candidate of any kind in this run is a preview conflict.
    /// Checked (with the in-memory preview slot) before any capture or
    /// retention write so the refusal leaves zero staged state behind.
    fn ensure_no_pending_plugin_approval(
        &self,
        facts: &EvolutionFacts,
        persistence: &crate::GatewayPersistence,
    ) -> Result<(), &'static str> {
        let pending = persistence
            .approval_list(&facts.run_id, &facts.session_id)
            .map_err(|_| "plugin_control_unavailable")?;
        let pending_rows = pending
            .get("rows")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let pending_count = pending_rows
            .iter()
            .filter_map(Value::as_array)
            .filter(|row| {
                matches!(
                    row_text(row, 4),
                    Some(PLUGIN_STAGE_TOOL)
                        | Some(PLUGIN_DISABLE_TOOL)
                        | Some(PLUGIN_ROLLBACK_TOOL)
                ) && row_text(row, 7) == Some("pending")
            })
            .count();
        if pending_count >= 1 || self.has_pending_approval_preview_for_run(&facts.run_id) {
            return Err("approval_preview_conflict");
        }
        if pending_count >= MAX_PENDING_PER_RUN {
            return Err("plugin_stage_capacity_exceeded");
        }
        Ok(())
    }

    /// Persists one staged candidate: retention reference, durable
    /// approval row (with human handoff for the `auto` reviewer topology),
    /// exact row readback, and the in-memory approval preview. Every
    /// failure after retention releases the staged reference here; the
    /// publish path owns the single later release point.
    #[allow(clippy::too_many_arguments)]
    fn create_plugin_approval(
        &self,
        facts: &EvolutionFacts,
        call_id: &str,
        tool_name: &'static str,
        reviewer_scope: &str,
        binding_document: &Value,
        preview: &str,
        retention: &GraphRetention,
    ) -> Result<String, &'static str> {
        let persistence = self
            .inner
            .persistence
            .as_ref()
            .ok_or("plugin_control_unconfigured")?;
        let control = PluginControlStore::new(persistence);
        let approval_id = binding_document["approval_id"]
            .as_str()
            .ok_or("plugin_stage_arguments_invalid")?
            .to_string();
        let binding_json = serde_json::to_string(binding_document)
            .map_err(|_| "plugin_stage_arguments_invalid")?;
        let expires_at_ms = binding_document["expires_at_ms"]
            .as_u64()
            .ok_or("plugin_stage_arguments_invalid")?;
        let now = now_ms();
        control
            .retain(retention)
            .map_err(super::plugin_admin::map_control)?;
        let request_scope = if reviewer_scope == "human_pending" {
            "guardian_pending"
        } else {
            reviewer_scope
        };
        let payload = json!({
            "id": approval_id,
            "run_id": facts.run_id,
            "session_id": facts.session_id,
            "tool_call_id": call_id,
            "tool_name": tool_name,
            "arguments_json": binding_json,
            "risk_class": "execute",
            "decision_scope": request_scope,
            "one_time": 1,
            "requested_at_ms": now,
            "expires_at_ms": expires_at_ms,
        });
        if persistence.approval_request(&payload).is_err() {
            let _ = control.release(retention);
            return Err("plugin_control_unavailable");
        }
        if reviewer_scope == "human_pending" {
            let handed = persistence
                .approval_handoff(&json!({
                    "id": approval_id,
                    "run_id": facts.run_id,
                    "session_id": facts.session_id,
                    "tool_call_id": call_id,
                    "tool_name": tool_name,
                    "now_ms": now_ms(),
                }))
                .map_err(|_| "plugin_control_unavailable")?;
            if handed.get("rows_affected").and_then(Value::as_i64) != Some(1) {
                let _ = control.release(retention);
                return Err("plugin_approval_unavailable");
            }
        }
        let current_row = persistence
            .approval_get(&approval_id)
            .map_err(|_| "plugin_control_unavailable")?;
        let rows = current_row
            .get("rows")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let row = approval_row(&rows).ok_or("plugin_approval_unavailable")?;
        if row_text(row, 0) != Some(approval_id.as_str())
            || row_text(row, 1) != Some(facts.run_id.as_str())
            || row_text(row, 2) != Some(facts.session_id.as_str())
            || row_text(row, 3) != Some(call_id)
            || row_text(row, 4) != Some(tool_name)
            || row_text(row, 5) != Some(binding_json.as_str())
            || row_text(row, 6) != Some("execute")
            || row_text(row, 7) != Some("pending")
            || row_text(row, 8) != Some(reviewer_scope)
            || row_int(row, 9) != Some(1)
            || row_int(row, 11) != Some(i64::try_from(expires_at_ms).unwrap_or(i64::MAX))
        {
            let _ = control.release(retention);
            return Err("plugin_approval_unavailable");
        }
        let preview_binding = super::PendingApprovalPreviewBinding::new(
            &facts.session_id,
            &approval_id,
            call_id,
            tool_name,
            "execute",
            i64::try_from(expires_at_ms).unwrap_or(i64::MAX),
        );
        if let Err(code) =
            self.store_pending_approval_preview(&facts.run_id, &preview_binding, preview, None)
        {
            let _ = persistence.approval_resolve(&json!({
                "id": approval_id,
                "run_id": facts.run_id,
                "state": "denied",
                "resolver": "guardian",
                "decision_reason": "plugin_stage_preview_failed",
                "resolved_at_ms": now_ms(),
            }));
            let _ = control.release(retention);
            return Err(code);
        }
        Ok(approval_id)
    }

    fn stage_plugin_candidate(
        &self,
        facts: &EvolutionFacts,
        call_id: &str,
        arguments: &Value,
    ) -> Result<Value, &'static str> {
        if !exact_keys(arguments, &["package_id", "version"]) {
            return Err("plugin_stage_arguments_invalid");
        }
        let package_id =
            bounded_text(&arguments["package_id"], 128).ok_or("plugin_stage_arguments_invalid")?;
        let version =
            bounded_text(&arguments["version"], 32).ok_or("plugin_stage_arguments_invalid")?;
        if !plain_id(&package_id, 128) || !plain_id(&version, 32) {
            return Err("plugin_stage_arguments_invalid");
        }
        if facts.workspace_root.as_os_str().is_empty() {
            return Err("plugin_workspace_unavailable");
        }
        facts.cancellation.ensure_open().map_err(|_| "cancelled")?;
        let binding = self.host_binding()?;
        if self.inner.config.managed_workspace.is_some() {
            return Err("managed_tool_extensions_unsupported");
        }
        self.require_durable_deployment_space(&binding)?;
        let reviewer_scope = self.plugin_reviewer_scope(facts)?;
        let persistence = self
            .inner
            .persistence
            .as_ref()
            .ok_or("plugin_control_unconfigured")?;
        let control = PluginControlStore::new(persistence);
        let current = control
            .activation()
            .map_err(|_| "plugin_control_unavailable")?;
        // The expected generation is computed server-side from the live
        // activation pointer; the model never supplies it (or the space).
        let expected_generation = current.generation;
        self.ensure_no_pending_plugin_approval(facts, persistence)?;
        let (package_dir, package_dir_rel) =
            find_workspace_package(&facts.workspace_root, &package_id, &version)?;
        let store = self.tool_store().ok_or("plugin_artifact_unavailable")?;
        let revision = store
            .install(&package_dir, &binding.authorization())
            .map_err(super::plugin_admin::map_plugin)?;
        let artifact_id = revision.artifact_id.clone();
        store
            .install_embedding_owned()
            .map_err(super::plugin_admin::map_plugin)?;
        let lock = store
            .resolve(&ResolveRequest {
                roots: vec![
                    PackageRequirement {
                        id: crate::runtime::native_tools::EMBEDDING_PACKAGE_ID.into(),
                        version: "1.0.0".into(),
                    },
                    PackageRequirement {
                        id: package_id.clone(),
                        version: version.clone(),
                    },
                ],
                host_runtime: crate::plugins::HOST_RUNTIME.into(),
                harness_selection: HarnessSelectionRequest::ToolExtensions {
                    tool_package: crate::runtime::native_tools::EMBEDDING_PACKAGE_ID.into(),
                    extensions: vec![package_id.clone()],
                },
            })
            .map_err(super::plugin_admin::map_plugin)?;
        control
            .store_lock(&lock)
            .map_err(super::plugin_admin::map_control)?;
        let loaded = control
            .load_lock(&lock.graph_id)
            .map_err(super::plugin_admin::map_control)?;
        if loaded.lock.graph_id != lock.graph_id {
            return Err("plugin_graph_missing");
        }
        self.ensure_current(&loaded.lock)?;
        let extension = match &loaded.lock.harness_selection {
            HarnessSelection::ToolExtensions { extensions, .. } => extensions
                .iter()
                .find(|extension| extension.package_id == package_id)
                .ok_or("plugin_prepare_failed")?
                .clone(),
            _ => return Err("plugin_prepare_failed"),
        };
        let (mut added_tools, mut removed_tools, mut changed_tools) =
            (Vec::new(), Vec::new(), Vec::new());
        if !current.graph_id.is_empty() {
            if let Ok(previous) = control.load_lock(&current.graph_id) {
                let previous_extensions: Vec<(String, String, String)> =
                    match &previous.lock.harness_selection {
                        HarnessSelection::ToolExtensions { extensions, .. } => extensions
                            .iter()
                            .map(|item| {
                                (
                                    item.name.clone(),
                                    item.description.clone(),
                                    serde_json::to_string(&item.parameters.value())
                                        .unwrap_or_default(),
                                )
                            })
                            .collect(),
                        _ => Vec::new(),
                    };
                let candidate_parameters =
                    serde_json::to_string(&extension.parameters.value()).unwrap_or_default();
                for name in previous_extensions.iter().map(|(name, _, _)| name) {
                    if name != &extension.name {
                        removed_tools.push(name.clone());
                    }
                }
                match previous_extensions
                    .iter()
                    .find(|(name, _, _)| name == &extension.name)
                {
                    None => added_tools.push(extension.name.clone()),
                    Some((_, description, parameters)) => {
                        if *description != extension.description
                            || *parameters != candidate_parameters
                        {
                            changed_tools.push(extension.name.clone());
                        }
                    }
                }
            }
        } else {
            added_tools.push(extension.name.clone());
        }
        removed_tools.sort();
        removed_tools.dedup();
        let permission_diff = if current.graph_id.is_empty() {
            json!(null)
        } else {
            match control.permission_diff(&current.graph_id, &loaded.lock.graph_id) {
                Ok(diff) => json!({
                    "requires_reapproval": diff.requires_reapproval,
                    "change_count": diff.changes.len(),
                    "edges_changed": diff.metadata.edges_changed,
                    "entries_changed": diff.metadata.entries_changed,
                    "host_contract_changed": diff.metadata.host_contract_changed,
                }),
                Err(_) => json!(null),
            }
        };
        let schema_diff = json!({
            "added_tools": added_tools,
            "removed_tools": removed_tools,
            "changed_tools": changed_tools,
        });
        let expires_at_ms = self.plugin_candidate_expiry(facts)?;
        let approval_id = self.plugin_approval_id_for(facts, call_id)?;
        let refs = refs_json(&super::plugin_admin::artifact_refs(&loaded.lock));
        let binding_document = json!({
            "binding_version": 1,
            "kind": PLUGIN_STAGE_TOOL,
            "approval_id": approval_id,
            "candidate_id": loaded.lock.graph_id,
            "package_id": package_id,
            "version": version,
            "artifact_id": artifact_id,
            "tool_name": extension.name,
            "graph_id": loaded.lock.graph_id,
            "deployment_space": binding.deployment_space(),
            "expected_generation": expected_generation,
            "target_generation": expected_generation + 1,
            "expires_at_ms": expires_at_ms,
            "session_id": facts.session_id,
            "run_id": facts.run_id,
            "workspace_root": facts.workspace_root.to_string_lossy(),
            "package_dir_rel": package_dir_rel,
            "packages": refs,
            "schema_diff": schema_diff,
            "permission_diff": permission_diff,
        });
        let retention = GraphRetention {
            graph_id: loaded.lock.graph_id.clone(),
            owner_kind: "run".to_string(),
            owner_id: approval_id.clone(),
            ref_id: approval_id.clone(),
        };
        let preview = plugin_preview_text(
            PLUGIN_STAGE_TOOL,
            &package_id,
            &version,
            &extension.name,
            &artifact_id,
            &loaded.lock.graph_id,
            &added_tools,
            &removed_tools,
            &changed_tools,
            expected_generation + 1,
            expires_at_ms,
            None,
        );
        self.create_plugin_approval(
            facts,
            call_id,
            PLUGIN_STAGE_TOOL,
            reviewer_scope,
            &binding_document,
            &preview,
            &retention,
        )?;
        Ok(json!({
            "approval_id": approval_id,
            "candidate_id": loaded.lock.graph_id,
            "graph_id": loaded.lock.graph_id,
            "package_id": package_id,
            "version": version,
            "artifact_id": artifact_id,
            "tool_name": extension.name,
            "expected_generation": expected_generation,
            "target_generation": expected_generation + 1,
            "deployment_space": binding.deployment_space(),
            "expires_at_ms": expires_at_ms,
        }))
    }

    /// Stages a disablement: resolves the graph that keeps every current
    /// extension except the named one (or the builtin-only graph when none
    /// remain), verifies the resolved package refs are exactly the current
    /// refs minus the removed extension, and creates the pending approval.
    /// Publication then goes through the shared publish path.
    fn stage_plugin_disable_candidate(
        &self,
        facts: &EvolutionFacts,
        call_id: &str,
        arguments: &Value,
    ) -> Result<Value, &'static str> {
        if !exact_keys(arguments, &["tool_name"]) {
            return Err("plugin_disable_arguments_invalid");
        }
        let tool_name =
            bounded_text(&arguments["tool_name"], 128).ok_or("plugin_disable_arguments_invalid")?;
        facts.cancellation.ensure_open().map_err(|_| "cancelled")?;
        let binding = self.host_binding()?;
        if self.inner.config.managed_workspace.is_some() {
            return Err("managed_tool_extensions_unsupported");
        }
        self.require_durable_deployment_space(&binding)?;
        if crate::plugins::extension::name_is_reserved(&tool_name) {
            return Err("plugin_tool_builtin");
        }
        let reviewer_scope = self.plugin_reviewer_scope(facts)?;
        let persistence = self
            .inner
            .persistence
            .as_ref()
            .ok_or("plugin_control_unconfigured")?;
        let control = PluginControlStore::new(persistence);
        let current = control
            .activation()
            .map_err(|_| "plugin_control_unavailable")?;
        if current.graph_id.is_empty() {
            return Err("plugin_tool_not_found");
        }
        let current_lock = control
            .load_lock(&current.graph_id)
            .map_err(super::plugin_admin::map_control)?
            .lock;
        if current_lock.graph_id != current.graph_id {
            return Err("plugin_graph_missing");
        }
        let current_extensions = extensions_of(&current_lock);
        let target = current_extensions
            .iter()
            .find(|extension| extension.name == tool_name)
            .cloned()
            .ok_or("plugin_tool_not_found")?;
        let target_package = current_lock
            .packages
            .iter()
            .find(|package| package.id == target.package_id)
            .cloned()
            .ok_or("plugin_artifact_unavailable")?;
        let remaining: Vec<crate::plugins::LockedExtension> = current_extensions
            .iter()
            .filter(|extension| extension.name != tool_name)
            .cloned()
            .collect();
        self.ensure_no_pending_plugin_approval(facts, persistence)?;
        let embedding_id = crate::runtime::native_tools::EMBEDDING_PACKAGE_ID;
        let store = self.tool_store().ok_or("plugin_artifact_unavailable")?;
        store
            .install_embedding_owned()
            .map_err(super::plugin_admin::map_plugin)?;
        let resolved = if remaining.is_empty() {
            store
                .resolve(&ResolveRequest {
                    roots: vec![PackageRequirement {
                        id: embedding_id.into(),
                        version: "1.0.0".into(),
                    }],
                    host_runtime: crate::plugins::HOST_RUNTIME.into(),
                    harness_selection: HarnessSelectionRequest::ToolOnly {
                        tool_package: embedding_id.into(),
                    },
                })
                .map_err(super::plugin_admin::map_plugin)?
        } else {
            let mut roots = vec![PackageRequirement {
                id: embedding_id.into(),
                version: "1.0.0".into(),
            }];
            for extension in &remaining {
                let package = current_lock
                    .packages
                    .iter()
                    .find(|package| package.id == extension.package_id)
                    .ok_or("plugin_artifact_unavailable")?;
                roots.push(PackageRequirement {
                    id: extension.package_id.clone(),
                    version: package.version.clone(),
                });
            }
            store
                .resolve(&ResolveRequest {
                    roots,
                    host_runtime: crate::plugins::HOST_RUNTIME.into(),
                    harness_selection: HarnessSelectionRequest::ToolExtensions {
                        tool_package: embedding_id.into(),
                        extensions: remaining
                            .iter()
                            .map(|extension| extension.package_id.clone())
                            .collect(),
                    },
                })
                .map_err(super::plugin_admin::map_plugin)?
        };
        let ref_of = |package: &crate::plugins::LockedPackage| crate::plugins::PackageArtifactRef {
            package_id: package.id.clone(),
            version: package.version.clone(),
            kind: package.kind.clone(),
            artifact_id: package.artifact_id.clone(),
        };
        let mut expected_refs = Vec::new();
        let embedding_package = current_lock
            .packages
            .iter()
            .find(|package| package.id == embedding_id)
            .ok_or("plugin_artifact_unavailable")?;
        expected_refs.push(ref_of(embedding_package));
        for extension in &remaining {
            let package = current_lock
                .packages
                .iter()
                .find(|package| package.id == extension.package_id)
                .ok_or("plugin_artifact_unavailable")?;
            expected_refs.push(ref_of(package));
        }
        if sorted_refs(&expected_refs)
            != sorted_refs(&super::plugin_admin::artifact_refs(&resolved))
        {
            return Err("plugin_artifact_unavailable");
        }
        control
            .store_lock(&resolved)
            .map_err(super::plugin_admin::map_control)?;
        let loaded = control
            .load_lock(&resolved.graph_id)
            .map_err(super::plugin_admin::map_control)?;
        if loaded.lock.graph_id != resolved.graph_id {
            return Err("plugin_graph_missing");
        }
        self.ensure_current(&loaded.lock)?;
        let candidate_extensions = extensions_of(&loaded.lock);
        let remaining_names: Vec<String> = remaining
            .iter()
            .map(|extension| extension.name.clone())
            .collect();
        let candidate_names: Vec<String> = candidate_extensions
            .iter()
            .map(|extension| extension.name.clone())
            .collect();
        if candidate_names != remaining_names {
            return Err("plugin_prepare_failed");
        }
        let (added_tools, removed_tools, changed_tools) =
            extension_diff(&current_extensions, &candidate_extensions);
        let permission_diff =
            match control.permission_diff(&current.graph_id, &loaded.lock.graph_id) {
                Ok(diff) => json!({
                    "requires_reapproval": diff.requires_reapproval,
                    "change_count": diff.changes.len(),
                    "edges_changed": diff.metadata.edges_changed,
                    "entries_changed": diff.metadata.entries_changed,
                    "host_contract_changed": diff.metadata.host_contract_changed,
                }),
                Err(_) => return Err("plugin_control_unavailable"),
            };
        let expires_at_ms = self.plugin_candidate_expiry(facts)?;
        let approval_id = self.plugin_approval_id_for(facts, call_id)?;
        let refs = super::plugin_admin::artifact_refs(&loaded.lock);
        let binding_document = json!({
            "binding_version": 1,
            "kind": PLUGIN_DISABLE_TOOL,
            "approval_id": approval_id,
            "candidate_id": loaded.lock.graph_id,
            "package_id": target.package_id,
            "version": target_package.version,
            "artifact_id": target.artifact_id,
            "tool_name": target.name,
            "disabled_tool_name": target.name,
            "source_graph_id": current.graph_id,
            "graph_id": loaded.lock.graph_id,
            "deployment_space": binding.deployment_space(),
            "expected_generation": current.generation,
            "target_generation": current.generation + 1,
            "expires_at_ms": expires_at_ms,
            "session_id": facts.session_id,
            "run_id": facts.run_id,
            "packages": refs_json(&refs),
            "schema_diff": json!({
                "added_tools": added_tools,
                "removed_tools": removed_tools,
                "changed_tools": changed_tools,
            }),
            "permission_diff": permission_diff,
        });
        let retention = GraphRetention {
            graph_id: loaded.lock.graph_id.clone(),
            owner_kind: "run".to_string(),
            owner_id: approval_id.clone(),
            ref_id: approval_id.clone(),
        };
        let preview = plugin_preview_text(
            PLUGIN_DISABLE_TOOL,
            &target.package_id,
            &target_package.version,
            &target.name,
            &target.artifact_id,
            &loaded.lock.graph_id,
            &added_tools,
            &removed_tools,
            &changed_tools,
            current.generation + 1,
            expires_at_ms,
            None,
        );
        self.create_plugin_approval(
            facts,
            call_id,
            PLUGIN_DISABLE_TOOL,
            reviewer_scope,
            &binding_document,
            &preview,
            &retention,
        )?;
        Ok(json!({
            "approval_id": approval_id,
            "candidate_id": loaded.lock.graph_id,
            "graph_id": loaded.lock.graph_id,
            "tool_name": target.name,
            "disabled_tool_name": target.name,
            "expected_generation": current.generation,
            "target_generation": current.generation + 1,
            "deployment_space": binding.deployment_space(),
            "expires_at_ms": expires_at_ms,
        }))
    }

    /// Stages a rollback: verifies the named committed activation in this
    /// deployment space, re-reads its graph through the executable lock
    /// path, re-prepares it through production prepare, checks live state
    /// compatibility, and creates the pending approval for the historical
    /// graph itself as the candidate. Publication moves a new generation
    /// onto that graph; no history row, run pin or output is rewritten.
    fn stage_plugin_rollback_candidate(
        &self,
        facts: &EvolutionFacts,
        call_id: &str,
        arguments: &Value,
    ) -> Result<Value, &'static str> {
        if !exact_keys(arguments, &["activation_id"]) {
            return Err("plugin_rollback_arguments_invalid");
        }
        let activation_id = bounded_text(&arguments["activation_id"], 128)
            .ok_or("plugin_rollback_arguments_invalid")?;
        facts.cancellation.ensure_open().map_err(|_| "cancelled")?;
        let binding = self.host_binding()?;
        if self.inner.config.managed_workspace.is_some() {
            return Err("managed_tool_extensions_unsupported");
        }
        let reviewer_scope = self.plugin_reviewer_scope(facts)?;
        let generation =
            super::plugin_admin::parse_activation_id(binding.deployment_space(), &activation_id)?;
        let persistence = self
            .inner
            .persistence
            .as_ref()
            .ok_or("plugin_control_unconfigured")?;
        let control = PluginControlStore::new(persistence);
        self.ensure_no_pending_plugin_approval(facts, persistence)?;
        let lock = self.rollback_target_lock(generation)?;
        let current = control
            .activation()
            .map_err(super::plugin_admin::map_control)?;
        let previous_extensions = if current.graph_id.is_empty() {
            Vec::new()
        } else {
            extensions_of(
                &control
                    .load_lock(&current.graph_id)
                    .map_err(super::plugin_admin::map_control)?
                    .lock,
            )
        };
        let candidate_extensions = extensions_of(&lock);
        let (added_tools, removed_tools, changed_tools) =
            extension_diff(&previous_extensions, &candidate_extensions);
        let permission_diff = if current.graph_id.is_empty() {
            json!(null)
        } else {
            match control.permission_diff(&current.graph_id, &lock.graph_id) {
                Ok(diff) => json!({
                    "requires_reapproval": diff.requires_reapproval,
                    "change_count": diff.changes.len(),
                    "edges_changed": diff.metadata.edges_changed,
                    "entries_changed": diff.metadata.entries_changed,
                    "host_contract_changed": diff.metadata.host_contract_changed,
                }),
                Err(_) => return Err("plugin_control_unavailable"),
            }
        };
        let (package_id, version, tool_name, artifact_id) = match candidate_extensions.first() {
            Some(first) => {
                let package = lock
                    .packages
                    .iter()
                    .find(|package| package.id == first.package_id)
                    .ok_or("plugin_artifact_unavailable")?;
                (
                    first.package_id.clone(),
                    package.version.clone(),
                    first.name.clone(),
                    first.artifact_id.clone(),
                )
            }
            None => (String::new(), String::new(), String::new(), String::new()),
        };
        let expires_at_ms = self.plugin_candidate_expiry(facts)?;
        let approval_id = self.plugin_approval_id_for(facts, call_id)?;
        let canonical_activation_id = format!("{}.{}", binding.deployment_space(), generation);
        let refs = super::plugin_admin::artifact_refs(&lock);
        let binding_document = json!({
            "binding_version": 1,
            "kind": PLUGIN_ROLLBACK_TOOL,
            "approval_id": approval_id,
            "candidate_id": lock.graph_id,
            "package_id": package_id,
            "version": version,
            "artifact_id": artifact_id,
            "tool_name": tool_name,
            "rollback_from_activation_id": canonical_activation_id,
            "rollback_from_generation": generation,
            "source_graph_id": lock.graph_id,
            "graph_id": lock.graph_id,
            "deployment_space": binding.deployment_space(),
            "expected_generation": current.generation,
            "target_generation": current.generation + 1,
            "expires_at_ms": expires_at_ms,
            "session_id": facts.session_id,
            "run_id": facts.run_id,
            "packages": refs_json(&refs),
            "schema_diff": json!({
                "added_tools": added_tools,
                "removed_tools": removed_tools,
                "changed_tools": changed_tools,
            }),
            "permission_diff": permission_diff,
        });
        let retention = GraphRetention {
            graph_id: lock.graph_id.clone(),
            owner_kind: "run".to_string(),
            owner_id: approval_id.clone(),
            ref_id: approval_id.clone(),
        };
        let preview = plugin_preview_text(
            PLUGIN_ROLLBACK_TOOL,
            &package_id,
            &version,
            &tool_name,
            &artifact_id,
            &lock.graph_id,
            &added_tools,
            &removed_tools,
            &changed_tools,
            current.generation + 1,
            expires_at_ms,
            Some(&canonical_activation_id),
        );
        self.create_plugin_approval(
            facts,
            call_id,
            PLUGIN_ROLLBACK_TOOL,
            reviewer_scope,
            &binding_document,
            &preview,
            &retention,
        )?;
        Ok(json!({
            "approval_id": approval_id,
            "candidate_id": lock.graph_id,
            "graph_id": lock.graph_id,
            "rollback_from_activation_id": canonical_activation_id,
            "rollback_from_generation": generation,
            "expected_generation": current.generation,
            "target_generation": current.generation + 1,
            "deployment_space": binding.deployment_space(),
            "expires_at_ms": expires_at_ms,
        }))
    }

    /// Read-only deployment status: live generation and tools plus a
    /// bounded newest-first history window. Each history entry re-checks
    /// its lock, revocation, artifacts and live state compatibility, so a
    /// target reclaimed by retention or otherwise unusable reports
    /// `rollbackable: false` with the typed reason instead of being
    /// silently skipped to another generation. Production prepare remains
    /// the final gate at rollback time.
    fn plugin_status(
        &self,
        facts: &EvolutionFacts,
        arguments: &Value,
    ) -> Result<Value, &'static str> {
        if !exact_keys(arguments, &[]) {
            return Err("plugin_status_arguments_invalid");
        }
        facts.cancellation.ensure_open().map_err(|_| "cancelled")?;
        let binding = self.host_binding()?;
        self.require_durable_deployment_space(&binding)?;
        let persistence = self
            .inner
            .persistence
            .as_ref()
            .ok_or("plugin_control_unconfigured")?;
        let control = PluginControlStore::new(persistence);
        self.sync_published_package_policy();
        let current = control
            .activation()
            .map_err(super::plugin_admin::map_control)?;
        let space = binding.deployment_space().to_string();
        let tools = if current.graph_id.is_empty() {
            Vec::new()
        } else {
            let lock = control
                .load_lock(&current.graph_id)
                .map_err(super::plugin_admin::map_control)?
                .lock;
            extension_tools_json(&lock)
        };
        let recent = control
            .activation_history_recent_for_space(STATUS_HISTORY_LIMIT, &space)
            .map_err(super::plugin_admin::map_control)?;
        let mut history = Vec::new();
        for entry in &recent {
            let (rollbackable, reason, entry_tools) = match self.executable_lock(&entry.graph_id) {
                Ok(lock) => {
                    let entry_tools = extension_tools_json(&lock);
                    match self.require_rollback_state_compatible(&lock, persistence) {
                        Ok(()) => (true, None, entry_tools),
                        Err(code) => (false, Some(code), entry_tools),
                    }
                }
                Err(code) => (false, Some(code), Vec::new()),
            };
            history.push(json!({
                "activation_id": format!("{space}.{}", entry.generation),
                "generation": entry.generation,
                "graph_id": entry.graph_id,
                "tools": entry_tools,
                "rollbackable": rollbackable,
                "reason": reason,
            }));
        }
        if current.generation > 0 {
            history.push(json!({
                "activation_id": format!("{space}.0"),
                "generation": 0,
                "graph_id": "",
                "tools": [],
                "rollbackable": true,
                "reason": null,
                "baseline": true,
            }));
        }
        Ok(bounded_status_payload(json!({
            "deployment_space": space,
            "generation": current.generation,
            "activation_id": format!("{space}.{}", current.generation),
            "graph_id": current.graph_id,
            "tools": tools,
            "history": history,
        })))
    }

    fn release_staged_ref(&self, graph_id: &str, approval_id: &str) {
        let Some(persistence) = self.inner.persistence.as_ref() else {
            return;
        };
        let control = PluginControlStore::new(persistence);
        let _ = control.release(&GraphRetention {
            graph_id: graph_id.to_string(),
            owner_kind: "run".to_string(),
            owner_id: approval_id.to_string(),
            ref_id: approval_id.to_string(),
        });
    }

    fn prepare_plugin_publish(
        &self,
        facts: &EvolutionFacts,
        arguments: &Value,
    ) -> Result<PluginPublishPreparation, &'static str> {
        if !exact_keys(arguments, &["approval_id"]) {
            return Err("plugin_activate_arguments_invalid");
        }
        let approval_id = bounded_text(&arguments["approval_id"], 512)
            .ok_or("plugin_activate_arguments_invalid")?;
        facts.cancellation.ensure_open().map_err(|_| "cancelled")?;
        let binding = self.host_binding()?;
        self.require_durable_deployment_space(&binding)?;
        let persistence = self
            .inner
            .persistence
            .as_ref()
            .ok_or("plugin_control_unconfigured")?;
        let row = plugin_approval_row(persistence, &approval_id)?;
        let row_tool = row_text(&row, 4).unwrap_or_default().to_string();
        if !matches!(
            row_tool.as_str(),
            PLUGIN_STAGE_TOOL | PLUGIN_DISABLE_TOOL | PLUGIN_ROLLBACK_TOOL
        ) || row_text(&row, 2) != Some(facts.session_id.as_str())
        {
            return Err("plugin_approval_owner_mismatch");
        }
        // The approval is bound to the exact run that staged it: another
        // run in the same session may not consume it. Refuse before any
        // receipt lookup, wait or write.
        if row_text(&row, 1) != Some(facts.run_id.as_str()) {
            return Err("plugin_approval_run_mismatch");
        }
        let binding_json = row_text(&row, 5)
            .ok_or("plugin_approval_invalid")?
            .to_string();
        let document: Value =
            serde_json::from_str(&binding_json).map_err(|_| "plugin_approval_invalid")?;
        if document.get("run_id").and_then(Value::as_str) != Some(facts.run_id.as_str()) {
            return Err("plugin_approval_run_mismatch");
        }
        if document.get("kind").and_then(Value::as_str) != Some(row_tool.as_str())
            || document.get("approval_id").and_then(Value::as_str) != Some(approval_id.as_str())
            || document.get("session_id").and_then(Value::as_str) != Some(facts.session_id.as_str())
            || document.get("deployment_space").and_then(Value::as_str)
                != Some(binding.deployment_space())
        {
            return Err("plugin_approval_invalid");
        }
        let graph_id = document
            .get("graph_id")
            .and_then(Value::as_str)
            .ok_or("plugin_approval_invalid")?
            .to_string();
        let artifact_id = document
            .get("artifact_id")
            .and_then(Value::as_str)
            .ok_or("plugin_approval_invalid")?
            .to_string();
        let package_id = document
            .get("package_id")
            .and_then(Value::as_str)
            .ok_or("plugin_approval_invalid")?
            .to_string();
        let version = document
            .get("version")
            .and_then(Value::as_str)
            .ok_or("plugin_approval_invalid")?
            .to_string();
        let tool_name = document
            .get("tool_name")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let disabled_tool_name = document
            .get("disabled_tool_name")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let source_graph_id = document
            .get("source_graph_id")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let rollback_from_activation_id = document
            .get("rollback_from_activation_id")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let rollback_from_generation = document
            .get("rollback_from_generation")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let expected_generation = document
            .get("expected_generation")
            .and_then(Value::as_u64)
            .ok_or("plugin_approval_invalid")?;
        let binding_expires = document
            .get("expires_at_ms")
            .and_then(Value::as_u64)
            .ok_or("plugin_approval_invalid")?;
        let receipt_key = format!("plugin-publish:{approval_id}");
        let fingerprint = if row_tool == PLUGIN_DISABLE_TOOL {
            format!(
                "{{\"approval_id\":{},\"artifact_id\":{},\"deployment_space\":{},\"disabled_tool_name\":{},\"expected_generation\":{},\"graph_id\":{},\"kind\":{},\"package_id\":{},\"source_graph_id\":{},\"version\":{}}}",
                json_escape(&approval_id),
                json_escape(&artifact_id),
                json_escape(binding.deployment_space()),
                json_escape(&disabled_tool_name),
                expected_generation,
                json_escape(&graph_id),
                json_escape(&row_tool),
                json_escape(&package_id),
                json_escape(&source_graph_id),
                json_escape(&version),
            )
        } else if row_tool == PLUGIN_ROLLBACK_TOOL {
            format!(
                "{{\"approval_id\":{},\"deployment_space\":{},\"expected_generation\":{},\"graph_id\":{},\"kind\":{},\"rollback_from_activation_id\":{},\"rollback_from_generation\":{},\"source_graph_id\":{}}}",
                json_escape(&approval_id),
                json_escape(binding.deployment_space()),
                expected_generation,
                json_escape(&graph_id),
                json_escape(&row_tool),
                json_escape(&rollback_from_activation_id),
                rollback_from_generation,
                json_escape(&source_graph_id),
            )
        } else {
            format!(
                "{{\"approval_id\":{},\"artifact_id\":{},\"deployment_space\":{},\"expected_generation\":{},\"graph_id\":{},\"package_id\":{},\"version\":{}}}",
                json_escape(&approval_id),
                json_escape(&artifact_id),
                json_escape(binding.deployment_space()),
                expected_generation,
                json_escape(&graph_id),
                json_escape(&package_id),
                json_escape(&version),
            )
        };
        let parsed = ParsedPluginApproval {
            approval_id,
            kind: row_tool,
            graph_id,
            artifact_id,
            package_id,
            version,
            tool_name,
            disabled_tool_name,
            source_graph_id,
            rollback_from_activation_id,
            rollback_from_generation,
            expected_generation,
            binding_expires,
            deployment_space: binding.deployment_space().to_string(),
            receipt_key,
            fingerprint,
        };
        let cleanup_graph_id = parsed.graph_id.clone();
        let cleanup_approval_id = parsed.approval_id.clone();
        let result = self.prepare_plugin_publish_after_validation(facts, &document, row, parsed);
        match result {
            Err(code) => {
                // Single cleanup point for every preparation exit after the
                // run binding validated: cancelled, denied, expired,
                // conflict, tampered and invalid all release the staged
                // candidate reference exactly here (idempotent).
                self.release_staged_ref(&cleanup_graph_id, &cleanup_approval_id);
                Err(code)
            }
            Ok(PluginPublishPreparation::Receipt(_)) => {
                self.release_staged_ref(&cleanup_graph_id, &cleanup_approval_id);
                result
            }
            Ok(prepared @ PluginPublishPreparation::Prepared(_)) => Ok(prepared),
        }
    }

    fn prepare_plugin_publish_after_validation(
        &self,
        facts: &EvolutionFacts,
        document: &Value,
        initial_row: Vec<Value>,
        parsed: ParsedPluginApproval,
    ) -> Result<PluginPublishPreparation, &'static str> {
        let ParsedPluginApproval {
            approval_id,
            kind,
            graph_id,
            artifact_id,
            package_id,
            version,
            tool_name,
            disabled_tool_name,
            source_graph_id,
            rollback_from_activation_id,
            rollback_from_generation,
            expected_generation,
            binding_expires,
            deployment_space,
            receipt_key,
            fingerprint,
        } = parsed;
        let persistence = self
            .inner
            .persistence
            .as_ref()
            .ok_or("plugin_control_unconfigured")?;
        let control = PluginControlStore::new(persistence);
        let mut row = initial_row;
        if let Some(existing) = control
            .publish_receipt(&receipt_key)
            .map_err(super::plugin_admin::map_control)?
        {
            if existing.fingerprint == fingerprint && existing.approval_id == approval_id {
                let mut data = existing.receipt.clone();
                if let Some(object) = data.as_object_mut() {
                    object.insert("idempotent".to_string(), json!(true));
                }
                return Ok(PluginPublishPreparation::Receipt(data));
            }
            return Err("plugin_publish_receipt_conflict");
        }
        let row_scope = row_text(&row, 8).unwrap_or_default().to_string();
        match row_text(&row, 7) {
            Some("approved") => {}
            Some("pending") => loop {
                if facts.cancellation.requested().is_some() || facts.cancellation.deadline_passed()
                {
                    return Err("cancelled");
                }
                row = plugin_approval_row(persistence, &approval_id)?;
                match row_text(&row, 7) {
                    Some("approved") => break,
                    Some("denied") => {
                        return Err("plugin_approval_denied");
                    }
                    Some("expired") => {
                        return Err("plugin_approval_expired");
                    }
                    Some("pending") => {
                        if let Some(expiry) = row_int(&row, 11) {
                            let now = i64::try_from(now_ms()).unwrap_or(i64::MAX);
                            if expiry > 0 && expiry <= now {
                                return Err("plugin_approval_expired");
                            }
                        }
                        std::thread::sleep(std::time::Duration::from_millis(50));
                    }
                    _ => return Err("plugin_approval_invalid"),
                }
            },
            Some("denied") => {
                return Err("plugin_approval_denied");
            }
            Some("expired") => {
                return Err("plugin_approval_expired");
            }
            _ => return Err("plugin_approval_invalid"),
        }
        let resolver = row_text(&row, 13).unwrap_or_default().to_string();
        let manual = resolver == "http-bearer"
            || resolver
                .strip_prefix("telegram:")
                .is_some_and(|id| !id.is_empty() && id.bytes().all(|byte| byte.is_ascii_digit()));
        if !manual || !self.manual_approval_eligible(&facts.run_id, &kind, &row_scope) {
            return Err("plugin_approval_not_user");
        }
        if row_int(&row, 11).is_some_and(|expiry| {
            expiry > 0 && expiry <= i64::try_from(now_ms()).unwrap_or(i64::MAX)
        }) || binding_expires <= now_ms()
        {
            return Err("plugin_approval_expired");
        }
        self.sync_published_package_policy();
        let current = control
            .activation()
            .map_err(super::plugin_admin::map_control)?;
        if !current.graph_id.is_empty() && current.deployment_space != deployment_space {
            return Err("plugin_deployment_space_mismatch");
        }
        if current.generation != expected_generation {
            return Err("plugin_activation_conflict");
        }
        let lock = self.executable_lock(&graph_id)?;
        let refs = super::plugin_admin::artifact_refs(&lock);
        let bound_refs: Vec<crate::plugins::PackageArtifactRef> = document
            .get("packages")
            .and_then(Value::as_array)
            .ok_or("plugin_approval_invalid")?
            .iter()
            .map(|item| crate::plugins::PackageArtifactRef {
                package_id: item
                    .get("package_id")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string(),
                version: item
                    .get("version")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string(),
                kind: item
                    .get("kind")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string(),
                artifact_id: item
                    .get("artifact_id")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string(),
            })
            .collect();
        if bound_refs.len() != refs.len()
            || bound_refs
                .iter()
                .zip(refs.iter())
                .any(|(left, right)| left != right)
        {
            return Err("plugin_approval_invalid");
        }
        if kind == PLUGIN_DISABLE_TOOL {
            if crate::plugins::extension::name_is_reserved(&disabled_tool_name) {
                return Err("plugin_tool_builtin");
            }
            if current.graph_id != source_graph_id {
                return Err("plugin_approval_invalid");
            }
            let current_lock = control
                .load_lock(&source_graph_id)
                .map_err(super::plugin_admin::map_control)?
                .lock;
            if current_lock.graph_id != source_graph_id {
                return Err("plugin_graph_missing");
            }
            let current_extensions = extensions_of(&current_lock);
            let target = current_extensions
                .iter()
                .find(|extension| extension.name == disabled_tool_name)
                .ok_or("plugin_tool_not_found")?;
            let target_package = current_lock
                .packages
                .iter()
                .find(|package| package.id == target.package_id)
                .ok_or("plugin_artifact_unavailable")?;
            if target.package_id != package_id
                || target.artifact_id != artifact_id
                || target.name != tool_name
                || target_package.version != version
            {
                return Err("plugin_approval_invalid");
            }
            let embedding_id = crate::runtime::native_tools::EMBEDDING_PACKAGE_ID;
            let ref_of =
                |package: &crate::plugins::LockedPackage| crate::plugins::PackageArtifactRef {
                    package_id: package.id.clone(),
                    version: package.version.clone(),
                    kind: package.kind.clone(),
                    artifact_id: package.artifact_id.clone(),
                };
            let mut expected_refs = Vec::new();
            let embedding_package = current_lock
                .packages
                .iter()
                .find(|package| package.id == embedding_id)
                .ok_or("plugin_artifact_unavailable")?;
            expected_refs.push(ref_of(embedding_package));
            for extension in current_extensions
                .iter()
                .filter(|extension| extension.name != disabled_tool_name)
            {
                let package = current_lock
                    .packages
                    .iter()
                    .find(|package| package.id == extension.package_id)
                    .ok_or("plugin_artifact_unavailable")?;
                expected_refs.push(ref_of(package));
            }
            if sorted_refs(&expected_refs) != sorted_refs(&refs) {
                return Err("plugin_approval_invalid");
            }
            let remaining_names: Vec<String> = current_extensions
                .iter()
                .filter(|extension| extension.name != disabled_tool_name)
                .map(|extension| extension.name.clone())
                .collect();
            let candidate_names: Vec<String> = extensions_of(&lock)
                .iter()
                .map(|extension| extension.name.clone())
                .collect();
            if candidate_names != remaining_names {
                return Err("plugin_approval_invalid");
            }
            self.ensure_current(&lock)?;
        } else if kind == PLUGIN_ROLLBACK_TOOL {
            let canonical_activation_id = format!("{deployment_space}.{rollback_from_generation}");
            if rollback_from_activation_id != canonical_activation_id || source_graph_id != graph_id
            {
                return Err("plugin_approval_invalid");
            }
            if rollback_from_generation == 0 {
                let embedding_id = crate::runtime::native_tools::EMBEDDING_PACKAGE_ID;
                match &lock.harness_selection {
                    HarnessSelection::ToolOnly { tool_package } if tool_package == embedding_id => {
                    }
                    _ => return Err("plugin_approval_invalid"),
                }
                if refs.len() != 1 || refs[0].package_id != embedding_id {
                    return Err("plugin_approval_invalid");
                }
            } else {
                let entry = control
                    .activation_history_entry_for_space(rollback_from_generation, &deployment_space)
                    .map_err(super::plugin_admin::map_control)?
                    .ok_or("plugin_activation_missing")?;
                if entry.graph_id != graph_id {
                    return Err("plugin_approval_invalid");
                }
            }
            self.require_rollback_state_compatible(&lock, persistence)?;
            self.ensure_current(&lock)?;
        } else if kind == PLUGIN_STAGE_TOOL {
            let store = self.tool_store().ok_or("plugin_artifact_unavailable")?;
            let installed = store
                .read_installed(&artifact_id)
                .map_err(|_| "plugin_artifact_unavailable")?;
            let workspace_root = document
                .get("workspace_root")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let package_dir_rel = document
                .get("package_dir_rel")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let package_dir = Path::new(&workspace_root).join(&package_dir_rel);
            let mut current_files = read_package_dir(&package_dir)?;
            let manifest_bytes = current_files
                .remove("manifest.yaml")
                .ok_or("plugin_candidate_tampered")?;
            current_files.remove("signature.ed25519");
            let manifest_text =
                String::from_utf8(manifest_bytes).map_err(|_| "plugin_candidate_tampered")?;
            if current_files != installed.sources
                || manifest_field(&manifest_text, "id").as_deref()
                    != Some(installed.manifest.id.as_str())
                || manifest_field(&manifest_text, "version").as_deref()
                    != Some(installed.manifest.version.as_str())
                || manifest_field(&manifest_text, "path").as_deref()
                    != Some(installed.manifest.entry.path.as_str())
            {
                return Err("plugin_candidate_tampered");
            }
            self.ensure_current(&lock)?;
        } else {
            return Err("plugin_approval_invalid");
        }
        let generation = expected_generation + 1;
        let mut receipt = json!({
            "receipt_version": 1,
            "deployment_space": deployment_space,
            "graph_id": graph_id,
            "candidate_id": graph_id,
            "generation": generation,
            "activation_id": format!("{deployment_space}.{generation}"),
            "approval_id": approval_id,
            "artifact_id": artifact_id,
            "package_id": package_id,
            "version": version,
            "tool_name": tool_name,
            "expected_generation": expected_generation,
            "request_fingerprint": fingerprint,
            "published_at_ms": now_ms(),
        });
        if let Some(object) = receipt.as_object_mut() {
            object.insert("kind".to_string(), json!(kind));
            if kind == PLUGIN_DISABLE_TOOL {
                object.insert("disabled_tool_name".to_string(), json!(disabled_tool_name));
                object.insert("source_graph_id".to_string(), json!(source_graph_id));
            }
            if kind == PLUGIN_ROLLBACK_TOOL {
                object.insert(
                    "rollback_from_activation_id".to_string(),
                    json!(rollback_from_activation_id),
                );
                object.insert(
                    "rollback_from_generation".to_string(),
                    json!(rollback_from_generation),
                );
                object.insert("source_graph_id".to_string(), json!(source_graph_id));
            }
        }
        Ok(PluginPublishPreparation::Prepared(Box::new(
            PreparedPluginPublish {
                graph_id,
                approval_id,
                expected_generation,
                refs,
                receipt_key,
                fingerprint,
                receipt,
            },
        )))
    }
}

#[cfg(test)]
mod plugin_tool_result_tests {
    use super::*;

    /// The largest `plugin_status` payload the schema allows: sixteen recent
    /// entries with eight extension tools each, every description using its
    /// full 512-byte budget as four-byte characters (128 of them), 64-byte
    /// artifact ids, plus the current tool list.
    fn oversized_status_data() -> Value {
        // 128 four-byte characters: 512 bytes, the schema's description bound.
        let description = "\u{1d521}".repeat(128);
        let tools: Vec<Value> = (0..8)
            .map(|index| {
                json!({
                    "name": format!("tool_{index}"),
                    "package_id": "org.example.tools.package",
                    "version": "1.0.0",
                    "artifact_id": "a".repeat(68),
                    "description": description,
                })
            })
            .collect();
        let history: Vec<Value> = (0..16)
            .map(|index| {
                json!({
                    "activation_id": format!("space.{index}"),
                    "generation": index + 1,
                    "graph_id": format!("graph-{index}"),
                    "rollbackable": true,
                    "reason": null,
                    "tools": tools,
                })
            })
            .collect();
        json!({
            "deployment_space": "owner-space",
            "generation": 16,
            "activation_id": "owner-space.16",
            "graph_id": "graph-15",
            "tools": tools,
            "history": history,
        })
    }

    #[test]
    fn status_payload_fits_both_channels_after_bounding() {
        let raw = oversized_status_data();
        assert!(
            status_serialized_bytes(&raw) > MAX_DURABLE_TEXT_CHARS,
            "the fixture must exceed the durable byte bound before status bounds it: {}",
            status_serialized_bytes(&raw)
        );
        let bounded = bounded_status_payload(raw);
        assert!(
            status_serialized_bytes(&bounded) <= STATUS_BYTE_BUDGET,
            "bounded status must fit the byte budget: {}",
            status_serialized_bytes(&bounded)
        );
        assert!(
            serde_json::to_string(&bounded)
                .expect("bounded payload")
                .chars()
                .count()
                <= MAX_DURABLE_TEXT_CHARS
        );
        // Identity and rollback facts survive; only the free text is excerpted.
        assert_eq!(bounded["activation_id"], json!("owner-space.16"));
        assert_eq!(bounded["truncated"], json!(true));
        let first = &bounded["history"][0]["tools"][0];
        assert_eq!(first["name"], json!("tool_0"));
        assert_eq!(first["description_truncated"], json!(true));
        assert_eq!(first["description_chars"], json!(128));
        // The report keeps its excerpt, and the result reports the truncation.
        let result = plugin_tool_result(bounded);
        assert!(
            result.truncated,
            "an excerpted report must report truncation"
        );
        assert_eq!(
            result.content,
            serde_json::to_string(&result.data).expect("canonical")
        );
    }

    #[test]
    fn escaped_graph_ids_still_fit_the_byte_budget() {
        // A schema-accepted 128-byte id of double quotes serializes to 256
        // bytes per entry, and artifact ids add 64 bytes per tool; together
        // these can exceed the bound after the descriptions are gone.
        let description = "\u{1d521}".repeat(128);
        let graph_id = "\"".repeat(128);
        let tools: Vec<Value> = (0..8)
            .map(|index| {
                json!({
                    "name": format!("tool_{index}"),
                    "package_id": "org.example.tools.package",
                    "version": "1.0.0",
                    "artifact_id": "a".repeat(68),
                    "description": description,
                })
            })
            .collect();
        let history: Vec<Value> = (0..16)
            .map(|index| {
                json!({
                    "activation_id": format!("space.{index}"),
                    "generation": index + 1,
                    "graph_id": graph_id,
                    "rollbackable": true,
                    "reason": null,
                    "tools": tools,
                })
            })
            .collect();
        let raw = json!({
            "deployment_space": "owner-space",
            "generation": 16,
            "activation_id": "owner-space.16",
            "graph_id": graph_id,
            "tools": tools,
            "history": history,
        });
        assert!(status_serialized_bytes(&raw) > MAX_DURABLE_TEXT_CHARS);
        let bounded = bounded_status_payload(raw);
        assert!(
            status_serialized_bytes(&bounded) <= STATUS_BYTE_BUDGET,
            "escaped ids must still fit: {}",
            status_serialized_bytes(&bounded)
        );
        assert_eq!(bounded["truncated"], json!(true));
        assert_eq!(bounded["history"][0]["graph_id"], json!(graph_id));
        // Identity survives even when free text and artifact ids have to go:
        // whatever was shortened is flagged on the report and on the tool.
        assert_eq!(bounded["history"][0]["tools"][0]["name"], json!("tool_0"));
        let first = &bounded["history"][0]["tools"][0];
        assert!(
            first.get("description").is_none() || first["description_truncated"] == json!(true),
            "free text must be shortened or dropped: {first}"
        );
        let result = plugin_tool_result(bounded);
        assert!(result.truncated);
        assert!(status_serialized_bytes(&result.data) <= MAX_DURABLE_TEXT_CHARS);
    }

    #[test]
    fn payload_beyond_the_bound_is_replaced_by_a_marked_marker() {
        let data = oversized_status_data();
        let result = plugin_tool_result(data);
        assert!(result.truncated, "the result must report truncation");
        assert!(
            result.content.chars().count() <= MAX_DURABLE_TEXT_CHARS,
            "model content must fit the bound: {}",
            result.content.chars().count()
        );
        let parsed: Value =
            serde_json::from_str(&result.content).expect("content stays valid JSON");
        assert_eq!(parsed["truncated"], json!(true));
        assert_eq!(parsed["generation"], json!(16));
        assert_eq!(parsed["history_entries"], json!(16));
        assert_eq!(parsed["tools_count"], json!(8));
    }

    #[test]
    fn payload_within_the_bound_is_returned_unchanged() {
        let data = json!({
            "approval_id": "plugin-approval:run:call",
            "target_generation": 2,
        });
        let canonical = serde_json::to_string(&data).expect("canonical payload");
        let result = plugin_tool_result(data);
        assert_eq!(result.content, canonical);
        assert!(result.ok);
        assert!(!result.truncated);
    }
}
