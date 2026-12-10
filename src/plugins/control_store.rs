//! Durable plugin-control metadata on the production RSS SQLite path.
//!
//! A loaded lock is validated metadata only. It does not rebuild a callable
//! program, grant host-catalog authority, pin a live run, or hot-swap tools.
//! Guest approval operations are not plugin-control operations.

use serde::Serialize;
use serde_json::{Value, json};

use super::resolve::{GraphLock, PermissionDiff, compare_graph_permissions};
use super::schema::validate_lock;
use crate::GatewayPersistence;

const MAX_LOCK_BYTES: usize = 256 * 1024;
const MAX_ID_BYTES: usize = 128;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PluginControlError {
    pub code: &'static str,
    pub message: &'static str,
}

impl PluginControlError {
    fn new(code: &'static str, message: &'static str) -> Self {
        Self { code, message }
    }

    fn unavailable() -> Self {
        Self::new(
            "plugin_control_unavailable",
            "plugin control store is not available",
        )
    }

    fn invalid() -> Self {
        Self::new("plugin_lock_invalid", "plugin lock metadata is invalid")
    }

    fn conflict() -> Self {
        Self::new("plugin_lock_conflict", "plugin lock identity is immutable")
    }

    fn missing_graph() -> Self {
        Self::new("plugin_graph_missing", "plugin graph lock is not stored")
    }

    fn missing_ref() -> Self {
        Self::new(
            "plugin_package_ref_missing",
            "plugin package reference does not match the stored lock",
        )
    }

    fn activation_conflict() -> Self {
        Self::new(
            "plugin_activation_conflict",
            "plugin activation generation does not match",
        )
    }

    fn fixture_aborted() -> Self {
        Self::new(
            "plugin_control_fixture_aborted",
            "plugin control fixture aborted",
        )
    }

    fn fixture_timeout() -> Self {
        Self::new(
            "plugin_control_fixture_timeout",
            "plugin control fixture timed out",
        )
    }

    fn fixture_closed() -> Self {
        Self::new(
            "plugin_control_fixture_closed",
            "plugin control fixture rendezvous is closed",
        )
    }

    fn invalid_ref() -> Self {
        Self::new("plugin_ref_invalid", "plugin graph reference is invalid")
    }

    fn deployment_space_mismatch() -> Self {
        Self::new(
            "plugin_deployment_space_mismatch",
            "plugin deployment space does not match the stored deployment space",
        )
    }
}

impl std::fmt::Display for PluginControlError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.message)
    }
}

impl std::error::Error for PluginControlError {}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PackageArtifactRef {
    pub package_id: String,
    pub version: String,
    pub kind: String,
    pub artifact_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedLockMetadata {
    pub lock: GraphLock,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoreLockReceipt {
    pub graph_id: String,
    pub idempotent: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublishReceipt {
    pub fingerprint: String,
    pub approval_id: String,
    pub receipt: Value,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActivationPointer {
    pub graph_id: String,
    pub generation: u64,
    pub updated_at_ms: u64,
    pub deployment_space: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActivationHistoryEntry {
    pub graph_id: String,
    pub generation: u64,
    pub previous_graph_id: String,
    pub activated_at_ms: u64,
    pub deployment_space: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GraphRetention {
    pub graph_id: String,
    pub owner_kind: String,
    pub owner_id: String,
    pub ref_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GraphRevocation {
    pub graph_id: String,
    pub revoked_at_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GraphPinRequirement {
    pub run_id: String,
    pub graph_id: String,
    pub ref_id: String,
}

pub struct PluginControlStore<'a> {
    persistence: &'a GatewayPersistence,
}

impl<'a> PluginControlStore<'a> {
    pub fn new(persistence: &'a GatewayPersistence) -> Self {
        Self { persistence }
    }

    pub fn store_lock(&self, lock: &GraphLock) -> Result<StoreLockReceipt, PluginControlError> {
        let document = validated_document(lock)?;
        let encoded =
            serde_json::to_string(&document).map_err(|_| PluginControlError::invalid())?;
        if encoded.len() > MAX_LOCK_BYTES {
            return Err(PluginControlError::invalid());
        }
        match self.load_lock(&lock.graph_id) {
            Ok(existing) if existing.lock == *lock => {
                return Ok(StoreLockReceipt {
                    graph_id: lock.graph_id.clone(),
                    idempotent: true,
                });
            }
            Ok(_) => return Err(PluginControlError::conflict()),
            Err(err) if err.code == "plugin_graph_missing" => {}
            Err(err) => return Err(err),
        }
        let refs = refs_of(lock);
        self.command(
            "plugin.lock_put",
            &json!({
                "graph_id": lock.graph_id,
                "lock_json": encoded,
                "packages_json": serde_json::to_string(&refs).map_err(|_| PluginControlError::invalid())?,
                "package_count": refs.len(),
                "now_ms": now_ms(),
                "failpoint": self.failpoint(),
            }),
        )?;
        Ok(StoreLockReceipt {
            graph_id: lock.graph_id.clone(),
            idempotent: false,
        })
    }

    pub fn load_lock(&self, graph_id: &str) -> Result<ValidatedLockMetadata, PluginControlError> {
        let data = self.command("plugin.lock_get", &json!({ "graph_id": graph_id }))?;
        let rows = storage_rows(&data)?;
        let Some(row) = rows.first() else {
            return Err(PluginControlError::missing_graph());
        };
        let encoded = text_at(row, 0)?;
        let lock = parse_lock(&encoded)?;
        if lock.graph_id != graph_id {
            return Err(PluginControlError::invalid());
        }
        let stored_refs = self.package_refs(graph_id)?;
        if stored_refs != refs_of(&lock) {
            return Err(PluginControlError::missing_ref());
        }
        Ok(ValidatedLockMetadata { lock })
    }

    /// Verifies the active graph candidate's exact lock and package references
    /// together with revocation, before capturing executable code.
    pub(crate) fn load_admission_lock(
        &self,
        graph_id: &str,
    ) -> Result<ValidatedLockMetadata, PluginControlError> {
        let data = self.command("plugin.admission_lock_get", &json!({"graph_id": graph_id}))?;
        let rows = storage_rows(&data)?;
        let [row] = rows.as_slice() else {
            return Err(PluginControlError::unavailable());
        };
        match int_at(row, 0)? {
            0 => {}
            1 => {
                return Err(PluginControlError::new(
                    "plugin_graph_revoked",
                    "plugin graph is revoked",
                ));
            }
            _ => return Err(PluginControlError::unavailable()),
        }
        let encoded = text_at(row, 1)?;
        if encoded.is_empty() {
            return Err(PluginControlError::missing_graph());
        }
        let lock = parse_lock(&encoded)?;
        if lock.graph_id != graph_id {
            return Err(PluginControlError::invalid());
        }
        let refs: Vec<[String; 4]> = serde_json::from_str(&text_at(row, 2)?)
            .map_err(|_| PluginControlError::unavailable())?;
        let stored_refs: Vec<_> = refs
            .into_iter()
            .map(
                |[package_id, version, kind, artifact_id]| PackageArtifactRef {
                    package_id,
                    version,
                    kind,
                    artifact_id,
                },
            )
            .collect();
        if stored_refs != refs_of(&lock) {
            return Err(PluginControlError::missing_ref());
        }
        Ok(ValidatedLockMetadata { lock })
    }

    /// Reads two stored, validated locks. The result is not an activation permit.
    pub fn permission_diff(
        &self,
        previous_graph_id: &str,
        candidate_graph_id: &str,
    ) -> Result<PermissionDiff, PluginControlError> {
        let previous = self.load_lock(previous_graph_id)?;
        let candidate = self.load_lock(candidate_graph_id)?;
        compare_graph_permissions(&previous.lock, &candidate.lock).map_err(|_| {
            PluginControlError::new(
                "plugin_diff_budget_exceeded",
                "plugin permission diff exceeds comparison budget",
            )
        })
    }

    pub fn list_locks(&self) -> Result<Vec<String>, PluginControlError> {
        let data = self.command("plugin.lock_list", &json!({}))?;
        storage_rows(&data)?
            .iter()
            .map(|row| text_at(row, 0))
            .collect()
    }

    /// Reads the live retention slot for one graph through the production command.
    pub fn retained(&self, graph_id: &str) -> Result<Vec<GraphRetention>, PluginControlError> {
        let data = self.command("plugin.retention_get", &json!({ "graph_id": graph_id }))?;
        storage_rows(&data)?
            .iter()
            .map(|row| {
                Ok(GraphRetention {
                    graph_id: text_at(row, 0)?,
                    owner_kind: text_at(row, 1)?,
                    owner_id: text_at(row, 2)?,
                    ref_id: text_at(row, 3)?,
                })
            })
            .collect()
    }

    pub fn package_refs(
        &self,
        graph_id: &str,
    ) -> Result<Vec<PackageArtifactRef>, PluginControlError> {
        let data = self.command("plugin.ref_list", &json!({ "graph_id": graph_id }))?;
        storage_rows(&data)?
            .iter()
            .map(|row| {
                Ok(PackageArtifactRef {
                    package_id: text_at(row, 0)?,
                    version: text_at(row, 1)?,
                    kind: text_at(row, 2)?,
                    artifact_id: text_at(row, 3)?,
                })
            })
            .collect()
    }

    /// Crate-private legacy activation for a deployment with no
    /// deployment space configured anywhere: no in-memory plugin-control
    /// binding and no durable binding row. This is not a public entry
    /// point. The storage transaction still refuses the write whenever
    /// a binding row exists or the pointer carries a non-empty space at
    /// transaction time, so a first bind committed in the window before
    /// the transaction executes cannot be bypassed. Production callers
    /// that have a configured or durable space must use
    /// `activate_for_space` instead.
    pub(crate) fn activate_unconfigured(
        &self,
        graph_id: &str,
        expected_generation: u64,
        refs: &[PackageArtifactRef],
    ) -> Result<ActivationPointer, PluginControlError> {
        self.activate_inner(graph_id, expected_generation, refs, None, None)
    }

    /// Activation bound to one durable deployment space: the storage
    /// transaction refuses to write history or the pointer when the stored
    /// binding (or a space-carrying pointer) names another space. An empty
    /// space is never a valid bound activation and is refused here before
    /// any storage command is issued.
    pub fn activate_for_space(
        &self,
        graph_id: &str,
        expected_generation: u64,
        refs: &[PackageArtifactRef],
        deployment_space: &str,
    ) -> Result<ActivationPointer, PluginControlError> {
        if deployment_space.is_empty() {
            self.persistence.abort_plugin_control_precommit_gate();
            return Err(PluginControlError::deployment_space_mismatch());
        }
        self.activate_inner(
            graph_id,
            expected_generation,
            refs,
            None,
            Some(deployment_space.to_string()),
        )
    }

    /// Receipt activation bound to one durable deployment space. The
    /// receipt row is written in the same `plugin.activate` transaction
    /// only when the history and pointer writes succeed, keyed by the
    /// canonical request key, so a lost acknowledgement is resolved by
    /// reading that row by key only. There is no unspaced receipt
    /// activation entry point.
    #[allow(clippy::too_many_arguments)]
    pub fn activate_with_receipt_for_space(
        &self,
        graph_id: &str,
        expected_generation: u64,
        refs: &[PackageArtifactRef],
        receipt_key: &str,
        receipt_fingerprint: &str,
        receipt_approval_id: &str,
        receipt: &Value,
        deployment_space: &str,
    ) -> Result<ActivationPointer, PluginControlError> {
        if deployment_space.is_empty() {
            self.persistence.abort_plugin_control_precommit_gate();
            return Err(PluginControlError::deployment_space_mismatch());
        }
        self.activate_inner(
            graph_id,
            expected_generation,
            refs,
            Some((
                receipt_key.to_string(),
                receipt_fingerprint.to_string(),
                receipt_approval_id.to_string(),
                receipt.clone(),
            )),
            Some(deployment_space.to_string()),
        )
    }

    /// Reads the durable publication receipt for one canonical request key.
    /// Absence is `Ok(None)`; a present receipt is returned exactly as stored
    /// and is never inferred from the activation pointer.
    pub fn publish_receipt(
        &self,
        receipt_key: &str,
    ) -> Result<Option<PublishReceipt>, PluginControlError> {
        let data = self.command(
            "plugin.publish_receipt_get",
            &json!({ "receipt_key": receipt_key }),
        )?;
        let rows = storage_rows(&data)?;
        let Some(row) = rows.first() else {
            return Ok(None);
        };
        let fingerprint = text_at(row, 0)?;
        let approval_id = text_at(row, 1)?;
        let encoded = text_at(row, 2)?;
        let state = text_at(row, 3)?;
        if state != "completed" {
            return Err(PluginControlError::unavailable());
        }
        let receipt: Value =
            serde_json::from_str(&encoded).map_err(|_| PluginControlError::unavailable())?;
        Ok(Some(PublishReceipt {
            fingerprint,
            approval_id,
            receipt,
        }))
    }

    fn activate_inner(
        &self,
        graph_id: &str,
        expected_generation: u64,
        refs: &[PackageArtifactRef],
        receipt: Option<(String, String, String, Value)>,
        deployment_space: Option<String>,
    ) -> Result<ActivationPointer, PluginControlError> {
        let attempt = self.persistence.begin_plugin_activate_receipt_attempt();
        let loaded = match self.load_lock(graph_id) {
            Ok(loaded) => loaded,
            Err(err) => {
                self.persistence.abort_plugin_control_precommit_gate();
                return Err(err);
            }
        };
        if !same_refs(&refs_of(&loaded.lock), refs) {
            self.persistence.abort_plugin_control_precommit_gate();
            return Err(PluginControlError::missing_ref());
        }
        let current = match self.activation() {
            Ok(current) => current,
            Err(err) => {
                self.persistence.abort_plugin_control_precommit_gate();
                return Err(err);
            }
        };
        if current.generation != expected_generation {
            self.persistence.abort_plugin_control_precommit_gate();
            return Err(PluginControlError::activation_conflict());
        }
        self.persistence
            .enter_plugin_control_precommit_gate()
            .map_err(map_storage)?;
        let next = expected_generation.saturating_add(1);
        let now = now_ms();
        let (receipt_key, receipt_fingerprint, receipt_approval_id, receipt_json) = match &receipt {
            Some((key, fingerprint, approval_id, document)) => (
                json!(key),
                json!(fingerprint),
                json!(approval_id),
                json!(serde_json::to_string(document).map_err(|_| PluginControlError::invalid())?),
            ),
            None => (Value::Null, Value::Null, Value::Null, Value::Null),
        };
        let data = self.command(
            "plugin.activate",
            &json!({
                "graph_id": graph_id,
                "expected_generation": expected_generation,
                "packages_json": serde_json::to_string(refs).map_err(|_| PluginControlError::invalid())?,
                "package_count": refs.len(),
                "now_ms": now,
                "failpoint": self.failpoint(),
                "deployment_space": deployment_space,
                "receipt_key": receipt_key,
                "receipt_fingerprint": receipt_fingerprint,
                "receipt_approval_id": receipt_approval_id,
                "receipt_json": receipt_json,
            }),
        )?;
        attempt.run();
        let pointer = activation_receipt(&data)?;
        if pointer.graph_id != graph_id
            || pointer.generation != next
            || pointer.updated_at_ms != now
        {
            return Err(PluginControlError::unavailable());
        }
        Ok(pointer)
    }

    pub fn activation(&self) -> Result<ActivationPointer, PluginControlError> {
        let data = self.command("plugin.activation_get", &json!({}))?;
        let rows = storage_rows(&data)?;
        let Some(row) = rows.first() else {
            return Ok(ActivationPointer {
                graph_id: String::new(),
                generation: 0,
                updated_at_ms: 0,
                deployment_space: String::new(),
            });
        };
        Ok(ActivationPointer {
            graph_id: text_at(row, 0)?,
            generation: int_at(row, 1)?,
            updated_at_ms: int_at(row, 2)?,
            deployment_space: text_at(row, 3).unwrap_or_default(),
        })
    }

    /// The durable singleton deployment-space binding, if one was ever
    /// bound. `Ok(None)` means no binding row exists yet (a legacy store
    /// before its first bind).
    pub fn deployment_space(&self) -> Result<Option<String>, PluginControlError> {
        let data = self.command("plugin.deployment_space_get", &json!({}))?;
        let rows = storage_rows(&data)?;
        rows.first()
            .map(|row| text_at(row, 0))
            .transpose()
            .map(|space| space.filter(|space| !space.is_empty()))
    }

    /// Binds the singleton deployment space durably, backfilling legacy
    /// empty-space pointer/history rows on the first successful bind.
    /// Returns the space actually stored. When the store is already bound
    /// to another space, or an unbound store's pointer/history already
    /// carries another non-empty space, the storage transaction writes
    /// nothing (no binding row is inserted) and this returns
    /// `plugin_deployment_space_mismatch`.
    pub fn bind_deployment_space(&self, space: &str) -> Result<String, PluginControlError> {
        if space.is_empty() || space.len() > 128 {
            return Err(PluginControlError::invalid());
        }
        let data = self.command(
            "plugin.deployment_space_bind",
            &json!({ "deployment_space": space, "now_ms": now_ms() }),
        )?;
        data.get("deployment_space")
            .and_then(Value::as_str)
            .filter(|stored| !stored.is_empty())
            .map(ToOwned::to_owned)
            .ok_or_else(PluginControlError::unavailable)
    }

    pub fn activation_history_for_space(
        &self,
        deployment_space: &str,
    ) -> Result<Vec<ActivationHistoryEntry>, PluginControlError> {
        if deployment_space.is_empty() {
            return Err(PluginControlError::deployment_space_mismatch());
        }
        self.activation_history_query(deployment_space)
    }

    fn activation_history_query(
        &self,
        deployment_space: &str,
    ) -> Result<Vec<ActivationHistoryEntry>, PluginControlError> {
        let data = self.command(
            "plugin.activation_history",
            &json!({ "deployment_space": deployment_space }),
        )?;
        storage_rows(&data)?
            .iter()
            .map(|row| {
                Ok(ActivationHistoryEntry {
                    graph_id: text_at(row, 0)?,
                    generation: int_at(row, 1)?,
                    previous_graph_id: text_at(row, 2)?,
                    activated_at_ms: int_at(row, 3)?,
                    deployment_space: text_at(row, 4).unwrap_or_default(),
                })
            })
            .collect()
    }

    /// Exact committed history row for one generation. Rollback target
    /// verification uses this point query so a recent generation cannot be
    /// missed by the capped ascending full-history window.
    pub fn activation_history_entry_for_space(
        &self,
        generation: u64,
        deployment_space: &str,
    ) -> Result<Option<ActivationHistoryEntry>, PluginControlError> {
        if deployment_space.is_empty() {
            return Err(PluginControlError::deployment_space_mismatch());
        }
        self.activation_history_entry_query(generation, deployment_space)
    }

    fn activation_history_entry_query(
        &self,
        generation: u64,
        deployment_space: &str,
    ) -> Result<Option<ActivationHistoryEntry>, PluginControlError> {
        let generation = i64::try_from(generation).map_err(|_| PluginControlError::invalid())?;
        let data = self.command(
            "plugin.activation_history_entry",
            &json!({ "generation": generation, "deployment_space": deployment_space }),
        )?;
        let rows = storage_rows(&data)?;
        rows.first()
            .map(|row| {
                Ok(ActivationHistoryEntry {
                    graph_id: text_at(row, 0)?,
                    generation: int_at(row, 1)?,
                    previous_graph_id: text_at(row, 2)?,
                    activated_at_ms: int_at(row, 3)?,
                    deployment_space: text_at(row, 4).unwrap_or_default(),
                })
            })
            .transpose()
    }

    /// Bounded newest-first history window for status reporting. The
    /// storage side clamps the limit to its shared row cap.
    pub fn activation_history_recent_for_space(
        &self,
        limit: u64,
        deployment_space: &str,
    ) -> Result<Vec<ActivationHistoryEntry>, PluginControlError> {
        if deployment_space.is_empty() {
            return Err(PluginControlError::deployment_space_mismatch());
        }
        self.activation_history_recent_query(limit, deployment_space)
    }

    fn activation_history_recent_query(
        &self,
        limit: u64,
        deployment_space: &str,
    ) -> Result<Vec<ActivationHistoryEntry>, PluginControlError> {
        let limit = i64::try_from(limit.min(512)).map_err(|_| PluginControlError::invalid())?;
        let data = self.command(
            "plugin.activation_history_recent",
            &json!({ "limit": limit, "deployment_space": deployment_space }),
        )?;
        storage_rows(&data)?
            .iter()
            .map(|row| {
                Ok(ActivationHistoryEntry {
                    graph_id: text_at(row, 0)?,
                    generation: int_at(row, 1)?,
                    previous_graph_id: text_at(row, 2)?,
                    activated_at_ms: int_at(row, 3)?,
                    deployment_space: text_at(row, 4).unwrap_or_default(),
                })
            })
            .collect()
    }

    pub fn retain(&self, retention: &GraphRetention) -> Result<bool, PluginControlError> {
        if let Err(err) = validate_retention(retention) {
            self.persistence.abort_plugin_control_precommit_gate();
            return Err(err);
        }
        if let Err(err) = self.load_lock(&retention.graph_id) {
            self.persistence.abort_plugin_control_precommit_gate();
            return Err(err);
        }
        self.persistence
            .enter_plugin_retain_precommit_pause()
            .map_err(map_storage)?;
        self.persistence
            .enter_plugin_control_precommit_gate()
            .map_err(map_storage)?;
        let data = self.command(
            "plugin.retain",
            &retention_payload(retention, self.failpoint()),
        )?;
        data.get("idempotent")
            .and_then(Value::as_bool)
            .ok_or_else(PluginControlError::unavailable)
    }

    pub fn release(&self, retention: &GraphRetention) -> Result<(), PluginControlError> {
        validate_retention(retention)?;
        self.command(
            "plugin.release",
            &retention_payload(retention, self.failpoint()),
        )?;
        Ok(())
    }

    /// Revoke one supported graph; shared package identity does not widen the
    /// revocation to any other graph. Embedding-owned graphs use the original
    /// path; every verified narrow topology that `SupportedManagedTopology`
    /// accepts for activation and execution also revokes here: the phase-A
    /// tool plus pure-leaf star, the S1/S2 delegation link, and the solo
    /// signed stateless tool. A `ToolExtensions` graph (embedding tool plus
    /// pure leaf extensions, the shape `plugin_evolution` publishes) revokes
    /// through its own independent validation below, which re-checks lock
    /// integrity, every verified package capture, graph/package identity,
    /// empty edges and every locked extension descriptor against its
    /// artifact. Revocation tombstones the graph id only and never grants
    /// execution: the manifest and sources are re-verified at prepare time
    /// before anything runs, and `SupportedManagedTopology` still refuses
    /// `ToolExtensions` for execution.
    pub fn revoke_graph(
        &self,
        packages: &super::PackageStore,
        graph_id: &str,
    ) -> Result<GraphRevocation, PluginControlError> {
        let loaded = self.load_lock(graph_id)?;
        let tool_id = match &loaded.lock.harness_selection {
            super::HarnessSelection::ToolOnly { tool_package }
            | super::HarnessSelection::ToolExtensions { tool_package, .. }
            | super::HarnessSelection::ContextPrompt { tool_package, .. } => tool_package,
            super::HarnessSelection::Unselected => return Err(PluginControlError::invalid()),
        };
        let package = loaded
            .lock
            .packages
            .iter()
            .find(|p| &p.id == tool_id)
            .ok_or_else(PluginControlError::invalid)?;
        let installed = packages
            .read_installed(&package.artifact_id)
            .map_err(|_| PluginControlError::invalid())?;
        // Verified capture of every locked package for the shared supported-
        // topology predicate (leaf star, S1/S2 delegation, solo signed tool)
        // and for the ToolExtensions revocation predicate below.
        let installed_selected: Vec<super::store::InstalledPackage> = loaded
            .lock
            .packages
            .iter()
            .map(|locked| packages.read_installed(&locked.artifact_id))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| PluginControlError::invalid())?;
        let selected_refs: Vec<&super::store::InstalledPackage> =
            installed_selected.iter().collect();
        let supported_topology = installed.manifest.id == package.id
            && super::SupportedManagedTopology::validate(&loaded.lock, &installed, &selected_refs)
                .is_some();
        let tool_extensions_topology = installed.manifest.id == package.id
            && validate_tool_extensions_for_revocation(&loaded.lock, &installed, &selected_refs);
        if !supported_topology && !tool_extensions_topology {
            return Err(PluginControlError::invalid());
        }
        if installed.trust == super::PackageTrust::EmbeddingOwnedBuiltin {
            if package.id != crate::runtime::native_tools::EMBEDDING_PACKAGE_ID {
                return Err(PluginControlError::invalid());
            }
        } else if installed.trust != super::PackageTrust::AcceptedPublisher {
            return Err(PluginControlError::invalid());
        }
        let data = self.command(
            "plugin.graph_revoke",
            &json!({"graph_id":graph_id,"now_ms":now_ms(),"failpoint":self.failpoint()}),
        )?;
        let rows = storage_rows(&data)?;
        let row = rows.first().ok_or_else(PluginControlError::unavailable)?;
        let fact = GraphRevocation {
            graph_id: text_at(row, 0)?,
            revoked_at_ms: int_at(row, 1)?,
        };
        if fact.graph_id != graph_id {
            return Err(PluginControlError::unavailable());
        }
        // The durable tombstone is committed: every registered same-store
        // Native owner is notified through the store-scoped weak listener set.
        // This is the public API path itself, so a second store object opened on
        // the same persistence cannot bypass the notification.
        self.persistence
            .managed_revoke_listeners()
            .notify(&fact.graph_id);
        Ok(fact)
    }

    pub fn graph_revocation(
        &self,
        graph_id: &str,
    ) -> Result<Option<GraphRevocation>, PluginControlError> {
        let data = self.command("plugin.graph_revocation_get", &json!({"graph_id":graph_id}))?;
        storage_rows(&data)?
            .first()
            .map(|row| {
                Ok(GraphRevocation {
                    graph_id: text_at(row, 0)?,
                    revoked_at_ms: int_at(row, 1)?,
                })
            })
            .transpose()
    }

    /// Execution-guard typed read of the exact sealed graph revocation. The
    /// query runs under the original run cancellation with the existing
    /// remaining-deadline bound; any query failure is fail-closed by the
    /// caller, and a row for a different graph never authorizes this one.
    pub(crate) fn graph_revocation_for_execution(
        &self,
        graph_id: &str,
        cancel: &crate::RunCancellation,
    ) -> Result<Option<GraphRevocation>, PluginControlError> {
        let data = self
            .persistence
            .plugin_control_command_for_execution(
                "plugin.graph_revocation_get",
                &json!({"graph_id":graph_id}),
                cancel,
            )
            .map_err(map_storage)?;
        storage_rows(&data)?
            .first()
            .map(|row| {
                let fact = GraphRevocation {
                    graph_id: text_at(row, 0)?,
                    revoked_at_ms: int_at(row, 1)?,
                };
                if fact.graph_id != graph_id {
                    return Err(PluginControlError::unavailable());
                }
                Ok(fact)
            })
            .transpose()
    }

    pub fn pin_requirement_for_run(
        &self,
        run_id: &str,
    ) -> Result<Option<GraphPinRequirement>, PluginControlError> {
        let data = self.command("plugin.pin_requirement_get", &json!({"owner_id":run_id}))?;
        storage_rows(&data)?
            .first()
            .map(|row| {
                if text_at(row, 3)? != "required" {
                    return Err(PluginControlError::unavailable());
                }
                Ok(GraphPinRequirement {
                    run_id: text_at(row, 0)?,
                    graph_id: text_at(row, 1)?,
                    ref_id: text_at(row, 2)?,
                })
            })
            .transpose()
    }

    pub(crate) fn harness_binding_matches(
        &self,
        owner: &crate::effects::ManagedOwnerScope,
        code: &crate::effects::ManagedCodeIdentity,
        branch: &crate::effects::ManagedWorkspaceIdentity,
        epoch: u64,
        deadline: u64,
    ) -> Result<bool, PluginControlError> {
        let data=self.command("plugin.harness_binding_matches",&json!({"owner_id":owner.run_id,"profile":owner.profile,"session_id":owner.session_id,"workspace_id":branch.workspace_id,"branch_id":branch.branch_id,"epoch":epoch,"deadline_ms":deadline,"graph_id":code.graph_id,"ref_id":code.graph_ref_id}))?;
        Ok(!storage_rows(&data)?.is_empty())
    }

    pub fn pin_for_run(&self, owner_id: &str) -> Result<Value, PluginControlError> {
        self.command("plugin.pin_for_owner", &json!({ "owner_id": owner_id }))
    }

    pub fn collect_unreferenced(&self) -> Result<Vec<String>, PluginControlError> {
        let data = self.command("plugin.collect", &json!({ "failpoint": self.failpoint() }))?;
        let mut collected = Vec::new();
        for row in storage_rows(&data)? {
            let graph_id = text_at(&row, 0)?;
            match self.load_lock(&graph_id) {
                Err(err) if err.code == "plugin_graph_missing" => collected.push(graph_id),
                Err(err) => return Err(err),
                Ok(_) => {}
            }
        }
        Ok(collected)
    }

    fn command(&self, op: &str, payload: &Value) -> Result<Value, PluginControlError> {
        self.persistence
            .plugin_control_command(op, payload)
            .map_err(map_storage)
    }

    fn command_for_proof(
        &self,
        op: &str,
        payload: &Value,
        budget_until: Option<std::time::Instant>,
    ) -> Result<Value, PluginControlError> {
        self.persistence
            .plugin_control_command_for_proof(op, payload, budget_until)
            .map_err(map_storage)
    }

    pub(crate) fn pin_for_run_for_proof(
        &self,
        owner_id: &str,
        budget_until: Option<std::time::Instant>,
    ) -> Result<Value, PluginControlError> {
        self.command_for_proof(
            "plugin.pin_for_owner",
            &json!({ "owner_id": owner_id }),
            budget_until,
        )
    }

    pub(crate) fn pin_requirement_for_run_for_proof(
        &self,
        run_id: &str,
        budget_until: Option<std::time::Instant>,
    ) -> Result<Option<GraphPinRequirement>, PluginControlError> {
        let data = self.command_for_proof(
            "plugin.pin_requirement_get",
            &json!({"owner_id": run_id}),
            budget_until,
        )?;
        storage_rows(&data)?
            .first()
            .map(|row| {
                if text_at(row, 3)? != "required" {
                    return Err(PluginControlError::unavailable());
                }
                Ok(GraphPinRequirement {
                    run_id: text_at(row, 0)?,
                    graph_id: text_at(row, 1)?,
                    ref_id: text_at(row, 2)?,
                })
            })
            .transpose()
    }

    pub(crate) fn harness_binding_matches_for_proof(
        &self,
        owner: &crate::effects::ManagedOwnerScope,
        code: &crate::effects::ManagedCodeIdentity,
        branch: &crate::effects::ManagedWorkspaceIdentity,
        epoch: u64,
        deadline: u64,
        budget_until: Option<std::time::Instant>,
    ) -> Result<bool, PluginControlError> {
        let data = self.command_for_proof(
            "plugin.harness_binding_matches",
            &json!({"owner_id":owner.run_id,"profile":owner.profile,"session_id":owner.session_id,"workspace_id":branch.workspace_id,"branch_id":branch.branch_id,"epoch":epoch,"deadline_ms":deadline,"graph_id":code.graph_id,"ref_id":code.graph_ref_id}),
            budget_until,
        )?;
        Ok(!storage_rows(&data)?.is_empty())
    }

    fn failpoint(&self) -> &'static str {
        if self.persistence.take_plugin_control_failpoint() {
            "after_partial_write"
        } else {
            ""
        }
    }
}

/// Independent revocation predicate for a `ToolExtensions` graph. This does
/// not widen execution: `SupportedManagedTopology::validate` still refuses
/// this selection, and prepare re-verifies every package before anything
/// runs. Revocation itself only tombstones the graph id, so the predicate
/// mirrors the resolution-time shape exactly: the embedding-owned tool plus
/// one to `MAX_EXTENSIONS` pure leaf extensions, no edges, no dependencies,
/// every locked package row identical to its verified capture, and every
/// locked extension descriptor identical to the descriptor its artifact
/// captures. Anything else refuses revocation through this path.
fn validate_tool_extensions_for_revocation(
    lock: &GraphLock,
    tool: &super::store::InstalledPackage,
    selected: &[&super::store::InstalledPackage],
) -> bool {
    use std::collections::BTreeSet;
    let super::resolve::HarnessSelection::ToolExtensions {
        tool_package,
        extensions,
    } = &lock.harness_selection
    else {
        return false;
    };
    if tool_package != crate::runtime::native_tools::EMBEDDING_PACKAGE_ID
        || tool.manifest.id != *tool_package
        || tool.trust != super::PackageTrust::EmbeddingOwnedBuiltin
        || extensions.is_empty()
        || extensions.len() > super::extension::MAX_EXTENSIONS
        || !lock.edges.is_empty()
        || lock.packages.len() != extensions.len() + 1
        || lock
            .packages
            .iter()
            .filter(|package| package.id == *tool_package)
            .count()
            != 1
    {
        return false;
    }
    // Every locked package row must be the verified capture selected for
    // this graph, with no dependencies that would imply an unsupported edge.
    for locked in &lock.packages {
        let Some(installed) = selected
            .iter()
            .copied()
            .find(|package| package.manifest.id == locked.id)
        else {
            return false;
        };
        if installed.artifact_id != locked.artifact_id
            || installed.manifest.version != locked.version
            || installed.manifest.kind != locked.kind
            || !installed.manifest.dependencies.is_empty()
        {
            return false;
        }
    }
    let mut seen_names = BTreeSet::new();
    let mut seen_packages = BTreeSet::new();
    for extension in extensions {
        if extension.package_id == *tool_package
            || !seen_names.insert(extension.name.clone())
            || !seen_packages.insert(extension.package_id.clone())
        {
            return false;
        }
        let Some(package) = selected
            .iter()
            .copied()
            .find(|package| package.manifest.id == extension.package_id)
        else {
            return false;
        };
        let Some(locked) = lock
            .packages
            .iter()
            .find(|package| package.id == extension.package_id)
        else {
            return false;
        };
        if extension.artifact_id != locked.artifact_id
            || extension.artifact_id != package.artifact_id
            || package.trust == super::PackageTrust::EmbeddingOwnedBuiltin
        {
            return false;
        }
        let Ok((name, description, parameters)) =
            super::extension::validate_pure_extension(package)
        else {
            return false;
        };
        if extension.name != name
            || extension.description != description
            || extension.parameters != parameters
            || extension.entry != package.manifest.entry.path
            || extension.export != package.manifest.entry.export
        {
            return false;
        }
        // The locked closure must carry the extension entry with no effects,
        // exactly as the pure-extension manifest declares.
        if !lock
            .closure
            .iter()
            .any(|item| item.package == extension.package_id && item.entry == extension.export)
        {
            return false;
        }
        if lock
            .closure
            .iter()
            .filter(|item| item.package == extension.package_id)
            .any(|item| !item.effects.is_empty())
        {
            return false;
        }
    }
    true
}

fn activation_receipt(data: &Value) -> Result<ActivationPointer, PluginControlError> {
    Ok(ActivationPointer {
        graph_id: data
            .get("graph_id")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned)
            .ok_or_else(PluginControlError::unavailable)?,
        generation: json_u64(data.get("generation"))?,
        updated_at_ms: json_u64(data.get("updated_at_ms"))?,
        deployment_space: data
            .get("deployment_space")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string(),
    })
}

fn json_u64(value: Option<&Value>) -> Result<u64, PluginControlError> {
    value
        .and_then(Value::as_u64)
        .or_else(|| {
            value
                .and_then(Value::as_i64)
                .and_then(|item| u64::try_from(item).ok())
        })
        .ok_or_else(PluginControlError::unavailable)
}

fn retention_payload(retention: &GraphRetention, failpoint: &str) -> Value {
    json!({
        "graph_id": retention.graph_id,
        "owner_kind": retention.owner_kind,
        "owner_id": retention.owner_id,
        "ref_id": retention.ref_id,
        "now_ms": now_ms(),
        "failpoint": failpoint,
    })
}

fn validated_document(lock: &GraphLock) -> Result<Value, PluginControlError> {
    let document = lock.schema_value();
    validate_lock(&document).map_err(|_| PluginControlError::invalid())?;
    let parsed =
        GraphLock::from_schema_value(document).map_err(|_| PluginControlError::invalid())?;
    if parsed != *lock {
        return Err(PluginControlError::invalid());
    }
    parsed
        .validate_persisted()
        .map_err(|_| PluginControlError::invalid())?;
    Ok(lock.schema_value())
}

fn parse_lock(encoded: &str) -> Result<GraphLock, PluginControlError> {
    if encoded.len() > MAX_LOCK_BYTES {
        return Err(PluginControlError::invalid());
    }
    let document = serde_json::from_str(encoded).map_err(|_| PluginControlError::invalid())?;
    validate_lock(&document).map_err(|_| PluginControlError::invalid())?;
    let lock = GraphLock::from_schema_value(document).map_err(|_| PluginControlError::invalid())?;
    lock.validate_persisted()
        .map_err(|_| PluginControlError::invalid())?;
    Ok(lock)
}

fn refs_of(lock: &GraphLock) -> Vec<PackageArtifactRef> {
    lock.packages
        .iter()
        .map(|package| PackageArtifactRef {
            package_id: package.id.clone(),
            version: package.version.clone(),
            kind: package.kind.clone(),
            artifact_id: package.artifact_id.clone(),
        })
        .collect()
}

fn validate_retention(retention: &GraphRetention) -> Result<(), PluginControlError> {
    if retention.owner_kind != "run" && retention.owner_kind != "checkpoint" {
        return Err(PluginControlError::invalid_ref());
    }
    if !plain_id(&retention.graph_id)
        || !plain_id(&retention.owner_id)
        || !plain_id(&retention.ref_id)
    {
        return Err(PluginControlError::invalid_ref());
    }
    Ok(())
}

fn plain_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_ID_BYTES
        && !value.contains('/')
        && !value.contains('\\')
        && !value.contains("..")
        && value.chars().all(|item| !item.is_control())
}

fn storage_rows(data: &Value) -> Result<Vec<Vec<Value>>, PluginControlError> {
    crate::sqlite_storage_rows::sqlite_storage_rows(data)
        .map_err(|_| PluginControlError::unavailable())
}

fn text_at(row: &[Value], index: usize) -> Result<String, PluginControlError> {
    row.get(index)
        .and_then(Value::as_str)
        .map(ToOwned::to_owned)
        .ok_or_else(PluginControlError::unavailable)
}

fn int_at(row: &[Value], index: usize) -> Result<u64, PluginControlError> {
    row.get(index)
        .and_then(Value::as_u64)
        .or_else(|| {
            row.get(index)
                .and_then(Value::as_i64)
                .and_then(|value| u64::try_from(value).ok())
        })
        .ok_or_else(PluginControlError::unavailable)
}

fn map_storage(err: crate::gateway::store::StorageError) -> PluginControlError {
    match err.code.as_str() {
        "plugin_lock_conflict" => PluginControlError::conflict(),
        "plugin_lock_invalid" => PluginControlError::invalid(),
        "plugin_graph_missing" => PluginControlError::missing_graph(),
        "plugin_package_ref_missing" => PluginControlError::missing_ref(),
        "plugin_activation_conflict" => PluginControlError::activation_conflict(),
        "plugin_graph_revoked" => {
            PluginControlError::new("plugin_graph_revoked", "plugin graph is revoked")
        }
        "plugin_graph_pin_required" => {
            PluginControlError::new("plugin_graph_pin_required", "tool graph pin is required")
        }
        "plugin_ref_invalid" => PluginControlError::invalid_ref(),
        "plugin_deployment_space_mismatch" => PluginControlError::deployment_space_mismatch(),
        crate::gateway::store::PLUGIN_CONTROL_FIXTURE_ABORTED => {
            PluginControlError::fixture_aborted()
        }
        crate::gateway::store::PLUGIN_CONTROL_FIXTURE_TIMEOUT => {
            PluginControlError::fixture_timeout()
        }
        crate::gateway::store::PLUGIN_CONTROL_FIXTURE_CLOSED => {
            PluginControlError::fixture_closed()
        }
        _ => PluginControlError::unavailable(),
    }
}

fn same_refs(left: &[PackageArtifactRef], right: &[PackageArtifactRef]) -> bool {
    let mut left = left.to_vec();
    let mut right = right.to_vec();
    left.sort_by(|left, right| left.package_id.cmp(&right.package_id));
    right.sort_by(|left, right| left.package_id.cmp(&right.package_id));
    left == right
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod t14_lock_budget_tests {
    use super::*;

    #[test]
    fn t14_lock_decode_exact_256k_and_one_over() {
        let root = std::path::PathBuf::from(std::env::var("RUSTSCRIPT_AGENT_TEST_TMP").unwrap())
            .join(format!("t195-lock-budget-{}", uuid::Uuid::new_v4()));
        let store = crate::plugins::PackageStore::open(root).unwrap();
        store.bind_policy(&crate::plugins::InstallAuthorization {
            admin: false,
            accepted_publishers: vec![],
            unsigned_dev_space: None,
        });
        store.install_embedding_owned().unwrap();
        let lock = store
            .resolve(&crate::plugins::ResolveRequest {
                roots: vec![crate::plugins::PackageRequirement {
                    id: crate::runtime::native_tools::EMBEDDING_PACKAGE_ID.into(),
                    version: "1.0.0".into(),
                }],
                host_runtime: crate::plugins::HOST_RUNTIME.into(),
                harness_selection: crate::plugins::HarnessSelectionRequest::ToolOnly {
                    tool_package: crate::runtime::native_tools::EMBEDDING_PACKAGE_ID.into(),
                },
            })
            .unwrap();
        let mut encoded = serde_json::to_string(&lock.schema_value()).unwrap();
        assert!(encoded.len() < MAX_LOCK_BYTES);
        // The closed canonical producer does not emit padding. This is the
        // real private decoder bound, using valid JSON whitespace and the
        // unchanged valid lock, not an invented end-to-end policy graph.
        encoded.push_str(&" ".repeat(MAX_LOCK_BYTES - encoded.len()));
        assert_eq!(encoded.len(), 262144);
        assert_eq!(parse_lock(&encoded).unwrap(), lock);
        encoded.push(' ');
        assert_eq!(encoded.len(), 262145);
        assert_eq!(
            parse_lock(&encoded).unwrap_err().code,
            "plugin_lock_invalid"
        );
    }
}

#[cfg(test)]
mod first_spaced_backfill_tests {
    use super::*;

    /// Regression: `activate_unconfigured` commits generation 1 with the
    /// empty deployment space and no binding row; the first
    /// `activate_for_space("s1")` must then bind `s1` and backfill that
    /// generation in the same transaction, so both history rows belong
    /// to `s1`, generation 1 stays an exact rollback target with its
    /// graph/generation/time untouched (only the space changes), a
    /// foreign-space activation afterwards refuses with zero writes, and
    /// empty-space reads are refused once bound. While still unbound,
    /// a non-empty history read returns the suppressed empty set.
    #[test]
    fn unconfigured_then_first_spaced_activation_backfills_empty_space_history() {
        let root = std::path::PathBuf::from(std::env::var("RUSTSCRIPT_AGENT_TEST_TMP").unwrap())
            .join(format!("control-store-backfill-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let persistence = crate::GatewayPersistence::open(
            &crate::AgentGatewayConfig::default(),
            &root.join("state.sqlite"),
        )
        .unwrap();
        let packages = crate::plugins::PackageStore::open(root.join("packages")).unwrap();
        packages.bind_policy(&crate::plugins::InstallAuthorization {
            admin: false,
            accepted_publishers: vec![],
            unsigned_dev_space: None,
        });
        packages.install_embedding_owned().unwrap();
        let lock = packages
            .resolve(&crate::plugins::ResolveRequest {
                roots: vec![crate::plugins::PackageRequirement {
                    id: crate::runtime::native_tools::EMBEDDING_PACKAGE_ID.into(),
                    version: "1.0.0".into(),
                }],
                host_runtime: crate::plugins::HOST_RUNTIME.into(),
                harness_selection: crate::plugins::HarnessSelectionRequest::ToolOnly {
                    tool_package: crate::runtime::native_tools::EMBEDDING_PACKAGE_ID.into(),
                },
            })
            .unwrap();
        let control = PluginControlStore::new(&persistence);
        control.store_lock(&lock).unwrap();
        let refs = refs_of(&lock);

        let first = control
            .activate_unconfigured(&lock.graph_id, 0, &refs)
            .expect("unconfigured activation");
        assert_eq!(first.generation, 1);
        assert_eq!(first.deployment_space, "");
        assert_eq!(control.deployment_space().unwrap(), None);
        // Unbound store: a non-empty read is suppressed to the empty set.
        assert!(
            control
                .activation_history_for_space("s1")
                .unwrap()
                .is_empty(),
            "unbound non-empty read must stay suppressed"
        );
        assert_eq!(
            control.activation_history_entry_for_space(1, "s1").unwrap(),
            None,
            "unbound entry read must stay suppressed"
        );

        let second = control
            .activate_for_space(&lock.graph_id, 1, &refs, "s1")
            .expect("first spaced activation");
        assert_eq!(second.generation, 2);
        assert_eq!(second.deployment_space, "s1");
        assert_eq!(
            control.deployment_space().unwrap(),
            Some("s1".to_string()),
            "first spaced activation binds atomically"
        );

        let history = control.activation_history_for_space("s1").unwrap();
        assert_eq!(history.len(), 2, "both generations under s1: {history:?}");
        assert_eq!(history[0].graph_id, lock.graph_id);
        assert_eq!(history[0].generation, 1);
        assert_eq!(history[0].previous_graph_id, "");
        assert_eq!(
            history[0].activated_at_ms, first.updated_at_ms,
            "backfill preserves the original activation time"
        );
        assert_eq!(history[0].deployment_space, "s1");
        assert_eq!(history[1].graph_id, lock.graph_id);
        assert_eq!(history[1].generation, 2);
        assert_eq!(history[1].previous_graph_id, lock.graph_id);
        assert_eq!(history[1].activated_at_ms, second.updated_at_ms);
        assert_eq!(history[1].deployment_space, "s1");

        // Generation 1 remains an exact rollback target under `s1`.
        assert_eq!(
            control.activation_history_entry_for_space(1, "s1").unwrap(),
            Some(history[0].clone())
        );

        // Empty-space reads are refused once bound.
        for err in [
            control.activation_history_for_space("").unwrap_err(),
            control
                .activation_history_entry_for_space(1, "")
                .unwrap_err(),
            control
                .activation_history_recent_for_space(10, "")
                .unwrap_err(),
        ] {
            assert_eq!(err.code, "plugin_deployment_space_mismatch");
        }

        // A foreign-space activation refuses with zero writes.
        let foreign = control
            .activate_for_space(&lock.graph_id, 2, &refs, "other-space")
            .unwrap_err();
        assert_eq!(foreign.code, "plugin_deployment_space_mismatch");
        assert_eq!(control.deployment_space().unwrap(), Some("s1".to_string()));
        let pointer = control.activation().unwrap();
        assert_eq!(pointer.graph_id, lock.graph_id);
        assert_eq!(pointer.generation, 2);
        assert_eq!(pointer.deployment_space, "s1");
        assert_eq!(control.activation_history_for_space("s1").unwrap(), history);

        // The bound space still activates afterwards.
        let third = control
            .activate_for_space(&lock.graph_id, 2, &refs, "s1")
            .expect("bound space activates");
        assert_eq!(third.generation, 3);
        let final_history = control.activation_history_for_space("s1").unwrap();
        assert_eq!(final_history.len(), 3);
        assert_eq!(
            final_history[0], history[0],
            "generation 1 row never rewritten again"
        );
        persistence.shutdown();
    }
}
