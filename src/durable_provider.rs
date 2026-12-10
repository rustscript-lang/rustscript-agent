//! Service-scoped durable provider wrapper for production `run_worker`.
//!
//! `DurableProviderHost` sits outermost around the raw/accounting provider.
//! Fresh request: persist exactly one sanitized `model.requested` boundary
//! whose `attempt` matches the logical provider attempt about to run, then
//! call inner. Same-turn retry (pending recovery `Retry`): reuse that single
//! request-boundary row, set `attempt` from durable `model.failed.attempt`,
//! and do not append another `model.requested`. Completed canonical steps are
//! replayed without an inner call or turn metric. Pending retry-safe requests
//! retry the same logical turn without synthesizing an assistant step.
//! Persist failure prevents the provider call. Malformed `ok:true` envelopes
//! are never persisted as success.

use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

use serde_json::{Value as JsonValue, json};

use crate::auth::transport_failure::TransportFailureDetail;
use crate::domain::{LlmContentBlock, MAX_DURABLE_TEXT_CHARS, Usage};
use crate::events::EventCommitError;
use crate::metrics::Metrics;
use crate::runtime::agent_host::{provider_error_is_retryable, typed_fail};
use crate::runtime::cancellation::CancellationReason;
use crate::runtime::rss_runner::RunCancellation;
#[cfg(feature = "workspace-io-fault")]
use crate::service::ProviderBoundaryPhase;
use crate::service::{AgentService, PendingApprovalPreviewBinding, ProviderCommitOutcome};
use crate::{AgentProviderHost, ProviderPendingDecision};

fn shared_telegram_delivery(
    persistence: &crate::gateway::store::GatewayPersistence,
    session_id: &str,
) -> bool {
    let Ok(session) = persistence.session_get(session_id) else {
        return false;
    };
    let Some(row) = crate::sqlite_storage_rows::sqlite_storage_first_row(&session) else {
        return false;
    };
    let platform = row.get(2).and_then(JsonValue::as_str).unwrap_or("");
    let chat_id = row.get(4).and_then(JsonValue::as_str).unwrap_or("");
    let thread_id = row.get(5).and_then(JsonValue::as_str).unwrap_or("");
    let owner_id = row.get(6).and_then(JsonValue::as_str).unwrap_or("");
    platform == "telegram" && (!thread_id.is_empty() || chat_id != owner_id)
}

/// Counts actual inner provider calls. Turn metrics are recorded by
/// [`DurableProviderHost`] only after a fresh successful durable insert.
pub(crate) struct AccountingProvider {
    inner: Arc<dyn AgentProviderHost>,
    metrics: Arc<Metrics>,
}

impl AccountingProvider {
    pub(crate) fn new(inner: Arc<dyn AgentProviderHost>, metrics: Arc<Metrics>) -> Self {
        Self { inner, metrics }
    }
}

impl AgentProviderHost for AccountingProvider {
    fn call(&self, request: &JsonValue, cancellation: &RunCancellation) -> JsonValue {
        let envelope = self.inner.call(request, cancellation);
        let successful = envelope.get("ok").and_then(JsonValue::as_bool) == Some(true);
        let truncated = successful
            && envelope
                .get("response")
                .and_then(|response| response.get("truncated"))
                .and_then(JsonValue::as_bool)
                == Some(true);
        self.metrics.record_model_call();
        if truncated {
            self.metrics.record_truncation();
        }
        envelope
    }
}

/// Outermost production provider: persist/replay canonical steps per turn.
pub(crate) struct DurableProviderHost {
    service: AgentService,
    run_id: String,
    inner: Arc<dyn AgentProviderHost>,
    metrics: Arc<Metrics>,
    turn: AtomicU64,
}

/// Immutable public failure facts projected onto the durable `model.failed`
/// record.
pub(crate) struct ProviderFailureRecord<'a> {
    pub(crate) code: &'a str,
    pub(crate) status: Option<u64>,
    pub(crate) retryable: bool,
    pub(crate) detail: Option<TransportFailureDetail>,
}

/// Project only the two fixed transport facts admitted by the shared closed
/// vocabulary. A failure without an exact pair publishes no detail.
fn provider_failure_detail(error: &JsonValue) -> Option<TransportFailureDetail> {
    let phase = error.get("transport_phase").and_then(JsonValue::as_str)?;
    let category = error
        .get("transport_category")
        .and_then(JsonValue::as_str)?;
    TransportFailureDetail::admit(phase, category)
}

impl DurableProviderHost {
    pub(crate) fn new(
        service: AgentService,
        run_id: String,
        inner: Arc<dyn AgentProviderHost>,
        metrics: Arc<Metrics>,
    ) -> Self {
        Self {
            service,
            run_id,
            inner,
            metrics,
            turn: AtomicU64::new(1),
        }
    }

    fn persist_failed() -> JsonValue {
        typed_fail(
            "provider_step_persist_failed",
            "failed to persist provider step",
        )
    }

    fn map_commit_error(error: EventCommitError) -> JsonValue {
        match error {
            EventCommitError::Terminal => typed_fail("run_terminal", "run is terminal"),
            EventCommitError::Cancelled => typed_fail("cancelled", "run was cancelled"),
            EventCommitError::PersistFailed(_) => Self::persist_failed(),
            EventCommitError::PluginGraphRevoked => {
                typed_fail("plugin_graph_revoked", "plugin graph is revoked")
            }
            EventCommitError::PluginGraphPinRequired => {
                typed_fail("plugin_graph_pin_required", "tool graph pin is required")
            }
            EventCommitError::MissingParent => typed_fail(
                "missing_tool_parent",
                "tool result parent tool_call is missing",
            ),
            EventCommitError::Corrupt(_) => {
                typed_fail("corrupt_provider_step", "durable provider state is corrupt")
            }
        }
    }

    fn persist_classified_failure(
        &self,
        turn: u64,
        attempt: u64,
        envelope: &JsonValue,
    ) -> Result<(), EventCommitError> {
        let error = envelope.get("error").cloned().unwrap_or_else(|| json!({}));
        let code = error
            .get("code")
            .and_then(JsonValue::as_str)
            .unwrap_or("provider_error");
        let status = error.get("status").and_then(JsonValue::as_u64);
        let retryable = provider_error_is_retryable(&error);
        let detail = provider_failure_detail(&error);
        let record = ProviderFailureRecord {
            code,
            status,
            retryable,
            detail,
        };
        self.service
            .persist_provider_failure(&self.run_id, turn, attempt, &record)
    }

    fn advance_turn(&self) {
        self.turn.fetch_add(1, Ordering::SeqCst);
    }

    fn replay_completed(&self, turn: u64) -> Result<Option<JsonValue>, EventCommitError> {
        self.service.replay_provider_envelope(&self.run_id, turn)
    }
}

/// Fixed numeric projection of the six allowlisted `check_harness_run` error
/// codes for the post-return fixture observation. Any other code is 255. The
/// original string still returns through `typed_fail(code, code)` unchanged.
#[cfg(feature = "workspace-io-fault")]
fn harness_error_ordinal(code: &'static str) -> u8 {
    match code {
        "deadline_elapsed" => 0,
        "cancelled" => 1,
        "plugin_graph_pin_required" => 2,
        "plugin_graph_revoked" => 3,
        "harness_policy_selection_invalid" => 4,
        "plugin_artifact_unavailable" => 5,
        _ => 255,
    }
}

impl AgentProviderHost for DurableProviderHost {
    fn refresh_context(
        &self,
        context: &JsonValue,
        cancellation: &RunCancellation,
    ) -> Option<JsonValue> {
        Some(
            self.service
                .refresh_provider_context(&self.run_id, context, cancellation),
        )
    }

    fn approval_storage(
        &self,
        operation: &str,
        payload: &JsonValue,
        cancellation: &RunCancellation,
    ) -> JsonValue {
        if cancellation.deadline_passed() {
            return typed_fail("deadline_elapsed", "run deadline elapsed");
        }
        if cancellation.requested().is_some() {
            return typed_fail("cancelled", "run was cancelled");
        }
        if payload.get("run_id").and_then(JsonValue::as_str) != Some(self.run_id.as_str()) {
            return typed_fail(
                "approval_owner_mismatch",
                "approval run identity does not match",
            );
        }
        let Some(persistence) = self.service.persistence_handle() else {
            return typed_fail(
                "approval_storage_unavailable",
                "approval storage is unavailable",
            );
        };
        if operation == "request"
            && payload.get("tool_name").and_then(JsonValue::as_str) == Some("terminal")
            && (self.service.sealed_user_reviewer(&self.run_id)
                || self.service.sealed_auto_reviewer(&self.run_id))
            && payload
                .get("session_id")
                .and_then(JsonValue::as_str)
                .is_some_and(|session_id| shared_telegram_delivery(&persistence, session_id))
        {
            return typed_fail(
                "approval_terminal_uninformed",
                "terminal actions cannot be approved in this chat without an informed preview; no action was executed",
            );
        }
        let result = match operation {
            "request" => {
                let preview = payload
                    .get("owner_preview")
                    .and_then(JsonValue::as_str)
                    .ok_or_else(|| crate::gateway::store::StorageError {
                        code: "approval_preview_unavailable".to_string(),
                        message: "approval preview is unavailable".to_string(),
                    });
                preview.and_then(|preview| {
                    let session_id = payload
                        .get("session_id")
                        .and_then(JsonValue::as_str)
                        .ok_or_else(|| crate::gateway::store::StorageError {
                            code: "approval_session_invalid".to_string(),
                            message: "approval session is missing".to_string(),
                        })?;
                    let approval_id =
                        payload
                            .get("id")
                            .and_then(JsonValue::as_str)
                            .ok_or_else(|| crate::gateway::store::StorageError {
                                code: "approval_id_invalid".to_string(),
                                message: "approval id is missing".to_string(),
                            })?;
                    let tool_call_id = payload
                        .get("tool_call_id")
                        .and_then(JsonValue::as_str)
                        .ok_or_else(|| crate::gateway::store::StorageError {
                            code: "approval_call_invalid".to_string(),
                            message: "approval call is missing".to_string(),
                        })?;
                    let tool_name = payload
                        .get("tool_name")
                        .and_then(JsonValue::as_str)
                        .ok_or_else(|| crate::gateway::store::StorageError {
                            code: "approval_tool_invalid".to_string(),
                            message: "approval tool is missing".to_string(),
                        })?;
                    let risk_class = payload
                        .get("risk_class")
                        .and_then(JsonValue::as_str)
                        .ok_or_else(|| crate::gateway::store::StorageError {
                            code: "approval_risk_invalid".to_string(),
                            message: "approval risk is missing".to_string(),
                        })?;
                    let expires_at_ms = payload
                        .get("expires_at_ms")
                        .and_then(JsonValue::as_i64)
                        .ok_or_else(|| crate::gateway::store::StorageError {
                            code: "approval_expiry_invalid".to_string(),
                            message: "approval expiry is missing".to_string(),
                        })?;
                    let mut durable_payload = payload.clone();
                    let owner_argv_preview = payload
                        .get("owner_argv_preview")
                        .and_then(JsonValue::as_str)
                        .filter(|text| !text.trim().is_empty() && text.len() <= 2048)
                        .map(str::to_string);
                    if let Some(object) = durable_payload.as_object_mut() {
                        object.remove("owner_preview");
                        object.remove("owner_argv_preview");
                    }
                    let binding = PendingApprovalPreviewBinding::new(
                        session_id,
                        approval_id,
                        tool_call_id,
                        tool_name,
                        risk_class,
                        expires_at_ms,
                    );
                    persistence
                        .approval_request(&durable_payload)
                        .and_then(|result| {
                            match self.service.store_pending_approval_preview(
                                &self.run_id,
                                &binding,
                                preview,
                                owner_argv_preview.as_deref(),
                            ) {
                                Ok(()) => Ok(result),
                                Err(code) => Err(crate::gateway::store::StorageError {
                                    code: code.to_string(),
                                    message: "approval preview could not be bound to the live call"
                                        .to_string(),
                                }),
                            }
                        })
                })
            }
            "get" => payload
                .get("approval_id")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| crate::gateway::store::StorageError {
                    code: "approval_id_invalid".to_string(),
                    message: "approval id is missing".to_string(),
                })
                .and_then(|approval_id| persistence.approval_get(approval_id)),
            "list" => payload
                .get("session_id")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| crate::gateway::store::StorageError {
                    code: "approval_session_invalid".to_string(),
                    message: "approval session is missing".to_string(),
                })
                .and_then(|session_id| persistence.approval_list(&self.run_id, session_id)),
            "resolve" => {
                let result = persistence.approval_resolve(payload);
                if result.as_ref().is_ok_and(|result| {
                    result.get("rows_affected").and_then(JsonValue::as_i64) == Some(1)
                }) && let Some(approval_id) = payload.get("id").and_then(JsonValue::as_str)
                {
                    self.service
                        .clear_pending_approval_preview(&self.run_id, approval_id);
                }
                result
            }
            "handoff" => {
                let mut durable = payload.clone();
                if let Some(object) = durable.as_object_mut() {
                    let now_ms = i64::try_from(crate::domain::timestamp()).unwrap_or(i64::MAX);
                    object.insert("now_ms".to_string(), JsonValue::from(now_ms));
                }
                persistence.approval_handoff(&durable)
            }
            _ => {
                return typed_fail(
                    "approval_operation_invalid",
                    "approval operation is invalid",
                );
            }
        };
        match result {
            Ok(result) => json!({ "ok": true, "result": result }),
            Err(error) => {
                let code = if operation == "request" {
                    match error.code.as_str() {
                        "approval_preview_invalid"
                        | "approval_expired"
                        | "run_not_active"
                        | "approval_owner_mismatch"
                        | "storage_unavailable"
                        | "approval_not_found"
                        | "approval_call_mismatch"
                        | "approval_preview_conflict"
                        | "approval_preview_capacity"
                        | "approval_scope_rejected" => error.code.as_str(),
                        _ => "approval_storage_unavailable",
                    }
                } else if operation == "handoff" {
                    match error.code.as_str() {
                        "approval_handoff_rejected" => error.code.as_str(),
                        _ => "approval_storage_unavailable",
                    }
                } else {
                    "approval_storage_unavailable"
                };
                typed_fail(
                    code,
                    "approval request could not be bound to its live action",
                )
            }
        }
    }

    fn call(&self, request: &JsonValue, cancellation: &RunCancellation) -> JsonValue {
        let mut managed_provider = match self.service.managed_provider_enter(&self.run_id) {
            Ok(entry) => entry,
            Err(error) => {
                // A managed entry refusal is already a typed public code when
                // it names one (for example a same-store graph revocation).
                // Preserve it instead of collapsing to the legacy closed-boundary
                // code; only unknown internal strings keep that fallback.
                return match error.as_str() {
                    "plugin_graph_revoked"
                    | "plugin_graph_pin_required"
                    | "managed_deadline_elapsed" => typed_fail(&error, &error),
                    _ => typed_fail(
                        "managed_provider_paused_or_closed",
                        "managed provider boundary is closed",
                    ),
                };
            }
        };
        let positional = self.turn.load(Ordering::SeqCst);
        let key = match request.get("_provider_step_key") {
            None => None,
            Some(JsonValue::String(key))
                if !key.is_empty() && key.len() <= 512 && !key.chars().any(char::is_control) =>
            {
                Some(key.as_str())
            }
            Some(_) => {
                return typed_fail(
                    "provider_step_identity_invalid",
                    "provider step identity is invalid",
                );
            }
        };
        let turn = if let Some(key) = key {
            match self
                .service
                .provider_turn_for_step(&self.run_id, key, positional, request)
            {
                Ok(turn) => turn,
                Err(error) => return Self::map_commit_error(error),
            }
        } else {
            positional
        };
        self.turn.store(turn, Ordering::SeqCst);
        match self.replay_completed(turn) {
            Ok(Some(envelope)) => {
                if let Some(entry) = managed_provider.as_mut() {
                    entry.completed();
                }
                self.advance_turn();
                return envelope;
            }
            Ok(None) => {}
            Err(error) => return Self::map_commit_error(error),
        }
        let attempt = self.service.next_provider_attempt(&self.run_id, turn);
        if self.service.has_provider_request(&self.run_id, turn) {
            match self
                .service
                .recover_pending_provider(&self.run_id, turn, request)
            {
                Ok(ProviderPendingDecision::Replay) => {
                    return match self.replay_completed(turn) {
                        Ok(Some(envelope)) => {
                            if let Some(entry) = managed_provider.as_mut() {
                                entry.completed();
                            }
                            self.advance_turn();
                            envelope
                        }
                        Ok(None) => Self::map_commit_error(EventCommitError::Corrupt(
                            "durable provider step is incomplete".to_string(),
                        )),
                        Err(error) => Self::map_commit_error(error),
                    };
                }
                Ok(ProviderPendingDecision::Retry) => {}
                Ok(ProviderPendingDecision::Interrupted) => {
                    return typed_fail(
                        "interrupted_provider",
                        "pending provider request is not retryable",
                    );
                }
                Ok(ProviderPendingDecision::RefusedTerminal) => {
                    return typed_fail("cancelled", "run already committed a terminal state");
                }
                Err(error) => return Self::map_commit_error(error),
            }
        } else {
            // Fixture-only typed observation of the second durable turn's
            // fresh request commit. It adds no request, retry, clock read, or
            // permit, and the original commit/error-mapping/crash order is
            // unchanged.
            #[cfg(feature = "workspace-io-fault")]
            {
                if turn == 2 {
                    self.service
                        .observe_provider_boundary_for_test(ProviderBoundaryPhase::CommitBegin);
                }
            }
            let committed =
                self.service
                    .commit_provider_request(&self.run_id, turn, attempt, true, request);
            #[cfg(feature = "workspace-io-fault")]
            {
                if turn == 2 {
                    self.service
                        .observe_provider_boundary_for_test(if committed.is_ok() {
                            ProviderBoundaryPhase::CommitEndOk
                        } else {
                            ProviderBoundaryPhase::CommitEndError
                        });
                }
            }
            if let Err(error) = committed {
                return Self::map_commit_error(error);
            } else if self.service.take_crash_after_provider_request() {
                self.service.mark_provider_commit_crashed();
                panic!("provider_request_crash");
            }
        }
        if let Some(reason) = cancellation.requested() {
            #[cfg(feature = "workspace-io-fault")]
            {
                if turn == 2 {
                    self.service.observe_provider_boundary_for_test(
                        ProviderBoundaryPhase::PostDeadlineStopped,
                    );
                }
            }
            return match reason {
                CancellationReason::Deadline => {
                    typed_fail("deadline_elapsed", "run deadline elapsed")
                }
                _ => typed_fail("cancelled", "run was cancelled"),
            };
        }
        if cancellation.deadline_passed() {
            #[cfg(feature = "workspace-io-fault")]
            {
                if turn == 2 {
                    self.service.observe_provider_boundary_for_test(
                        ProviderBoundaryPhase::PostDeadlineStopped,
                    );
                }
            }
            return typed_fail("deadline_elapsed", "run deadline elapsed");
        }
        #[cfg(feature = "workspace-io-fault")]
        {
            if turn == 2 {
                self.service
                    .observe_provider_boundary_for_test(ProviderBoundaryPhase::PostDeadlineClear);
            }
        }

        // The private replay address never reaches the provider transport.
        let mut transport_request;
        let inner_request = if key.is_some() {
            transport_request = request.clone();
            transport_request
                .as_object_mut()
                .expect("scoped request object")
                .remove("_provider_step_key");
            &transport_request
        } else {
            request
        };
        #[cfg(feature = "workspace-io-fault")]
        {
            if turn == 2 {
                self.service
                    .observe_provider_boundary_for_test(ProviderBoundaryPhase::HarnessBegin);
            }
        }
        // Caller-owned error-site slot: fresh 255 per durable invocation, and
        // borrowed only by the second turn's harness call. Non-turn2 calls pass
        // `None`, so no other invocation can populate this slot.
        #[cfg(feature = "workspace-io-fault")]
        let mut harness_pin_site: u8 = 255;
        let harness = self.service.check_harness_run(
            &self.run_id,
            cancellation,
            #[cfg(feature = "workspace-io-fault")]
            if turn == 2 {
                Some(&mut harness_pin_site)
            } else {
                None
            },
        );
        #[cfg(feature = "workspace-io-fault")]
        {
            if turn == 2 {
                self.service
                    .observe_provider_boundary_for_test(if harness.is_ok() {
                        ProviderBoundaryPhase::HarnessEndOk
                    } else {
                        ProviderBoundaryPhase::HarnessEndError
                    });
            }
        }
        if let Err(code) = harness {
            // Fixture-only post-return observation: `check_harness_run` has
            // already returned Err and the existing HarnessEndError tag has
            // already fired. Only a fixed numeric ordinal crosses the existing
            // callback; the original typed return below is unchanged and stays
            // outside any fixture cfg.
            #[cfg(feature = "workspace-io-fault")]
            {
                if turn == 2 {
                    self.service.observe_provider_boundary_for_test(
                        ProviderBoundaryPhase::HarnessEndErrorOrdinal(harness_error_ordinal(code)),
                    );
                }
            }
            // A second fixed numeric event only for this invocation's
            // pin-required failure. It carries the caller-owned site (1..=7 or
            // the untouched 255); other error codes emit nothing.
            #[cfg(feature = "workspace-io-fault")]
            {
                if turn == 2 && code == "plugin_graph_pin_required" {
                    self.service.observe_provider_boundary_for_test(
                        ProviderBoundaryPhase::HarnessPinSite(harness_pin_site),
                    );
                }
            }
            return typed_fail(code, code);
        }
        let envelope = self.inner.call(inner_request, cancellation);
        if envelope.get("ok").and_then(JsonValue::as_bool) != Some(true) {
            if let Err(error) = self.persist_classified_failure(turn, attempt, &envelope) {
                return Self::map_commit_error(error);
            }
            return envelope;
        }
        let step = match canonical_provider_step_from_envelope(&envelope, request) {
            Ok(step) => step,
            Err(failure) => {
                if let Err(error) = self.persist_classified_failure(turn, attempt, &failure) {
                    return Self::map_commit_error(error);
                }
                return failure;
            }
        };
        if let Err(error) = validate_provider_blocks(&step.blocks) {
            let failure = Self::map_commit_error(error);
            if let Err(persist_error) = self.persist_classified_failure(turn, attempt, &failure) {
                return Self::map_commit_error(persist_error);
            }
            return failure;
        }
        match self.service.commit_provider_step_with_meta(
            &self.run_id,
            turn,
            &step.blocks,
            step.usage.as_ref(),
            step.finish_reason.as_deref(),
            step.provider.as_deref(),
            step.model.as_deref(),
            None,
            step.truncated,
            step.reasoning.as_ref(),
        ) {
            Ok(ProviderCommitOutcome::Inserted(commit)) => {
                if let Some(entry) = managed_provider.as_mut() {
                    entry.completed();
                }
                self.metrics.record_turn();
                self.advance_turn();
                if self.service.take_crash_after_provider_commit() {
                    self.service.mark_provider_commit_crashed();
                    panic!("provider_commit_crash");
                }
                commit.envelope
            }
            Ok(ProviderCommitOutcome::Existing(commit)) => {
                if let Some(entry) = managed_provider.as_mut() {
                    entry.completed();
                }
                self.advance_turn();
                commit.envelope
            }
            Err(error) => Self::map_commit_error(error),
        }
    }
}

pub(crate) struct CanonicalProviderStep {
    pub blocks: Vec<LlmContentBlock>,
    pub usage: Option<Usage>,
    pub finish_reason: Option<String>,
    pub model: Option<String>,
    pub provider: Option<String>,
    pub truncated: Option<bool>,
    pub reasoning: Option<JsonValue>,
}

const SAFE_REQUEST_KEYS: &[&str] = &[
    "model",
    "provider",
    "stream",
    "max_output_tokens",
    "tool_choice",
];

/// Deterministic digest over the canonical safe request shape. Never hashes
/// messages, prompt, provider_options, api_key, or raw headers/body.
pub(crate) fn canonical_provider_request_fingerprint(request: &JsonValue) -> String {
    let mut safe = serde_json::Map::new();
    if let Some(object) = request.as_object() {
        for key in SAFE_REQUEST_KEYS {
            if let Some(value) = object.get(*key) {
                safe.insert((*key).to_string(), value.clone());
            }
        }
    }
    // `safe` is inserted in `SAFE_REQUEST_KEYS` order, which is not key order.
    // Persisted `sha256:` fingerprints record the recursively sorted bytes the
    // pre-`preserve_order` `BTreeMap` produced, so the projection is applied
    // here rather than relying on map insertion order.
    let bytes = crate::json_canonical::to_canonical_string(&JsonValue::Object(safe))
        .unwrap_or_else(|_| "{}".to_string());
    format!("sha256:{}", crate::registry::sha256_hex(bytes.as_bytes()))
}

pub(crate) fn canonical_provider_step_from_envelope(
    envelope: &JsonValue,
    request: &JsonValue,
) -> Result<CanonicalProviderStep, JsonValue> {
    let Some(response) = envelope.get("response") else {
        return Err(typed_fail(
            "malformed_payload",
            "provider response is missing",
        ));
    };
    if !response.is_object() {
        return Err(typed_fail(
            "malformed_payload",
            "provider response must be an object",
        ));
    }
    if let Some(finish) = response
        .get("stop_reason")
        .or_else(|| response.get("finish_reason"))
        && !finish.is_string()
        && !finish.is_null()
    {
        return Err(typed_fail(
            "malformed_payload",
            "finish_reason must be a string",
        ));
    }
    if let Some(usage) = response.get("usage") {
        if !usage.is_object() {
            return Err(typed_fail("malformed_payload", "usage must be an object"));
        }
        for key in ["input_tokens", "output_tokens", "total_tokens"] {
            if let Some(value) = usage.get(key)
                && !value.is_null()
                && value.as_u64().is_none()
            {
                return Err(typed_fail(
                    "malformed_payload",
                    "usage fields must be non-negative integers",
                ));
            }
        }
    }
    if let Some(calls) = response.get("tool_calls")
        && !calls.is_array()
        && !calls.is_null()
    {
        return Err(typed_fail(
            "malformed_payload",
            "tool_calls must be an array",
        ));
    }
    canonical_provider_step(response, request)
}

pub(crate) fn canonical_provider_step(
    response: &JsonValue,
    request: &JsonValue,
) -> Result<CanonicalProviderStep, JsonValue> {
    let mut blocks = Vec::new();
    if let Some(content) = response.get("content") {
        blocks = decode_provider_blocks_strict(content)
            .map_err(DurableProviderHost::map_commit_error)?;
    }
    if blocks.is_empty()
        && let Some(text) = response.get("text").and_then(JsonValue::as_str)
        && !text.is_empty()
    {
        blocks.push(LlmContentBlock {
            block_type: "text".to_string(),
            text: Some(text.to_string()),
            ..LlmContentBlock::default()
        });
    }
    let has_tool_call = blocks.iter().any(|block| block.block_type == "tool_call");
    if !has_tool_call && let Some(calls) = response.get("tool_calls").and_then(JsonValue::as_array)
    {
        for call in calls {
            blocks.push(tool_call_block(call));
        }
    }
    if blocks.is_empty() {
        blocks.push(LlmContentBlock {
            block_type: "text".to_string(),
            text: Some(
                response
                    .get("text")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("")
                    .to_string(),
            ),
            ..LlmContentBlock::default()
        });
    }
    let usage = response.get("usage").and_then(parse_usage);
    let finish_reason = response
        .get("stop_reason")
        .or_else(|| response.get("finish_reason"))
        .and_then(JsonValue::as_str)
        .map(str::to_string);
    let model = response
        .get("model")
        .or_else(|| request.get("model"))
        .and_then(JsonValue::as_str)
        .filter(|value| !value.is_empty())
        .map(str::to_string);
    let provider = response
        .get("provider")
        .or_else(|| request.get("provider"))
        .and_then(JsonValue::as_str)
        .filter(|value| !value.is_empty())
        .map(str::to_string);
    let truncated = response.get("truncated").and_then(JsonValue::as_bool);
    let reasoning = response
        .get("reasoning")
        .cloned()
        .filter(|value| !(value.is_null() || value.is_string() && value.as_str() == Some("")));
    Ok(CanonicalProviderStep {
        blocks,
        usage,
        finish_reason,
        model,
        provider,
        truncated,
        reasoning,
    })
}

pub(crate) fn validate_provider_blocks(blocks: &[LlmContentBlock]) -> Result<(), EventCommitError> {
    for block in blocks {
        if let Some(text) = block.text.as_deref()
            && text.chars().count() > MAX_DURABLE_TEXT_CHARS
        {
            return Err(EventCommitError::Corrupt(
                "provider text exceeds durable bound".to_string(),
            ));
        }
        if block.block_type != "tool_call" {
            continue;
        }
        let id = block.tool_call_id.as_deref().unwrap_or("");
        let name = block.name.as_deref().unwrap_or("");
        if id.is_empty() || name.is_empty() {
            return Err(EventCommitError::Corrupt(
                "tool_call missing id or name".to_string(),
            ));
        }
        if block.truncated == Some(true) {
            return Err(EventCommitError::Corrupt(
                "tool_call arguments are truncated".to_string(),
            ));
        }
        let Some(args_json) = block.arguments_json.as_deref() else {
            return Err(EventCommitError::Corrupt(
                "tool_call arguments_json is missing".to_string(),
            ));
        };
        if args_json.len() > MAX_DURABLE_TEXT_CHARS {
            return Err(EventCommitError::Corrupt(
                "tool_call arguments exceed durable bound".to_string(),
            ));
        }
        if std::str::from_utf8(args_json.as_bytes()).is_err() {
            return Err(EventCommitError::Corrupt(
                "tool_call arguments_json is not valid UTF-8".to_string(),
            ));
        }
        let parsed: JsonValue = serde_json::from_str(args_json).map_err(|_| {
            EventCommitError::Corrupt("tool_call arguments_json is not JSON".to_string())
        })?;
        if !parsed.is_object() {
            return Err(EventCommitError::Corrupt(
                "tool_call arguments must be a JSON object".to_string(),
            ));
        }
    }
    Ok(())
}

fn tool_call_block(call: &JsonValue) -> LlmContentBlock {
    let arguments_json = if let Some(raw) = call.get("arguments_json").and_then(JsonValue::as_str) {
        Some(raw.to_string())
    } else {
        call.get("arguments")
            .and_then(|arguments| crate::json_canonical::to_canonical_string(arguments).ok())
    };
    let arguments = call.get("arguments").cloned().or_else(|| {
        arguments_json
            .as_deref()
            .and_then(|raw| serde_json::from_str(raw).ok())
    });
    LlmContentBlock {
        block_type: "tool_call".to_string(),
        tool_call_id: call
            .get("id")
            .or_else(|| call.get("tool_call_id"))
            .and_then(JsonValue::as_str)
            .map(str::to_string),
        name: call
            .get("name")
            .and_then(JsonValue::as_str)
            .map(str::to_string),
        arguments_json,
        arguments,
        truncated: call.get("truncated").and_then(JsonValue::as_bool),
        ..LlmContentBlock::default()
    }
}

fn parse_usage(value: &JsonValue) -> Option<Usage> {
    if !value.is_object() {
        return None;
    }
    Some(Usage {
        input_tokens: value
            .get("input_tokens")
            .and_then(JsonValue::as_u64)
            .unwrap_or(0),
        output_tokens: value
            .get("output_tokens")
            .and_then(JsonValue::as_u64)
            .unwrap_or(0),
        total_tokens: value
            .get("total_tokens")
            .and_then(JsonValue::as_u64)
            .unwrap_or(0),
    })
}

fn decode_provider_blocks_strict(
    content: &JsonValue,
) -> Result<Vec<LlmContentBlock>, EventCommitError> {
    let Some(items) = content.as_array() else {
        return Err(EventCommitError::Corrupt(
            "provider content must be a canonical block array".to_string(),
        ));
    };
    let mut blocks = Vec::with_capacity(items.len());
    for item in items {
        blocks.push(decode_provider_block_strict(item)?);
    }
    Ok(blocks)
}

fn decode_provider_block_strict(value: &JsonValue) -> Result<LlmContentBlock, EventCommitError> {
    let Some(map) = value.as_object() else {
        return Err(EventCommitError::Corrupt(
            "provider content block must be an object".to_string(),
        ));
    };
    if map.is_empty() {
        return Err(EventCommitError::Corrupt(
            "provider content block must not be empty".to_string(),
        ));
    }
    let Some(block_type) = map.get("type").and_then(JsonValue::as_str) else {
        return Err(EventCommitError::Corrupt(
            "provider content block is missing type".to_string(),
        ));
    };
    match block_type {
        "text" => {
            let Some(text) = map.get("text").and_then(JsonValue::as_str) else {
                return Err(EventCommitError::Corrupt(
                    "text block requires string text".to_string(),
                ));
            };
            Ok(LlmContentBlock {
                block_type: "text".to_string(),
                text: Some(text.to_string()),
                truncated: map.get("truncated").and_then(JsonValue::as_bool),
                ..LlmContentBlock::default()
            })
        }
        "tool_call" => {
            let id = map
                .get("tool_call_id")
                .or_else(|| map.get("id"))
                .and_then(JsonValue::as_str)
                .unwrap_or("");
            let name = map.get("name").and_then(JsonValue::as_str).unwrap_or("");
            if id.is_empty() || name.is_empty() {
                return Err(EventCommitError::Corrupt(
                    "tool_call missing id or name".to_string(),
                ));
            }
            if map.get("truncated").and_then(JsonValue::as_bool) == Some(true) {
                return Err(EventCommitError::Corrupt(
                    "tool_call arguments are truncated".to_string(),
                ));
            }
            let (arguments_json, arguments) = parse_strict_tool_arguments(map)?;
            Ok(LlmContentBlock {
                block_type: "tool_call".to_string(),
                tool_call_id: Some(id.to_string()),
                name: Some(name.to_string()),
                arguments_json,
                arguments,
                truncated: map.get("truncated").and_then(JsonValue::as_bool),
                ..LlmContentBlock::default()
            })
        }
        _ => Err(EventCommitError::Corrupt(format!(
            "unknown provider content block type: {block_type}"
        ))),
    }
}

fn parse_strict_tool_arguments(
    map: &serde_json::Map<String, JsonValue>,
) -> Result<(Option<String>, Option<JsonValue>), EventCommitError> {
    if let Some(raw) = map.get("arguments_json") {
        let text = raw.as_str().ok_or_else(|| {
            EventCommitError::Corrupt("tool_call arguments_json must be a string".to_string())
        })?;
        let parsed: JsonValue = serde_json::from_str(text).map_err(|_| {
            EventCommitError::Corrupt("tool_call arguments_json is not JSON".to_string())
        })?;
        if !parsed.is_object() {
            return Err(EventCommitError::Corrupt(
                "tool_call arguments must be a JSON object".to_string(),
            ));
        }
        return Ok((Some(text.to_string()), None));
    }
    if let Some(arguments) = map.get("arguments") {
        if !arguments.is_object() {
            return Err(EventCommitError::Corrupt(
                "tool_call arguments must be a JSON object".to_string(),
            ));
        }
        let encoded = crate::json_canonical::to_canonical_string(arguments).map_err(|_| {
            EventCommitError::Corrupt("tool_call arguments could not be encoded".to_string())
        })?;
        return Ok((Some(encoded), None));
    }
    Err(EventCommitError::Corrupt(
        "tool_call arguments_json is missing".to_string(),
    ))
}

pub(crate) fn reconstruct_provider_envelope(
    content: &JsonValue,
    metadata: &JsonValue,
    finish_reason: Option<&str>,
) -> Result<JsonValue, EventCommitError> {
    let blocks = decode_provider_blocks_strict(content)?;
    validate_provider_blocks(&blocks)?;
    let mut text = String::new();
    let mut tool_calls = Vec::new();
    for block in &blocks {
        match block.block_type.as_str() {
            "text" => {
                if let Some(piece) = block.text.as_deref() {
                    text.push_str(piece);
                }
            }
            "tool_call" => {
                let Some(args_json) = block.arguments_json.as_deref() else {
                    return Err(EventCommitError::Corrupt(
                        "missing tool_call arguments_json".to_string(),
                    ));
                };
                let arguments: JsonValue = serde_json::from_str(args_json).map_err(|_| {
                    EventCommitError::Corrupt("invalid tool_call arguments_json".to_string())
                })?;
                if !arguments.is_object() {
                    return Err(EventCommitError::Corrupt(
                        "tool_call arguments must be a JSON object".to_string(),
                    ));
                }
                let id = block.tool_call_id.as_deref().unwrap_or("");
                let name = block.name.as_deref().unwrap_or("");
                if id.is_empty() || name.is_empty() {
                    return Err(EventCommitError::Corrupt(
                        "tool_call missing id or name".to_string(),
                    ));
                }
                tool_calls.push(json!({
                    "id": id,
                    "name": name,
                    "arguments": arguments,
                    "arguments_json": args_json,
                }));
            }
            _ => {
                return Err(EventCommitError::Corrupt(
                    "unknown provider content block type".to_string(),
                ));
            }
        }
    }
    let mut response = serde_json::Map::new();
    response.insert("text".to_string(), json!(text));
    response.insert("tool_calls".to_string(), json!(tool_calls));
    if let Some(finish) = finish_reason {
        response.insert("stop_reason".to_string(), json!(finish));
        response.insert("finish_reason".to_string(), json!(finish));
    }
    if let Some(usage) = metadata.get("usage") {
        response.insert("usage".to_string(), usage.clone());
    }
    if let Some(model) = metadata
        .get("model")
        .cloned()
        .filter(|value| value.as_str().is_none_or(|model| !model.is_empty()))
    {
        response.insert("model".to_string(), model);
    }
    if let Some(provider) = metadata
        .get("provider")
        .cloned()
        .filter(|value| value.as_str().is_none_or(|provider| !provider.is_empty()))
    {
        response.insert("provider".to_string(), provider);
    }
    if let Some(truncated) = metadata.get("truncated") {
        response.insert("truncated".to_string(), truncated.clone());
    }
    if let Some(reasoning) = metadata.get("reasoning") {
        response.insert("reasoning".to_string(), reasoning.clone());
    }
    Ok(json!({
        "ok": true,
        "response": JsonValue::Object(response),
        "error": {}
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread::JoinHandle;
    use std::time::Instant;

    use crate::CancellationReason;
    use crate::events::EventCommitError;
    use crate::gateway::AgentGatewayState;
    use crate::gateway::store::PersistBlockGuard;
    use crate::runtime::agent_host::error_is_retryable_code;
    use crate::{AdmitRunRequest, AgentGatewayConfig, AgentProviderHost, ScriptedProvider};

    fn request() -> JsonValue {
        json!({"model": "test-model", "provider": "openai"})
    }

    fn text_ok(text: &str) -> JsonValue {
        json!({
            "text": text,
            "tool_calls": [],
            "usage": {"input_tokens": 1, "output_tokens": 1, "total_tokens": 2},
            "stop_reason": "stop"
        })
    }

    fn legit_tool_block() -> JsonValue {
        json!({
            "type": "tool_call",
            "tool_call_id": "c1",
            "name": "read_file",
            "arguments": {"path": "a.rs"}
        })
    }

    async fn admitted_state() -> (AgentGatewayState, String, String) {
        let state =
            AgentGatewayState::new(AgentGatewayConfig::default()).expect("in-memory gateway");
        let admitted = state
            .service()
            .admit(AdmitRunRequest {
                input: json!({"message": "hello"}),
                platform: "durable_provider_tests".to_string(),
                ..AdmitRunRequest::default()
            })
            .await
            .expect("admit");
        (state, admitted.run_id, admitted.session_id)
    }

    /// The admitted run's own cancellation root: a real admission deadline,
    /// never a deadline-less synthetic. Positive-path provider calls must use
    /// this; the strict native guard rejects deadline-less callers before any
    /// inner call. Explicit requested/elapsed negative controls keep their own
    /// synthetic cancels and are asserted separately.
    fn admitted_cancel(state: &AgentGatewayState, run_id: &str) -> RunCancellation {
        state
            .service()
            .handle(run_id)
            .expect("admitted run handle")
            .cancel
            .clone()
    }

    fn host_for(
        state: &AgentGatewayState,
        run_id: &str,
        inner: ScriptedProvider,
    ) -> DurableProviderHost {
        DurableProviderHost::new(
            AgentService::clone(state.service().as_ref()),
            run_id.to_string(),
            Arc::new(inner),
            state.service().metrics(),
        )
    }

    #[tokio::test]
    async fn scoped_replay_keeps_review_and_business_steps_distinct() {
        let (state, run_id, _) = admitted_state().await;
        let inner = ScriptedProvider::new();
        inner.push_ok(text_ok("first business"));
        inner.push_ok(text_ok("review assessment"));
        inner.push_ok(text_ok("final business"));
        let host = host_for(&state, &run_id, inner.clone());
        let cancel = admitted_cancel(&state, &run_id);
        let mut first = request();
        first["_provider_step_key"] = json!("business:0");
        let mut review = request();
        review["_provider_step_key"] = json!("nested:call:1");
        assert_eq!(
            host.call(&first, &cancel)["response"]["text"],
            "first business"
        );
        assert_eq!(
            host.call(&review, &cancel)["response"]["text"],
            "review assessment"
        );
        let resumed = host_for(&state, &run_id, inner.clone());
        assert_eq!(
            resumed.call(&first, &cancel)["response"]["text"],
            "first business"
        );
        let mut next = request();
        next["_provider_step_key"] = json!("business:1");
        assert_eq!(
            resumed.call(&next, &cancel)["response"]["text"],
            "final business"
        );
        assert_eq!(inner.call_count(), 3);
        assert!(
            inner
                .requests()
                .iter()
                .all(|r| r.get("_provider_step_key").is_none())
        );
    }

    #[tokio::test]
    async fn scoped_replay_rejects_changed_request_and_malformed_identity() {
        let (state, run_id, _) = admitted_state().await;
        let inner = ScriptedProvider::new();
        inner.push_ok(text_ok("recorded"));
        let host = host_for(&state, &run_id, inner.clone());
        let cancel = admitted_cancel(&state, &run_id);
        for invalid in [
            json!(""),
            json!("x".repeat(513)),
            json!("x\n"),
            json!({"value":"x"}),
        ] {
            let mut value = request();
            value["_provider_step_key"] = invalid;
            let failed = host.call(&value, &cancel);
            assert_eq!(failed["error"]["code"], "provider_step_identity_invalid");
        }
        assert_eq!(inner.call_count(), 0);
        let mut original = request();
        original["_provider_step_key"] = json!("business:0");
        assert_eq!(host.call(&original, &cancel)["ok"], true);
        let mut changed = original.clone();
        changed["model"] = json!("different-model");
        let resumed = host_for(&state, &run_id, inner.clone());
        assert_eq!(
            resumed.call(&changed, &cancel)["error"]["code"],
            "corrupt_provider_step"
        );
        assert_eq!(inner.call_count(), 1);
    }

    #[tokio::test]
    async fn scoped_replay_refuses_ambiguous_legacy_completed_response() {
        let (state, run_id, _) = admitted_state().await;
        let inner = ScriptedProvider::new();
        inner.push_ok(text_ok("legacy"));
        let cancel = admitted_cancel(&state, &run_id);
        assert_eq!(
            host_for(&state, &run_id, inner.clone()).call(&request(), &cancel)["ok"],
            true
        );
        let mut scoped = request();
        scoped["_provider_step_key"] = json!("business:0");
        assert_eq!(
            host_for(&state, &run_id, inner.clone()).call(&scoped, &cancel)["error"]["code"],
            "corrupt_provider_step"
        );
        assert_eq!(inner.call_count(), 1);
    }

    #[tokio::test]
    async fn scoped_replay_does_not_reissue_a_pruned_completed_step() {
        let config = AgentGatewayConfig {
            max_events_per_run: 4,
            ..AgentGatewayConfig::default()
        };
        let state = AgentGatewayState::new(config).expect("in-memory gateway");
        let admitted = state
            .service()
            .admit(AdmitRunRequest {
                input: json!({"text":"retention"}),
                platform: "durable_provider_tests".into(),
                ..AdmitRunRequest::default()
            })
            .await
            .unwrap();
        let inner = ScriptedProvider::new();
        inner.push_ok(text_ok("first"));
        inner.push_ok(text_ok("second"));
        let host = host_for(&state, &admitted.run_id, inner.clone());
        let cancel = admitted_cancel(&state, &admitted.run_id);
        let mut first = request();
        first["_provider_step_key"] = json!("business:0");
        let mut second = request();
        second["_provider_step_key"] = json!("business:1");
        assert_eq!(host.call(&first, &cancel)["ok"], true);
        assert_eq!(host.call(&second, &cancel)["ok"], true);
        state
            .service()
            .persist_run_event(
                &admitted.run_id,
                "retention-marker",
                "model.audit",
                json!({"turn":2}),
            )
            .unwrap();
        let events = state.service().run_events(&admitted.run_id);
        assert!(events.first().unwrap()["seq"].as_u64().unwrap() > 1);
        assert!(
            !events
                .iter()
                .any(|e| e["data"].get("step_key") == Some(&json!("business:0")))
        );
        let resumed = host_for(&state, &admitted.run_id, inner.clone());
        assert_eq!(
            resumed.call(&first, &cancel)["error"]["code"],
            "corrupt_provider_step"
        );
        assert_eq!(inner.call_count(), 2);
    }

    fn tool_event_count(state: &AgentGatewayState, run_id: &str) -> usize {
        state
            .service()
            .run_events(run_id)
            .into_iter()
            .filter(|event| {
                event
                    .get("event")
                    .and_then(JsonValue::as_str)
                    .is_some_and(|name| name.starts_with("tool."))
            })
            .count()
    }

    #[test]
    fn structural_commit_and_replay_codes_are_not_retryable() {
        for code in [
            "corrupt_provider_step",
            "run_terminal",
            "cancelled",
            "missing_tool_parent",
            "malformed_payload",
            "provider_step_persist_failed",
            "interrupted_provider",
            "deadline_elapsed",
            "unknown_provider_code",
        ] {
            assert!(
                !error_is_retryable_code(code),
                "{code} must be fail-closed non-retryable"
            );
        }
        for code in [
            "unavailable",
            "timeout",
            "rate_limited",
            "overloaded",
            "transport",
        ] {
            assert!(
                error_is_retryable_code(code),
                "{code} is a known transient allowlist code"
            );
        }
    }

    #[test]
    fn map_commit_errors_are_not_retryable() {
        let cases = [
            EventCommitError::Terminal,
            EventCommitError::Cancelled,
            EventCommitError::MissingParent,
            EventCommitError::Corrupt("durable provider state is corrupt".to_string()),
            EventCommitError::PersistFailed("io".to_string()),
        ];
        for error in cases {
            let fail = DurableProviderHost::map_commit_error(error);
            assert_eq!(fail["ok"], json!(false));
            assert_eq!(
                fail["error"]["retryable"],
                json!(false),
                "structural commit/replay errors must not retry: {fail}"
            );
        }
    }

    #[test]
    fn strict_inbound_rejects_non_canonical_content() {
        let cases = [
            json!("hello"),
            json!({"text": "hello"}),
            json!({}),
            json!([{}]),
            json!([{"not": "a block"}]),
            json!([{"type": "thinking", "text": "nope"}]),
            json!([{"type": "text"}]),
            json!([{"type": "tool_call", "name": "read_file", "arguments": {"path": "a.rs"}}]),
            json!([{
                "type": "tool_call",
                "tool_call_id": "c1",
                "name": "",
                "arguments": {"path": "a.rs"}
            }]),
            json!([{
                "type": "tool_call",
                "tool_call_id": "c1",
                "name": "read_file",
                "truncated": true,
                "arguments": {"path": "a.rs"}
            }]),
            json!([{
                "type": "tool_call",
                "tool_call_id": "c1",
                "name": "read_file",
                "arguments": "not-object"
            }]),
            json!([{
                "type": "tool_call",
                "tool_call_id": "c1",
                "name": "read_file",
                "arguments": ["x"]
            }]),
        ];
        for content in cases {
            let envelope = json!({
                "ok": true,
                "response": {
                    "content": content,
                    "usage": {"input_tokens": 1, "output_tokens": 1, "total_tokens": 2},
                    "stop_reason": "stop"
                }
            });
            let result = canonical_provider_step_from_envelope(&envelope, &request());
            assert!(
                result.is_err(),
                "non-canonical content must fail closed: {content}"
            );
            let fail = match result {
                Err(fail) => fail,
                Ok(_) => panic!("non-canonical content must fail closed: {content}"),
            };
            assert_eq!(fail["ok"], json!(false));
            assert_eq!(fail["error"]["retryable"], json!(false));
        }
    }

    #[test]
    fn strict_inbound_accepts_legit_text_and_tool_blocks() {
        let envelope = json!({
            "ok": true,
            "response": {
                "content": [
                    {"type": "text", "text": "hello"},
                    legit_tool_block()
                ],
                "usage": {"input_tokens": 2, "output_tokens": 3, "total_tokens": 5},
                "model": "test-model",
                "provider": "openai",
                "truncated": false,
                "reasoning": {"tokens": 1},
                "stop_reason": "tool_calls"
            }
        });
        let step = canonical_provider_step_from_envelope(&envelope, &request())
            .expect("canonical text/tool content");
        assert_eq!(step.blocks.len(), 2);
        assert_eq!(step.blocks[0].block_type, "text");
        assert_eq!(step.blocks[0].text.as_deref(), Some("hello"));
        assert_eq!(step.blocks[1].block_type, "tool_call");
        assert_eq!(step.blocks[1].tool_call_id.as_deref(), Some("c1"));
        assert_eq!(step.blocks[1].name.as_deref(), Some("read_file"));
        assert_eq!(step.finish_reason.as_deref(), Some("tool_calls"));
        assert_eq!(step.model.as_deref(), Some("test-model"));
        assert_eq!(step.provider.as_deref(), Some("openai"));
        assert_eq!(step.truncated, Some(false));
        assert_eq!(step.reasoning, Some(json!({"tokens": 1})));
        validate_provider_blocks(&step.blocks).expect("legit tool args");
    }

    #[test]
    fn strict_replay_rejects_malformed_content() {
        let metadata = json!({
            "usage": {"input_tokens": 1, "output_tokens": 1, "total_tokens": 2},
            "model": "test-model",
            "provider": "openai"
        });
        let cases = [
            json!("hello"),
            json!({}),
            json!([{}]),
            json!([{"type": "unknown", "text": "x"}]),
            json!([{"type": "tool_call", "tool_call_id": "", "name": "read_file", "arguments_json": "{}"}]),
            json!([{"type": "tool_call", "tool_call_id": "c1", "name": "read_file", "truncated": true, "arguments_json": "{}"}]),
            json!([{"type": "tool_call", "tool_call_id": "c1", "name": "read_file", "arguments_json": "[1]"}]),
        ];
        for content in cases {
            let result = reconstruct_provider_envelope(&content, &metadata, Some("stop"));
            assert!(
                result.is_err(),
                "malformed durable replay must not succeed: {content}"
            );
        }
    }

    #[test]
    fn strict_replay_keeps_legit_blocks_and_exact_metadata() {
        let content = json!([
            {"type": "text", "text": "hello"},
            {
                "type": "tool_call",
                "tool_call_id": "c1",
                "name": "read_file",
                "arguments_json": "{\"path\":\"a.rs\"}"
            }
        ]);
        let metadata = json!({
            "usage": {"input_tokens": 2, "output_tokens": 3, "total_tokens": 5},
            "model": "test-model",
            "provider": "openai",
            "truncated": false,
            "reasoning": {"tokens": 1}
        });
        let envelope = reconstruct_provider_envelope(&content, &metadata, Some("tool_calls"))
            .expect("canonical replay");
        assert_eq!(envelope["ok"], json!(true));
        assert_eq!(envelope["response"]["text"], json!("hello"));
        assert_eq!(
            envelope["response"]["tool_calls"],
            json!([{
                "id": "c1",
                "name": "read_file",
                "arguments": {"path": "a.rs"},
                "arguments_json": "{\"path\":\"a.rs\"}"
            }])
        );
        assert_eq!(envelope["response"]["usage"], metadata["usage"]);
        assert_eq!(envelope["response"]["model"], json!("test-model"));
        assert_eq!(envelope["response"]["provider"], json!("openai"));
        assert_eq!(envelope["response"]["truncated"], json!(false));
        assert_eq!(envelope["response"]["reasoning"], json!({"tokens": 1}));
        assert_eq!(envelope["response"]["stop_reason"], json!("tool_calls"));
    }

    #[tokio::test]
    async fn corrupt_inner_response_is_non_retryable_without_tools() {
        let (state, run_id, _) = admitted_state().await;
        let inner = ScriptedProvider::new();
        inner.push_ok(json!({
            "content": [{"type": "tool_call", "name": "read_file", "arguments": {"path": "a.rs"}}],
            "tool_calls": [],
            "stop_reason": "tool_calls"
        }));
        inner.push_ok(text_ok("should not run"));
        let host = host_for(&state, &run_id, inner.clone());
        let cancellation = admitted_cancel(&state, &run_id);
        let first = host.call(&request(), &cancellation);
        assert_eq!(first["ok"], json!(false), "{first}");
        assert_eq!(first["error"]["retryable"], json!(false), "{first}");
        assert_eq!(inner.call_count(), 1);
        assert_eq!(tool_event_count(&state, &run_id), 0);
        let failed = state
            .service()
            .run_events(&run_id)
            .into_iter()
            .filter(|event| event["event"] == "model.failed")
            .collect::<Vec<_>>();
        assert_eq!(failed.len(), 1, "{failed:?}");
        assert_eq!(failed[0]["data"]["retryable"], json!(false));

        let second = host.call(&request(), &cancellation);
        assert_eq!(second["ok"], json!(false), "{second}");
        assert_eq!(second["error"]["retryable"], json!(false), "{second}");
        assert_eq!(inner.call_count(), 1, "corrupt inner must not be reissued");
        assert_eq!(tool_event_count(&state, &run_id), 0);
    }

    fn temporary_db_path() -> std::path::PathBuf {
        let root = std::env::var_os("TEST_TMPDIR")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| {
                std::env::temp_dir().join(format!(
                    "rustscript-agent-durable-provider-{}",
                    std::process::id()
                ))
            });
        std::fs::create_dir_all(&root).expect("test database directory");
        root.join(format!("{}.db", uuid::Uuid::new_v4()))
    }

    #[tokio::test]
    async fn malformed_durable_replay_is_not_ok_true() {
        let path = temporary_db_path();
        let source = "pub fn run(context: map) -> map { context; }";
        let admitted = {
            let state = AgentGatewayState::with_agent_source_and_sqlite(
                AgentGatewayConfig::default(),
                source,
                &path,
            )
            .expect("sqlite gateway");
            let admitted = state
                .service()
                .admit(AdmitRunRequest {
                    input: json!({"message": "hello"}),
                    platform: "durable_provider_tests".to_string(),
                    ..AdmitRunRequest::default()
                })
                .await
                .expect("admit");
            let content_json = json!([{"type": "unknown", "text": "nope"}]).to_string();
            state
                .persistence()
                .expect("sqlite")
                .step_commit(&json!({
                    "run_id": admitted.run_id,
                    "session_id": admitted.session_id,
                    "event_id": crate::domain::durable_provider_event_id(
                        &admitted.run_id,
                        1,
                        "model.completed"
                    ),
                    "event_type": "model.completed",
                    "payload_json": "{\"turn\":1}",
                    "now_ms": 20,
                    "max_events": 128,
                    "message_id": crate::domain::durable_message_id(&admitted.run_id, "turn", "1"),
                    "role": "assistant",
                    "content_json": content_json,
                    "name": "",
                    "tool_call_id": "",
                    "parent_message_id": "",
                    "token_estimate": 0,
                    "metadata_json": "{\"model\":\"test-model\"}",
                    "finish_reason": "stop"
                }))
                .expect("inject malformed durable step");
            drop(state);
            admitted
        };
        let resumed = AgentGatewayState::with_agent_source_and_sqlite(
            AgentGatewayConfig::default(),
            source,
            &path,
        )
        .expect("reopen");
        let inner = ScriptedProvider::new();
        inner.push_ok(text_ok("should not replay as success"));
        let host = host_for(&resumed, &admitted.run_id, inner.clone());
        let envelope = host.call(&request(), &RunCancellation::new());
        assert_ne!(
            envelope.get("ok").and_then(JsonValue::as_bool),
            Some(true),
            "malformed durable replay must not return ok:true: {envelope}"
        );
        assert_eq!(inner.call_count(), 0);
        drop(resumed);
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn nonretryable_failure_redrive_does_not_call_inner() {
        let (state, run_id, _) = admitted_state().await;
        let inner = ScriptedProvider::new();
        inner.push_error(json!({
            "status": 400,
            "type": "invalid_request_error",
            "code": "config",
            "message": "bad config",
            "param": "",
            "request_id": "",
            "retryable": false
        }));
        inner.push_ok(text_ok("should not run"));
        let host = host_for(&state, &run_id, inner.clone());
        let cancellation = admitted_cancel(&state, &run_id);
        let first = host.call(&request(), &cancellation);
        assert_eq!(first["ok"], json!(false), "{first}");
        assert_eq!(first["error"]["retryable"], json!(false), "{first}");
        assert_eq!(inner.call_count(), 1);
        let failed = state
            .service()
            .run_events(&run_id)
            .into_iter()
            .find(|event| event["event"] == "model.failed")
            .expect("sanitized model.failed");
        assert_eq!(failed["data"]["retryable"], json!(false));
        assert_eq!(failed["data"]["error_code"], json!("config"));

        let second = host.call(&request(), &cancellation);
        assert_eq!(second["ok"], json!(false), "{second}");
        assert_eq!(
            inner.call_count(),
            1,
            "non-retryable failure must not reissue"
        );
    }

    fn events_named(state: &AgentGatewayState, run_id: &str, name: &str) -> Vec<JsonValue> {
        state
            .service()
            .run_events(run_id)
            .into_iter()
            .filter(|event| event["event"] == name)
            .collect()
    }

    fn model_events(state: &AgentGatewayState, run_id: &str) -> Vec<JsonValue> {
        state
            .service()
            .run_events(run_id)
            .into_iter()
            .filter(|event| {
                event["event"]
                    .as_str()
                    .is_some_and(|name| name.starts_with("model."))
            })
            .collect()
    }

    fn retryable_error() -> JsonValue {
        json!({
            "status": 503,
            "type": "server_error",
            "code": "unavailable",
            "message": "down",
            "param": "",
            "request_id": "",
            "retryable": true
        })
    }

    #[test]
    fn canonical_fingerprint_is_exact_digest_without_secrets() {
        let request = json!({
            "model": "gpt-test",
            "provider": "openai",
            "prompt": "SECRET_PROMPT",
            "messages": [{"role": "user", "content": "SECRET_MSG"}],
            "api_key": "SECRET_KEY",
            "provider_options": {"api_key": "SECRET_KEY"},
            "headers": {"authorization": "SECRET_AUTH"},
            "body": "SECRET_BODY"
        });
        let fingerprint = canonical_provider_request_fingerprint(&request);
        assert_eq!(
            fingerprint,
            "sha256:84f36ce2b6ba7b471a73b3bffa624bf004ceaa4f91d9e160161806c31613ba68"
        );
        for needle in [
            "SECRET_PROMPT",
            "SECRET_MSG",
            "SECRET_KEY",
            "SECRET_AUTH",
            "SECRET_BODY",
        ] {
            assert!(
                !fingerprint.contains(needle),
                "fingerprint leaked {needle}: {fingerprint}"
            );
        }
        assert_eq!(
            canonical_provider_request_fingerprint(&json!({
                "model": "gpt-test",
                "provider": "openai"
            })),
            fingerprint
        );
    }

    /// The reference request is the one persisted under `e9da5dc` by the
    /// independent pre-ACP oracle (`serde_json` without `preserve_order`).
    /// Its safe projection and digest are byte-for-byte historical.
    const PRE_ACP_SAFE_BYTES: &str = concat!(
        r#"{"max_output_tokens":2048,"model":"gpt-test","provider":"openai","#,
        r#""stream":true,"tool_choice":{"function":{"name":"read_file"},"#,
        r#""priority":[3,1,2],"type":"function"}}"#,
    );
    const PRE_ACP_FINGERPRINT: &str =
        "sha256:3df51c015beb70b6de203e5e536a905410fb75578a2f464e48eb38ddb8460c29";

    fn nested_request(tool_choice: JsonValue) -> JsonValue {
        json!({
            "model": "gpt-test",
            "provider": "openai",
            "stream": true,
            "max_output_tokens": 2048,
            "tool_choice": tool_choice,
            "prompt": "SECRET_PROMPT",
            "messages": [{"role": "user", "content": "SECRET_MSG"}],
        })
    }

    #[test]
    fn canonical_fingerprint_matches_pre_acp_nested_bytes_and_digest() {
        let request = nested_request(json!({
            "type": "function",
            "function": {"name": "read_file"},
            "priority": [3, 1, 2],
        }));

        let mut safe = serde_json::Map::new();
        for key in SAFE_REQUEST_KEYS {
            if let Some(value) = request.get(*key) {
                safe.insert((*key).to_string(), value.clone());
            }
        }
        assert_eq!(
            crate::json_canonical::to_canonical_string(&JsonValue::Object(safe))
                .expect("canonical safe projection"),
            PRE_ACP_SAFE_BYTES,
            "candidate bytes must equal the pre-ACP oracle"
        );
        assert_eq!(
            canonical_provider_request_fingerprint(&request),
            PRE_ACP_FINGERPRINT
        );
    }

    #[tokio::test]
    async fn persisted_pre_acp_fingerprint_replays_scoped_step_and_rejects_array_reorder() {
        let path = temporary_db_path();
        let source = "pub fn run(context: map) -> map { context; }";
        let reordered = json!({
            "_provider_step_key": "business:0",
            "tool_choice": {
                "priority": [3, 1, 2],
                "function": {"name": "read_file"},
                "type": "function",
            },
            "max_output_tokens": 2048,
            "stream": true,
            "provider": "openai",
            "model": "gpt-test",
            "prompt": "SECRET_PROMPT",
            "messages": [{"content": "SECRET_MSG", "role": "user"}],
        });
        assert_eq!(
            canonical_provider_request_fingerprint(&reordered),
            PRE_ACP_FINGERPRINT,
            "reordered object keys must reproduce the historical digest"
        );

        // Seed one completed scoped step through a real SQLite-backed gateway.
        // The block returns only plain data plus a Weak proof of the live
        // service, so the store, service, run handle, and first provider are
        // all dropped before the reopen below.
        let (run_id, live_envelope, live_model_events, live_service) = {
            let state = AgentGatewayState::with_agent_source_and_sqlite(
                AgentGatewayConfig::default(),
                source,
                &path,
            )
            .expect("sqlite gateway");
            let admitted = state
                .service()
                .admit(AdmitRunRequest {
                    input: json!({"message": "hello"}),
                    platform: "durable_provider_tests".to_string(),
                    ..AdmitRunRequest::default()
                })
                .await
                .expect("admit");
            let inner = ScriptedProvider::new();
            inner.push_ok(text_ok("recorded pre-acp response"));
            let cancel = admitted_cancel(&state, &admitted.run_id);
            let mut request = nested_request(json!({
                "type": "function",
                "function": {"name": "read_file"},
                "priority": [3, 1, 2],
            }));
            request["_provider_step_key"] = json!("business:0");

            let live_envelope =
                host_for(&state, &admitted.run_id, inner.clone()).call(&request, &cancel);
            assert_eq!(live_envelope["ok"], json!(true), "{live_envelope}");
            assert_eq!(inner.call_count(), 1);

            // The completed scoped record itself carries the literal pre-ACP
            // digest, so the replay below compares against a persisted
            // historical fingerprint rather than a candidate-generated
            // substitute.
            let requested = events_named(&state, &admitted.run_id, "model.requested");
            assert_eq!(requested.len(), 1, "{requested:?}");
            assert_eq!(requested[0]["data"]["step_key"], json!("business:0"));
            assert_eq!(
                requested[0]["data"]["request_fingerprint"],
                json!(PRE_ACP_FINGERPRINT)
            );
            let completed = events_named(&state, &admitted.run_id, "model.completed");
            assert_eq!(completed.len(), 1, "{completed:?}");

            let live_service = Arc::downgrade(&state.service());
            let live_model_events = model_events(&state, &admitted.run_id);
            (
                admitted.run_id,
                live_envelope,
                live_model_events,
                live_service,
            )
        };
        assert!(
            live_service.upgrade().is_none(),
            "the original live gateway service must be fully dropped before reopen"
        );

        // Reopening the same temporary backend is the production restore path:
        // `open_gateway_store` runs `GatewayPersistence::load()`, which rebuilds
        // the in-memory store from the persisted rows. The fingerprint and
        // completed response below can therefore only come from SQLite.
        let reopened = AgentGatewayState::with_agent_source_and_sqlite(
            AgentGatewayConfig::default(),
            source,
            &path,
        )
        .expect("reopen");
        assert!(reopened.persistence().is_some());
        let restored_model_events = model_events(&reopened, &run_id);
        assert_eq!(
            restored_model_events, live_model_events,
            "model.requested/model.completed must be restored exactly from persisted records"
        );
        let restored_requested = events_named(&reopened, &run_id, "model.requested");
        assert_eq!(restored_requested.len(), 1, "{restored_requested:?}");
        assert_eq!(
            restored_requested[0]["data"]["step_key"],
            json!("business:0")
        );
        assert_eq!(
            restored_requested[0]["data"]["request_fingerprint"],
            json!(PRE_ACP_FINGERPRINT)
        );
        let resumed_inner = ScriptedProvider::new();
        let resumed = host_for(&reopened, &run_id, resumed_inner.clone());

        // The reordered object keys are semantically identical, so the
        // canonical digest matches the restored historical fingerprint and the
        // completed turn replays without any native provider call.
        let replay = resumed.call(&reordered, &RunCancellation::new());
        assert_eq!(replay["ok"], json!(true), "{replay}");
        assert_eq!(
            replay, live_envelope,
            "the exact completed response must replay from persisted records"
        );
        assert_eq!(
            replay["response"]["text"],
            json!("recorded pre-acp response")
        );
        assert_eq!(resumed_inner.call_count(), 0);
        assert_eq!(events_named(&reopened, &run_id, "model.requested").len(), 1);

        // Array order is part of the fingerprint. The same scope/key with a
        // reordered `priority` array must fail the persisted digest comparison
        // before any provider call; a key-only replay would incorrectly
        // succeed.
        let mut array_reordered = reordered.clone();
        array_reordered["tool_choice"]["priority"] = json!([1, 3, 2]);
        let rejected = resumed.call(&array_reordered, &RunCancellation::new());
        assert_eq!(
            rejected["error"]["code"],
            json!("corrupt_provider_step"),
            "{rejected}"
        );
        assert_eq!(resumed_inner.call_count(), 0);
        assert_eq!(events_named(&reopened, &run_id, "model.requested").len(), 1);

        drop(reopened);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn nested_object_order_is_irrelevant_but_array_order_changes_the_fingerprint() {
        let reordered = nested_request(json!({
            "priority": [3, 1, 2],
            "function": {"name": "read_file"},
            "type": "function",
        }));
        assert_eq!(
            canonical_provider_request_fingerprint(&reordered),
            PRE_ACP_FINGERPRINT,
            "reordered nested object keys must replay the same fingerprint"
        );

        let array_reordered = nested_request(json!({
            "type": "function",
            "function": {"name": "read_file"},
            "priority": [1, 3, 2],
        }));
        assert_ne!(
            canonical_provider_request_fingerprint(&array_reordered),
            PRE_ACP_FINGERPRINT,
            "array order must stay part of the fingerprint"
        );
    }

    #[test]
    fn durable_tool_arguments_use_canonical_json_text() {
        let call = json!({
            "id": "call-1",
            "name": "read_file",
            "arguments": {"z": 1, "a": {"y": 2, "b": 3}}
        });
        let block = tool_call_block(&call);
        assert_eq!(
            block.arguments_json.as_deref(),
            Some(r#"{"a":{"b":3,"y":2},"z":1}"#),
            "tool_call arguments persisted without arguments_json must be canonical"
        );

        let stored = serde_json::Map::from_iter([
            ("id".to_string(), json!("call-1")),
            ("name".to_string(), json!("read_file")),
            (
                "arguments".to_string(),
                json!({"z": 1, "a": {"y": 2, "b": 3}}),
            ),
        ]);
        let (encoded, parsed) =
            parse_strict_tool_arguments(&stored).expect("strict tool arguments");
        assert_eq!(encoded.as_deref(), Some(r#"{"a":{"b":3,"y":2},"z":1}"#));
        assert!(parsed.is_none());
    }

    #[tokio::test]
    async fn fresh_request_attempt_aligns_with_failed_attempt() {
        let (state, run_id, _) = admitted_state().await;
        let inner = ScriptedProvider::new();
        inner.push_error(retryable_error());
        inner.push_ok(text_ok("recovered"));
        let host = host_for(&state, &run_id, inner.clone());
        let cancellation = admitted_cancel(&state, &run_id);
        let first = host.call(&request(), &cancellation);
        assert_eq!(first["ok"], json!(false), "{first}");
        let requested = events_named(&state, &run_id, "model.requested");
        assert_eq!(requested.len(), 1, "{requested:?}");
        assert_eq!(requested[0]["data"]["attempt"], json!(1));
        let failed = events_named(&state, &run_id, "model.failed");
        assert_eq!(failed.len(), 1, "{failed:?}");
        assert_eq!(failed[0]["data"]["attempt"], json!(1));

        let second = host.call(&request(), &cancellation);
        assert_eq!(second["ok"], json!(true), "{second}");
        let requested = events_named(&state, &run_id, "model.requested");
        assert_eq!(
            requested.len(),
            1,
            "same-turn retry must not append another request boundary: {requested:?}"
        );
        assert_eq!(requested[0]["data"]["attempt"], json!(1));
        assert_eq!(inner.call_count(), 2);
        assert_eq!(events_named(&state, &run_id, "model.completed").len(), 1);
        assert_eq!(state.service().metrics().snapshot().turns, 1);
    }

    #[tokio::test]
    async fn redrive_after_retryable_failure_persists_next_attempt() {
        let (state, run_id, _) = admitted_state().await;
        let inner = ScriptedProvider::new();
        inner.push_error(retryable_error());
        inner.push_error(retryable_error());
        let first_host = host_for(&state, &run_id, inner.clone());
        let cancellation = admitted_cancel(&state, &run_id);
        let first = first_host.call(&request(), &cancellation);
        assert_eq!(first["ok"], json!(false), "{first}");
        drop(first_host);

        let second_host = host_for(&state, &run_id, inner.clone());
        let second = second_host.call(&request(), &cancellation);
        assert_eq!(second["ok"], json!(false), "{second}");
        let failed = events_named(&state, &run_id, "model.failed");
        let attempts: Vec<_> = failed
            .iter()
            .filter_map(|event| event["data"]["attempt"].as_u64())
            .collect();
        assert_eq!(attempts, vec![1, 2], "{failed:?}");
        assert_eq!(events_named(&state, &run_id, "model.requested").len(), 1);
        assert_eq!(inner.call_count(), 2);
    }

    #[tokio::test]
    async fn fingerprint_mismatch_or_corrupt_fails_closed_without_inner() {
        let (state, run_id, _) = admitted_state().await;
        state
            .service()
            .commit_provider_request(&run_id, 1, 1, true, &request())
            .expect("request boundary");
        let inner = ScriptedProvider::new();
        inner.push_ok(text_ok("should not run"));
        let host = host_for(&state, &run_id, inner.clone());
        let mismatched = host.call(
            &json!({"model": "other-model", "provider": "openai"}),
            &RunCancellation::new(),
        );
        assert_eq!(mismatched["ok"], json!(false), "{mismatched}");
        assert_eq!(mismatched["error"]["code"], json!("interrupted_provider"));
        assert_eq!(inner.call_count(), 0);
        assert_eq!(tool_event_count(&state, &run_id), 0);
        assert_eq!(events_named(&state, &run_id, "model.completed").len(), 0);

        let (state, run_id, _) = admitted_state().await;
        state
            .service()
            .persist_run_event(
                &run_id,
                &crate::domain::durable_provider_event_id(&run_id, 1, "model.requested"),
                "model.requested",
                json!({
                    "turn": 1,
                    "attempt": 1,
                    "request_fingerprint": "not-a-digest",
                    "retry_safe": true
                }),
            )
            .expect("corrupt fingerprint");
        let inner = ScriptedProvider::new();
        inner.push_ok(text_ok("should not run"));
        let host = host_for(&state, &run_id, inner.clone());
        let corrupt = host.call(&request(), &RunCancellation::new());
        assert_eq!(corrupt["error"]["code"], json!("interrupted_provider"));
        assert_eq!(inner.call_count(), 0);
        assert_eq!(tool_event_count(&state, &run_id), 0);
    }

    #[tokio::test]
    async fn crash_after_request_redrive_retries_once() {
        let (state, run_id, session_id) = admitted_state().await;
        let inner = ScriptedProvider::new();
        inner.push_ok(text_ok("after-redrive"));
        state.service().inject_crash_after_provider_request();
        let cancel = admitted_cancel(&state, &run_id);
        let host = host_for(&state, &run_id, inner.clone());
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            host.call(&request(), &cancel)
        }));
        assert!(
            panicked.is_err(),
            "first call must stop at request boundary"
        );
        assert_eq!(inner.call_count(), 0);
        assert_eq!(events_named(&state, &run_id, "model.requested").len(), 1);
        assert_eq!(events_named(&state, &run_id, "model.completed").len(), 0);

        let host = host_for(&state, &run_id, inner.clone());
        let envelope = host.call(&request(), &cancel);
        assert_eq!(envelope["ok"], json!(true), "{envelope}");
        assert_eq!(inner.call_count(), 1);
        assert_eq!(events_named(&state, &run_id, "model.requested").len(), 1);
        assert_eq!(events_named(&state, &run_id, "model.completed").len(), 1);
        assert_eq!(
            state
                .service()
                .session_messages(&session_id)
                .iter()
                .filter(|message| message["role"] == "assistant")
                .count(),
            1
        );
        assert_eq!(state.service().metrics().snapshot().turns, 1);
        assert_eq!(tool_event_count(&state, &run_id), 0);
    }

    #[tokio::test]
    async fn request_persist_failpoint_does_not_call_inner() {
        let path = temporary_db_path();
        let source = "pub fn run(context: map) -> map { context; }";
        let state = AgentGatewayState::with_agent_source_and_sqlite(
            crate::AgentGatewayConfig::default(),
            source,
            &path,
        )
        .expect("sqlite gateway");
        let admitted = state
            .service()
            .admit(crate::AdmitRunRequest {
                input: json!({"message": "hello"}),
                platform: "durable_provider_tests".to_string(),
                ..crate::AdmitRunRequest::default()
            })
            .await
            .expect("admit");
        state
            .persistence()
            .expect("sqlite")
            .inject_fail_model_requested_append();
        let inner = ScriptedProvider::new();
        inner.push_ok(text_ok("should not run"));
        let host = host_for(&state, &admitted.run_id, inner.clone());
        let envelope = host.call(&request(), &RunCancellation::new());
        assert_eq!(envelope["ok"], json!(false), "{envelope}");
        assert_eq!(
            envelope["error"]["code"],
            json!("provider_step_persist_failed")
        );
        assert_eq!(inner.call_count(), 0);
        assert_eq!(tool_event_count(&state, &admitted.run_id), 0);
        assert_eq!(
            events_named(&state, &admitted.run_id, "model.requested").len(),
            0
        );
        drop(state);
        let _ = std::fs::remove_file(path);
    }

    struct SqliteGateway {
        path: std::path::PathBuf,
        state: Option<AgentGatewayState>,
        run_id: String,
    }

    impl SqliteGateway {
        fn state(&self) -> &AgentGatewayState {
            self.state.as_ref().expect("sqlite gateway")
        }
    }

    impl Drop for SqliteGateway {
        fn drop(&mut self) {
            self.state.take();
            let _ = std::fs::remove_file(&self.path);
            let mut wal = self.path.as_os_str().to_os_string();
            wal.push("-wal");
            let _ = std::fs::remove_file(wal);
            let mut shm = self.path.as_os_str().to_os_string();
            shm.push("-shm");
            let _ = std::fs::remove_file(shm);
        }
    }

    async fn sqlite_gateway() -> SqliteGateway {
        let mut fixture = SqliteGateway {
            path: temporary_db_path(),
            state: None,
            run_id: String::new(),
        };
        let state = AgentGatewayState::with_agent_source_and_sqlite(
            AgentGatewayConfig::default(),
            "pub fn run(context: map) -> map { context; }",
            &fixture.path,
        )
        .expect("sqlite gateway");
        fixture.state = Some(state);
        let admitted = fixture
            .state()
            .service()
            .admit(AdmitRunRequest {
                input: json!({"message": "hello"}),
                platform: "durable_provider_tests".to_string(),
                ..AdmitRunRequest::default()
            })
            .await
            .expect("admit");
        fixture.run_id = admitted.run_id;
        fixture
    }

    /// Releases the persist seam and joins the owned caller on every exit,
    /// including an assertion panic before the explicit join.
    struct OwnedPersistCall {
        block: Option<PersistBlockGuard>,
        worker: Option<JoinHandle<JsonValue>>,
    }

    impl OwnedPersistCall {
        fn release_and_join(&mut self) -> Option<std::thread::Result<JsonValue>> {
            if let Some(block) = self.block.take() {
                block.release();
            }
            self.worker.take().map(JoinHandle::join)
        }
    }

    impl Drop for OwnedPersistCall {
        fn drop(&mut self) {
            let _ = self.release_and_join();
        }
    }

    fn call_during_request_persist(
        state: &AgentGatewayState,
        run_id: &str,
        inner: ScriptedProvider,
        cancel: &RunCancellation,
        arm: impl FnOnce(),
    ) -> JsonValue {
        let block = state.persistence().expect("sqlite").inject_block_persist();
        let host = host_for(state, run_id, inner);
        let request = request();
        let worker_cancel = cancel.clone();
        let worker = std::thread::spawn(move || host.call(&request, &worker_cancel));
        let mut owned = OwnedPersistCall {
            block: Some(block),
            worker: Some(worker),
        };
        owned.block.as_ref().expect("persist block").wait_entered();
        arm();
        match owned.release_and_join() {
            Some(Ok(envelope)) => envelope,
            Some(Err(payload)) => std::panic::resume_unwind(payload),
            None => panic!("persist call worker missing"),
        }
    }

    fn refusal_facts(
        state: &AgentGatewayState,
        run_id: &str,
        inner: &ScriptedProvider,
        envelope: &JsonValue,
    ) -> (
        u64,
        usize,
        usize,
        usize,
        usize,
        JsonValue,
        JsonValue,
        JsonValue,
    ) {
        (
            inner.call_count(),
            events_named(state, run_id, "model.requested").len(),
            events_named(state, run_id, "model.failed").len(),
            events_named(state, run_id, "model.completed").len(),
            events_named(state, run_id, "interrupted_provider").len(),
            envelope["ok"].clone(),
            envelope["error"]["code"].clone(),
            envelope["error"]["message"].clone(),
        )
    }

    fn assert_fresh_request_kept_and_external_call_refused(
        state: &AgentGatewayState,
        run_id: &str,
        inner: &ScriptedProvider,
        before: &[JsonValue],
        envelope: &JsonValue,
        code: &str,
        message: &str,
    ) {
        assert_eq!(
            refusal_facts(state, run_id, inner, envelope),
            (0, 1, 0, 0, 0, json!(false), json!(code), json!(message),),
            "{envelope}"
        );
        let events = state.service().run_events(run_id);
        assert_eq!(events.len(), before.len() + 1, "{events:?}");
        assert_eq!(&events[..before.len()], before, "{events:?}");
        let added = events.last().expect("committed model.requested");
        assert_eq!(added["event"], json!("model.requested"));
        assert_eq!(
            added["event_id"],
            json!(crate::domain::durable_provider_event_id(
                run_id,
                1,
                "model.requested"
            ))
        );
        assert_eq!(added["data"]["attempt"], json!(1));
        let previous_seq = before
            .last()
            .and_then(|event| event["seq"].as_u64())
            .unwrap_or(0);
        let added_seq = added["seq"].as_u64().expect("seq");
        assert!(added_seq > previous_seq, "{events:?}");
        let mut seen = std::collections::HashSet::new();
        let mut last_seq = 0;
        for event in &events {
            assert!(
                seen.insert(event["event_id"].as_str().expect("event id").to_string()),
                "duplicate append {}",
                event["event_id"]
            );
            let seq = event["seq"].as_u64().expect("seq");
            assert!(seq > last_seq, "{events:?}");
            last_seq = seq;
        }
    }

    async fn refuse_fresh_request_during_persist(
        reason: CancellationReason,
        code: &str,
        message: &str,
    ) {
        let fixture = sqlite_gateway().await;
        let inner = ScriptedProvider::new();
        inner.push_ok(text_ok("must not run"));
        let cancel = RunCancellation::new();
        let before = fixture.state().service().run_events(&fixture.run_id);
        let envelope = call_during_request_persist(
            fixture.state(),
            &fixture.run_id,
            inner.clone(),
            &cancel,
            || {
                cancel.request(reason);
            },
        );
        assert!(cancel.deadline_instant().is_none());
        assert_eq!(cancel.requested(), Some(reason));
        assert_fresh_request_kept_and_external_call_refused(
            fixture.state(),
            &fixture.run_id,
            &inner,
            &before,
            &envelope,
            code,
            message,
        );
    }

    #[tokio::test]
    async fn post_persist_cancel_requested_refuses_external_call() {
        // Typed stop and user stop share CancellationReason::Requested.
        // They are not separate variants.
        refuse_fresh_request_during_persist(
            CancellationReason::Requested,
            "cancelled",
            "run was cancelled",
        )
        .await;
    }

    #[tokio::test]
    async fn post_persist_cancel_resource_closed_refuses_external_call() {
        refuse_fresh_request_during_persist(
            CancellationReason::ResourceClosed,
            "cancelled",
            "run was cancelled",
        )
        .await;
    }

    #[tokio::test]
    async fn post_persist_cancel_deadline_request_refuses_external_call() {
        refuse_fresh_request_during_persist(
            CancellationReason::Deadline,
            "deadline_elapsed",
            "run deadline elapsed",
        )
        .await;
    }

    #[tokio::test]
    async fn post_persist_cancel_elapsed_deadline_refuses_external_call() {
        let fixture = sqlite_gateway().await;
        let inner = ScriptedProvider::new();
        inner.push_ok(text_ok("must not run"));
        let deadline = Instant::now();
        let cancel = RunCancellation::with_deadline(deadline);
        assert!(cancel.requested().is_none());
        assert!(cancel.deadline_passed());
        let before = fixture.state().service().run_events(&fixture.run_id);
        let host = host_for(fixture.state(), &fixture.run_id, inner.clone());
        let envelope = host.call(&request(), &cancel);
        assert_eq!(cancel.deadline_instant(), Some(deadline));
        assert!(cancel.requested().is_none());
        assert_fresh_request_kept_and_external_call_refused(
            fixture.state(),
            &fixture.run_id,
            &inner,
            &before,
            &envelope,
            "deadline_elapsed",
            "run deadline elapsed",
        );
    }

    #[tokio::test]
    async fn post_persist_cancel_retry_refuses_external_call() {
        let fixture = sqlite_gateway().await;
        let inner = ScriptedProvider::new();
        inner.push_error(retryable_error());
        inner.push_ok(text_ok("must not run"));
        let host = host_for(fixture.state(), &fixture.run_id, inner.clone());
        let first = host.call(
            &request(),
            &admitted_cancel(fixture.state(), &fixture.run_id),
        );
        assert_eq!(first["ok"], json!(false), "{first}");
        assert_eq!(inner.call_count(), 1);
        let before = fixture.state().service().run_events(&fixture.run_id);
        assert_eq!(
            events_named(fixture.state(), &fixture.run_id, "model.requested").len(),
            1
        );
        assert_eq!(
            events_named(fixture.state(), &fixture.run_id, "model.failed").len(),
            1
        );
        let cancel = RunCancellation::new();
        cancel.request(CancellationReason::Requested);
        let retry_host = host_for(fixture.state(), &fixture.run_id, inner.clone());
        let envelope = retry_host.call(&request(), &cancel);
        assert_eq!(
            refusal_facts(fixture.state(), &fixture.run_id, &inner, &envelope),
            (
                1,
                1,
                1,
                0,
                0,
                json!(false),
                json!("cancelled"),
                json!("run was cancelled"),
            ),
            "{envelope}"
        );
        assert_eq!(
            fixture.state().service().run_events(&fixture.run_id),
            before,
            "retry refusal must not append or reorder"
        );
        assert!(cancel.deadline_instant().is_none());
        assert_eq!(cancel.requested(), Some(CancellationReason::Requested));
    }

    #[tokio::test]
    async fn post_persist_cancel_crash_seam_panics_before_refusal() {
        let fixture = sqlite_gateway().await;
        let inner = ScriptedProvider::new();
        inner.push_ok(text_ok("must not run"));
        fixture
            .state()
            .service()
            .inject_crash_after_provider_request();
        let host = host_for(fixture.state(), &fixture.run_id, inner.clone());
        let deadline = Instant::now();
        let cancel = RunCancellation::with_deadline(deadline);
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            host.call(&request(), &cancel)
        }));
        assert!(
            panicked.is_err(),
            "crash seam must still run before an external-call refusal"
        );
        assert_eq!(inner.call_count(), 0);
        assert_eq!(
            events_named(fixture.state(), &fixture.run_id, "model.requested").len(),
            1
        );
        assert_eq!(cancel.deadline_instant(), Some(deadline));
        assert!(cancel.requested().is_none());
    }
}
