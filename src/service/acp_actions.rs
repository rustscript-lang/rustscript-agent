//! Reviewed ACP actions run through the admitted RSS worker's tool host.

use super::*;
use crate::mcp::executor::AdmissionCancellation;
use crate::runtime::{RunDeliveryError, RunEventSink};
use crate::tool_schema::ToolDescriptor;

const ACTIONS: [(&str, &str); 4] = [
    ("write_file", "write"),
    ("patch", "write"),
    ("terminal", "process"),
    ("process", "process"),
];

pub(crate) struct DelegatedActions {
    service: AgentService,
    scope: acp_session_pins::AcpDelegationScope,
    context: RunContext,
    registry: ToolRegistrySnapshot,
    descriptors: Vec<ToolDescriptor>,
    host: Arc<CapabilityHostState>,
    runner: AgentRunner,
    deadline: Instant,
    calls: Mutex<HashSet<String>>,
}

impl DelegatedActions {
    pub(super) fn new(
        service: AgentService,
        scope: acp_session_pins::AcpDelegationScope,
        context: RunContext,
        registry: ToolRegistrySnapshot,
        host: Arc<CapabilityHostState>,
        deadline: Instant,
    ) -> Option<Self> {
        if !service.acp_bundled_entry() || service.inner.persistence.is_none() {
            return None;
        }
        let handle = service.handle(&scope.run_id)?;
        if handle.pinned_tool.is_none() || host.filesystem.is_none() {
            return None;
        }
        let settings = &context.metadata["approval_settings"];
        let descriptors = ACTIONS
            .iter()
            .filter_map(|(name, mode)| {
                if *mode == "process" && host.processes.is_none() {
                    return None;
                }
                match settings[*mode].as_str() {
                    Some("allow") => (),
                    Some("ask") if settings["reviewer"] == "user" => (),
                    _ => return None,
                }
                registry.descriptor(name).cloned()
            })
            .collect::<Vec<_>>();
        if descriptors.is_empty() {
            return None;
        }
        let runner = service.cached_agent_runner(None).ok()?;
        Some(Self {
            service,
            scope,
            context,
            registry,
            descriptors,
            host,
            runner,
            deadline,
            calls: Mutex::new(HashSet::new()),
        })
    }

    pub(crate) fn descriptors(&self) -> &[ToolDescriptor] {
        &self.descriptors
    }

    pub(crate) fn execute(
        &self,
        name: &str,
        args: &JsonValue,
        transport: AdmissionCancellation,
    ) -> ToolResult {
        self.execute_inner(name, args, transport)
            .unwrap_or_else(|code| ToolResult::failure(code, code))
    }

    fn execute_inner(
        &self,
        name: &str,
        args: &JsonValue,
        transport: AdmissionCancellation,
    ) -> Result<ToolResult, &'static str> {
        let descriptor = self
            .descriptors
            .iter()
            .find(|tool| tool.name == name)
            .ok_or("approval_policy_denied")?;
        self.registry
            .validate_arguments(name, args)
            .map_err(|_| "invalid_arguments")?;
        let run_id = &self.scope.run_id;
        let handle = self.service.handle(run_id).ok_or("acp_run_inactive")?;
        let workspace = handle
            .workspace_authority
            .as_ref()
            .ok_or("workspace_denied")?;
        let deadline = handle
            .cancel
            .deadline_instant()
            .map_or(self.deadline, |run| run.min(self.deadline));
        if transport.is_cancelled()
            || handle.cancel.requested().is_some()
            || Instant::now() >= deadline
        {
            return Err("cancelled");
        }
        workspace.check().map_err(|_| "workspace_denied")?;
        if name == "process" {
            let id = args["process_id"].as_str().ok_or("process_not_found")?;
            if !self
                .host
                .processes
                .as_ref()
                .is_some_and(|table| table.delegated_handle(id, &self.calls.lock().unwrap()))
            {
                return Err("process_not_found");
            }
        }
        let call_id = format!("acp-action:{}", Uuid::new_v4());
        let arguments_json = args.to_string();
        if arguments_json.len() > self.service.inner.config.max_event_bytes {
            return Err("invalid_arguments");
        }
        let deadline_ms = timestamp().saturating_add(
            u64::try_from(
                deadline
                    .saturating_duration_since(Instant::now())
                    .as_millis(),
            )
            .unwrap_or(u64::MAX),
        );
        let bound_transport = transport.clone();
        let _binding = self
            .host
            .lifecycle
            .bind_delegated_call(
                &call_id,
                deadline_ms,
                Arc::new(move || bound_transport.is_cancelled() || Instant::now() >= deadline),
            )
            .map_err(|error| error.code())?;
        self.register(
            &handle,
            descriptor,
            &call_id,
            &arguments_json,
            workspace.generation(),
            deadline_ms,
            &transport,
        )
        .map_err(|_| "acp_action_registration_failed")?;
        self.calls.lock().unwrap().insert(call_id.clone());

        let cancellation = RunCancellation::with_deadline(deadline);
        let mut bridges = self.host.host_bridges(
            cancellation.clone(),
            Some(Arc::clone(&self.service.inner.metrics)),
        );
        bridges.pinned_tool = handle.pinned_tool.clone();
        // Only manual ask policy is exposed here. Install the existing durable
        // approval bridge, without giving this worker a model provider.
        bridges.provider = Some(Arc::new(crate::durable_provider::DurableProviderHost::new(
            self.service.clone(),
            run_id.clone(),
            Arc::new(NoModel),
            Arc::clone(&self.service.inner.metrics),
        )));
        let source = transport.clone();
        let cancel = cancellation.clone();
        let lifecycle = Arc::clone(&self.host.lifecycle);
        let watch_id = call_id.clone();
        let parent = handle.cancel.clone();
        let watcher = tokio::spawn(async move {
            loop {
                if source.is_cancelled() || parent.requested().is_some() || cancel.deadline_passed()
                {
                    #[cfg(feature = "workspace-io-fault")]
                    lifecycle.park_delegated_cancellation_for_test().await;
                    lifecycle.request_call_cancellation(&watch_id);
                    cancel.request(CancellationReason::Requested);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        });
        if transport.is_cancelled() {
            cancellation.request(CancellationReason::Requested);
            self.host.lifecycle.request_call_cancellation(&call_id);
        }
        let mut context = self.context.clone();
        context.metadata["deadline_at_ms"] = json!(deadline_ms);
        let input = VmValue::map(vec![
            (VmValue::string("context"), context.to_vm_value()),
            (
                VmValue::string("host_acp_action"),
                json_to_vm_value(
                    &json!({"id":call_id,"name":name,"arguments_json":arguments_json}),
                ),
            ),
        ]);
        let observed = self
            .runner
            .clone()
            .with_host(bridges)
            .run_with_context_and_events(input, &mut NoEvents, &cancellation);
        watcher.abort();
        if let Err(error) = &observed {
            tracing::debug!(run_id, call_id, tool = name, %error, "delegated RSS action worker stopped");
        }
        let settled = self
            .host
            .lifecycle
            .settle_call(&call_id)
            .map_err(|_| "acp_action_settlement_failed")?;
        if let Some(receipt) = settled.result {
            return Ok(receipt.result().clone());
        }
        if let Some(result) = self
            .service
            .replay_durable_tool_result(run_id, &call_id, name)
            .map_err(|_| "acp_action_settlement_failed")?
        {
            return Ok(result);
        }
        if settled.retained != 0 {
            return Err("acp_action_settlement_pending");
        }
        let outcome = observed
            .map(|vm| vm_value_to_json(&vm))
            .unwrap_or(JsonValue::Null);
        let code = outcome["error"]["code"]
            .as_str()
            .filter(|code| !code.is_empty())
            .unwrap_or(if cancellation.requested().is_some() {
                "cancelled"
            } else {
                "acp_action_failed"
            });
        let message = outcome["error"]["message"].as_str().unwrap_or(code);
        let failure = ToolResult::failure(code, message);
        self.service.clear_pending_approval_preview(
            run_id,
            &format!("guardian-approval:{run_id}:{call_id}"),
        );
        self.service
            .commit_tool_step(
                run_id,
                "tool.failed",
                json!({"tool_call_id":call_id,"name":name,"error_code":code,"ok":false}),
                Some(&failure),
            )
            .map_err(|_| "acp_action_settlement_failed")?;
        Ok(failure)
    }

    pub(crate) fn close(&self, deadline: Instant) -> bool {
        self.host.processes.as_ref().is_none_or(|processes| {
            processes.close_delegated(&self.calls.lock().unwrap(), deadline)
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn register(
        &self,
        handle: &Arc<RunHandle>,
        tool: &ToolDescriptor,
        call_id: &str,
        arguments: &str,
        generation: u64,
        deadline_ms: u64,
        transport: &AdmissionCancellation,
    ) -> Result<(), EventCommitError> {
        let inner = &self.service.inner;
        let _serial = inner.commit_gate.lock();
        if handle.is_terminal()
            || handle.cancel.requested().is_some()
            || transport.is_cancelled()
            || timestamp() >= deadline_ms
        {
            return Err(EventCommitError::Cancelled);
        }
        let reserved = {
            let store = inner.store.read();
            let scope = &self.scope;
            let run = store
                .runs
                .get(&scope.run_id)
                .ok_or(EventCommitError::Terminal)?;
            if run_is_terminal(&run.status) || run.session_id != scope.session_id {
                return Err(EventCommitError::Terminal);
            }
            let session = store
                .sessions
                .get(&scope.session_id)
                .ok_or(EventCommitError::MissingParent)?;
            let (parent, name) =
                lookup_tool_call_parent(&store, &scope.session_id, &scope.tool_call_id)
                    .ok_or(EventCommitError::MissingParent)?;
            if name != acp_session_pins::DELEGATION_TOOL_NAME
                || !session.messages.iter().any(|message| {
                    message.id == parent && message.run_id.as_deref() == Some(&scope.run_id)
                })
            {
                return Err(EventCommitError::MissingParent);
            }
            let mut event = event_candidate(
                run,
                "tool.requested",
                json!({
                    "tool_call_id":call_id,"name":tool.name,"risk_class":tool.risk_class,
                    "outer_tool_call_id":scope.tool_call_id,"generation":generation,
                    "deadline_at_ms":deadline_ms,"registry_identity":self.registry.identity(),
                }),
                inner.config.max_event_bytes,
            );
            event.event_id = durable_tool_event_id(&scope.run_id, call_id, "tool.requested");
            let id = durable_message_id(&scope.run_id, "acp-action", call_id);
            let content = json!([{"type":"tool_call","tool_call_id":call_id,"name":tool.name,"arguments_json":arguments}]);
            let metadata = json!({"acp_action":true});
            let ordinal = next_message_ordinal(session);
            let message = SessionMessage {
                id: id.clone(),
                session_id: scope.session_id.clone(),
                role: "tool".to_string(),
                content: content.clone(),
                created_at: event.timestamp,
                run_id: Some(scope.run_id.clone()),
                finish_reason: None,
                name: Some(tool.name.clone()),
                tool_call_id: Some(call_id.to_string()),
                parent_message_id: Some(parent.clone()),
                token_estimate: None,
                metadata: metadata.clone(),
                ordinal: Some(ordinal),
            };
            let payload = json!({
                "run_id":scope.run_id,"session_id":scope.session_id,"event_id":event.event_id,
                "event_type":event.event,"payload_json":event.data.to_string(),"now_ms":event.timestamp,
                "max_events":inner.config.max_events_per_run,"message_id":id,"role":"tool",
                "content_json":content.to_string(),"name":tool.name,"tool_call_id":call_id,
                "parent_message_id":parent,"token_estimate":0,"metadata_json":metadata.to_string(),
                "finish_reason":"","seq":event.seq,"ordinal":ordinal,
            });
            ReservedCommit {
                event,
                message: Some(message),
                persist_payload: payload,
                kind: PersistKind::Step,
                max_events_per_run: inner.config.max_events_per_run,
            }
        };
        persist_and_apply(&inner.store, inner.persistence.as_deref(), reserved)
    }
}

struct NoModel;
impl AgentProviderHost for NoModel {
    fn call(&self, _: &JsonValue, _: &RunCancellation) -> JsonValue {
        json!({"ok":false,"code":"provider_disabled"})
    }
}

struct NoEvents;
impl RunEventSink for NoEvents {
    fn deliver(&mut self, _: VmValue) -> Result<(), RunDeliveryError> {
        Ok(())
    }
}
