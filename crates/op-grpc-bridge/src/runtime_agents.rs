//! AgentController: durable lasting-agent records, ownership, messages,
//! step versions and request (workstack) records over the core orchestration
//! append owner. This module never decides grants; every effect uses the role
//! container's identity-bound FUSE path.
use crate::core::{
    BackendStateUpdate, MethodOperation, OrchestrationRecord, OrchestrationRecordUpdate,
    StateScope,
};
use crate::runtime::{BackendContext, BackendOutcome, RuntimeError};
use crate::runtime_step::{self, StepInputs, StepLauncher};
use op_agents::agent::*;
use op_agents::orchestration::*;
use op_agents::recipes::{
    self, AgentDefinition, OperationBinding, RecipeStatus, RunBudget, SourceRef, UtilityPolicy,
};
use op_agents::step::{
    self, FactsBuilder, HostStepPolicy, StepState, StepMessage, STATUS_DONE, STATUS_NEEDS_REVIEW,
};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use uuid::Uuid;

const METHODS: &[&str] = &[
    "list_agents",
    "get_agent",
    "find_owner",
    "submit_request",
    "get_workstack",
    "list_workstacks",
    "pause_workstack",
    "resume_workstack",
    "cancel_workstack",
    "add_notes",
    "check_step",
    "submit_step",
    "set_step_goals",
    "hold_agent",
    "release_agent",
    "disable_agent",
    "correct_agent",
    "list_execution_roles",
    "get_execution_role",
    "list_utility_policies",
    "get_utility_policy",
    "put_execution_role",
    "disable_execution_role",
    "put_utility_policy",
    "disable_utility_policy",
    "get_workstack_result",
    "list_pending_checkpoints",
    "resume_checkpoint",
];

pub(crate) fn supports(plugin: &str, method: &str) -> bool {
    plugin == "agents" && METHODS.contains(&method)
}

fn refused(message: impl Into<String>) -> RuntimeError {
    RuntimeError::before_effect(anyhow::anyhow!(message.into()))
}

fn parse<T: DeserializeOwned>(args: &Value) -> Result<T, RuntimeError> {
    serde_json::from_value(args.clone()).map_err(|error| RuntimeError::before_effect(error.into()))
}

fn outcome(ctx: &BackendContext<'_>, result: Value) -> BackendOutcome {
    BackendOutcome {
        result,
        state: BackendStateUpdate::Unchanged,
        scope: ctx.caller.private_scope(),
        additional: Vec::new(),
        guard: None,
    }
}

fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

fn hex_encode(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

fn private_scope(ctx: &BackendContext<'_>) -> StateScope {
    ctx.caller.private_scope()
}

pub(crate) struct AgentController<'a> {
    runtime: &'a crate::runtime::Runtime,
}

impl<'a> AgentController<'a> {
    pub(crate) fn new(runtime: &'a crate::runtime::Runtime) -> Self {
        Self { runtime }
    }

    fn core(&self) -> &crate::core::BridgeCore {
        self.runtime.core()
    }

    pub(crate) fn load_agent(
        &self,
        scope: &StateScope,
        agent_id: &str,
    ) -> Result<Option<AgentRecord>, RuntimeError> {
        let record = self
            .core()
            .orchestration_get(scope, AGENT_DOMAIN, &agent_key(agent_id))
            .map_err(RuntimeError::before_effect)?;
        if let Some(record) = record {
            let agent: AgentRecord = serde_json::from_value(record.value)
                .map_err(|error| RuntimeError::before_effect(error.into()))?;
            agent
                .validate()
                .map_err(RuntimeError::before_effect)?;
            return Ok(Some(agent));
        }
        Ok(builtin_agents()
            .into_iter()
            .find(|(agent, _)| agent.agent_id == agent_id)
            .map(|(agent, _)| agent))
    }

    fn load_agent_record_envelope(
        &self,
        scope: &StateScope,
        agent_id: &str,
    ) -> Result<Option<OrchestrationRecord>, RuntimeError> {
        self.core()
            .orchestration_get(scope, AGENT_DOMAIN, &agent_key(agent_id))
            .map_err(RuntimeError::before_effect)
    }

    fn load_agent_version(
        &self,
        scope: &StateScope,
        agent_id: &str,
        version: u64,
    ) -> Result<Option<AgentVersion>, RuntimeError> {
        let record = self
            .core()
            .orchestration_get(
                scope,
                AGENT_DOMAIN,
                &agent_version_key(agent_id, version),
            )
            .map_err(RuntimeError::before_effect)?;
        record
            .map(|record| {
                let version: AgentVersion = serde_json::from_value(record.value)
                    .map_err(|error| RuntimeError::before_effect(error.into()))?;
                version
                    .validate()
                    .map_err(RuntimeError::before_effect)?;
                Ok(version)
            })
            .transpose()
    }

    fn builtin_bundle(
        &self,
        agent_id: &str,
    ) -> Result<Option<(AgentRecord, AgentVersion)>, RuntimeError> {
        Ok(builtin_agents()
            .into_iter()
            .find(|(agent, _)| agent.agent_id == agent_id))
    }

    async fn require_owner_person(&self, caller: &crate::runtime::VerifiedCaller) -> Result<(), RuntimeError> {
        if !caller.direct_user_action() {
            return Err(RuntimeError::denied(
                "owner-person method requires a direct verified person call",
            ));
        }
        let claims = caller.claims();
        if claims.principal_kind != "wireguard-principal" || claims.wireguard_pubkey.is_empty() {
            return Err(RuntimeError::review(
                "owner-person check lacks a verified human principal",
            ));
        }
        let record = crate::human_principal_registry::get_by_pubkey_strict(
            &claims.wireguard_pubkey,
        )
        .await
        .map_err(|_| RuntimeError::review("human principal registry is unavailable"))?;
        let Some(record) = record else {
            return Err(RuntimeError::denied(
                "caller is not a registered human owner",
            ));
        };
        if record.revoked_at != 0 || record.principal_id != caller.principal_id {
            return Err(RuntimeError::denied(
                "caller human principal is revoked or mismatched",
            ));
        }
        Ok(())
    }

    fn page(
        &self,
        scope: &StateScope,
        prefix: &str,
        input: &PageInput,
    ) -> Result<Vec<(String, OrchestrationRecord)>, RuntimeError> {
        input.validate().map_err(RuntimeError::before_effect)?;
        self.core()
            .orchestration_list(
                scope,
                AGENT_DOMAIN,
                prefix,
                input.after.as_deref(),
                usize::from(input.limit),
            )
            .map_err(RuntimeError::before_effect)
    }

    fn load_workstack(
        &self,
        scope: &StateScope,
        id: &str,
    ) -> Result<Option<(WorkstackRecord, OrchestrationRecord)>, RuntimeError> {
        let key = if id.starts_with("workstack:") {
            workstack_key(id)
        } else {
            workstack_key(&format!("workstack:{id}"))
        };
        self.core()
            .orchestration_get(scope, AGENT_DOMAIN, &key)
            .map_err(RuntimeError::before_effect)?
            .map(|record| {
                let ws: WorkstackRecord = serde_json::from_value(record.value.clone())
                    .map_err(|error| RuntimeError::before_effect(error.into()))?;
                ws.validate().map_err(RuntimeError::before_effect)?;
                Ok((ws, record))
            })
            .transpose()
    }

    fn owner_of(
        &self,
        scope: &StateScope,
        component: &str,
    ) -> Result<Option<String>, RuntimeError> {
        let record = self
            .core()
            .orchestration_get(scope, AGENT_DOMAIN, &owner_key(component))
            .map_err(RuntimeError::before_effect)?;
        Ok(record.and_then(|record| {
            record
                .value
                .get("agent_id")
                .and_then(Value::as_str)
                .map(str::to_owned)
        }))
    }

    fn summarize(&self, ws: &WorkstackRecord) -> RunSummary {
        RunSummary {
            workstack_id: ws.workstack_id.clone(),
            root_id: ws.root_id.clone(),
            requestor_principal_id: ws.requestor_principal_id.clone(),
            requestor_session_id: ws.requestor_session_id.clone(),
            lead_agent_id: ws.lead_agent_id.clone(),
            lifecycle: ws.lifecycle,
            agents_asked: ws.agents_asked.clone(),
            phases: ws.phases.clone(),
            budget: ws.budget.clone(),
            evidence: ws.evidence.clone(),
            result: ws.result.clone(),
            revision: ws.revision,
            created_at_unix_ms: ws.created_at_unix_ms,
            updated_at_unix_ms: ws.updated_at_unix_ms,
            pending_reasons: ws.pending_reasons.clone(),
            outcome: Some(MethodOutcome::Available),
            reason: None,
        }
    }

    fn create_agent_bundle(
        &self,
        operation: &MethodOperation,
        agent: &AgentRecord,
        version: &AgentVersion,
        component: Option<&str>,
    ) -> Result<(), RuntimeError> {
        let writer = self
            .core()
            .orchestration_writer(operation, AGENT_DOMAIN, &agent_key(&agent.agent_id))
            .map_err(RuntimeError::before_effect)?;
        let mut updates = vec![
            OrchestrationRecordUpdate {
                key: agent_key(&agent.agent_id),
                expected_revision: None,
                value: serde_json::to_value(agent)
                    .map_err(|error| RuntimeError::before_effect(error.into()))?,
            },
            OrchestrationRecordUpdate {
                key: agent_version_key(&agent.agent_id, version.version),
                expected_revision: None,
                value: serde_json::to_value(version)
                    .map_err(|error| RuntimeError::before_effect(error.into()))?,
            },
        ];
        if let Some(component_id) = component {
            updates.push(OrchestrationRecordUpdate {
                key: owner_key(component_id),
                expected_revision: None,
                value: json!({
                    "component_id": component_id,
                    "agent_id": agent.agent_id,
                    "updated_at_unix_ms": now_ms(),
                }),
            });
        }
        self.core()
            .orchestration_cas_records(&writer, updates)
            .map(|_| ())
            .map_err(RuntimeError::before_effect)
    }

    fn ensure_builtins_if_agent(
        &self,
        operation: &MethodOperation,
        agent_id: &str,
    ) -> Result<(), RuntimeError> {
        let scope = operation.owner.clone();
        if let Some(record) = self.load_agent_record_envelope(&scope, agent_id)? {
            let _ = record;
            return Ok(());
        }
        if let Some((agent, version)) = self.builtin_bundle(agent_id)? {
            self.create_agent_bundle(operation, &agent, &version, None)?;
        }
        Ok(())
    }

    async fn process_queued_message(
        &self,
        ctx: &BackendContext<'_>,
        agent: &AgentRecord,
        message: &MessageRecord,
        workstack: &WorkstackRecord,
    ) -> Result<Option<WorkstackRecord>, RuntimeError> {
        let scope = private_scope(ctx);
        let step_digest = agent
            .step_digest
            .clone()
            .unwrap_or_else(|| runtime_step::BASE_STEP_DIGEST.to_owned());
        let launcher = StepLauncher::default();
        let admitted = runtime_step::load_admitted_step(self.runtime, &scope, &step_digest)?;
        if admitted.bytes.is_empty() {
            return Ok(None);
        }
        let state_record = self
            .core()
            .orchestration_get(&scope, AGENT_DOMAIN, &agent_state_key(&agent.agent_id))
            .map_err(RuntimeError::before_effect)?;
        let (state_revision, state_bytes) = match state_record.as_ref() {
            Some(record) => {
                let state: AgentState = serde_json::from_value(record.value.clone())
                    .map_err(|error| RuntimeError::before_effect(error.into()))?;
                state.validate().map_err(RuntimeError::before_effect)?;
                let bytes = decode_hex_exact(&state.state_hex, AGENT_STATE_BYTES)?;
                (Some(record.revision), bytes)
            }
            None => (None, StepState::default().encode().map_err(|e| RuntimeError::before_effect(anyhow::anyhow!(e)))?.to_vec()),
        };
        let state_view = StepState::decode(&state_bytes)
            .map_err(|e| RuntimeError::before_effect(anyhow::anyhow!(e)))?;

        let now = now_ms();
        let remaining = workstack.budget.max_cost_microunits;
        let mut facts = FactsBuilder::new(now, &workstack.budget, remaining);
        facts.set_depth(workstack.depth);
        let workstack_handle = facts
            .offer_workstack(
                workstack.workstack_id.clone(),
                workstack.budget.deadline_unix_ms,
                workstack.budget.deadline_unix_ms <= now,
                agent.notes.is_empty(),
                workstack.expansion_count.into(),
            )
            .map_err(|e| RuntimeError::before_effect(anyhow::anyhow!(e)))?;
        let component_handle = if let Some(component) = &workstack.component_id {
            Some(
                facts
                    .offer_component(
                        component.clone(),
                        agent.components.iter().any(|c| c == component),
                        agent.notes.is_empty(),
                    )
                    .map_err(|e| RuntimeError::before_effect(anyhow::anyhow!(e)))?,
            )
        } else {
            None
        };
        let owner_handle = if let Some(component) = &workstack.component_id {
            if let Some(owner) = self.owner_of(&scope, component)? {
                if owner != agent.agent_id {
                    Some(
                        facts
                            .offer_agent(owner.clone(), true, false)
                            .map_err(|e| RuntimeError::before_effect(anyhow::anyhow!(e)))?,
                    )
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        };
        let evidence_mask: u64 = workstack
            .evidence
            .iter()
            .enumerate()
            .fold(0u64, |mask, (index, evidence)| {
                if evidence.satisfied && index < 32 {
                    mask | (1u64 << index)
                } else {
                    mask
                }
            });
        for (index, evidence) in workstack.evidence.iter().enumerate().take(32) {
            let handle = facts
                .offer_evidence(evidence.reference.clone(), evidence.satisfied)
                .map_err(|e| RuntimeError::before_effect(anyhow::anyhow!(e)))?;
            let _ = (handle, index);
        }
        facts.set_evidence_required(evidence_mask);
        let ordered = facts.finish();
        let mut message_form = StepMessage {
            form_version: step::STEP_FORM_VERSION,
            kind_code: message_kind_code(message.kind),
            flags: 0,
            depth: message.depth,
            sender_handle: 0,
            workstack_handle,
            root_handle: workstack_handle,
            sequence: message.sequence,
            budget_cost_microunits: message
                .budget_share
                .as_ref()
                .map_or(workstack.budget.max_cost_microunits, |b| b.max_cost_microunits),
            budget_tool_calls: message
                .budget_share
                .as_ref()
                .map_or(workstack.budget.max_tool_calls, |b| b.max_tool_calls),
            budget_transitions: message
                .budget_share
                .as_ref()
                .map_or(workstack.budget.max_transitions, |b| b.max_transitions),
            deadline_unix_ms: message
                .budget_share
                .as_ref()
                .map_or(workstack.budget.deadline_unix_ms, |b| b.deadline_unix_ms),
            evidence_mask: 0,
            scope_mask: 0,
        };
        if workstack.evidence.iter().all(|e| e.satisfied) && !workstack.evidence.is_empty() {
            message_form.flags |= step::MSG_FLAG_EVIDENCE_SATISFIED;
        }
        if agent.notes.is_empty() {
            message_form.flags |= step::MSG_FLAG_NEEDS_STUDY;
        }
        if component_handle.is_some() {
            message_form.flags |= step::MSG_FLAG_OWNED_COMPONENT;
        }
        if let Some(owner) = owner_handle {
            let _ = owner;
        }
        let message_bytes = message_form
            .encode()
            .map_err(|e| RuntimeError::before_effect(anyhow::anyhow!(e)))?;
        let state_encoded = StepState::decode(&state_bytes)
            .and_then(|s| s.encode())
            .map_err(|e| RuntimeError::before_effect(anyhow::anyhow!(e)))?;
        let facts_bytes = ordered
            .facts
            .encode()
            .map_err(|e| RuntimeError::before_effect(anyhow::anyhow!(e)))?;
        let input_digest = step::input_digest(&state_encoded, &message_bytes, &facts_bytes)
            .map_err(|e| RuntimeError::before_effect(anyhow::anyhow!(e)))?;
        let inputs = StepInputs {
            state: state_encoded,
            message: message_bytes,
            facts: facts_bytes,
        };
        let (step_status, out) = launcher
            .run(&admitted.bytes, &inputs, None)
            .await?;
        let (out_state, out_actions) = StepInputs::decode_outputs(&out)?;
        let policy = HostStepPolicy::default();
        let mut answer = step::validate_answer(&out_state, &out_actions, &ordered, &policy)
            .map_err(|error| RuntimeError::before_effect(anyhow::anyhow!(error)))?;
        answer.status = step_status;
        let new_state = answer.state.clone();
        let new_state_bytes = new_state
            .encode()
            .map_err(|e| RuntimeError::before_effect(anyhow::anyhow!(e)))?;
        let state_digest = sha256_hex(&new_state_bytes);
        let mut updated_agent = agent.clone();
        updated_agent.revision = updated_agent
            .revision
            .checked_add(1)
            .ok_or_else(|| refused("agent revision exhausted"))?;
        updated_agent.results.steps_recorded = updated_agent.results.steps_recorded.saturating_add(1);
        updated_agent.results.updated_at_unix_ms = now;
        updated_agent.last_input_digest = Some(input_digest.clone());
        updated_agent.last_actions = step::typed_actions(&answer.actions);
        updated_agent.updated_at_unix_ms = now;
        updated_agent
            .validate()
            .map_err(RuntimeError::before_effect)?;
        let mut updated_message = message.clone();
        updated_message.read = true;
        updated_message.revision = updated_message
            .revision
            .checked_add(1)
            .ok_or_else(|| refused("message revision exhausted"))?;
        updated_message
            .validate()
            .map_err(RuntimeError::before_effect)?;
        let (mut updated_workstack, mut next_actions, mut pending_reasons) =
            self.plan_step_outcome(workstack, &answer.actions, &ordered, answer.status)?;
        updated_workstack.revision = updated_workstack
            .revision
            .checked_add(1)
            .ok_or_else(|| refused("workstack revision exhausted"))?;
        updated_workstack.updated_at_unix_ms = now;
        updated_workstack.pending_reasons = pending_reasons.clone();
        updated_workstack
            .validate()
            .map_err(RuntimeError::before_effect)?;
        let new_state_record = AgentState {
            agent_id: agent.agent_id.clone(),
            form_version: new_state.form_version,
            state_hex: hex_encode(&new_state_bytes),
            digest: state_digest,
            updated_at_unix_ms: now,
        };
        new_state_record
            .validate()
            .map_err(RuntimeError::before_effect)?;
        let writer = self
            .core()
            .orchestration_writer(ctx.operation, AGENT_DOMAIN, &agent_state_key(&agent.agent_id))
            .map_err(RuntimeError::before_effect)?;
        let updates = vec![
            OrchestrationRecordUpdate {
                key: agent_state_key(&agent.agent_id),
                expected_revision: state_revision,
                value: serde_json::to_value(&new_state_record)
                    .map_err(|e| RuntimeError::before_effect(e.into()))?,
            },
            OrchestrationRecordUpdate {
                key: message_key(&agent.agent_id, message.sequence),
                expected_revision: self
                    .core()
                    .orchestration_get(
                        &scope,
                        AGENT_DOMAIN,
                        &message_key(&agent.agent_id, message.sequence),
                    )
                    .map_err(RuntimeError::before_effect)?
                    .map(|r| r.revision),
                value: serde_json::to_value(&updated_message)
                    .map_err(|e| RuntimeError::before_effect(e.into()))?,
            },
            OrchestrationRecordUpdate {
                key: agent_key(&agent.agent_id),
                expected_revision: Some(agent.revision),
                value: serde_json::to_value(&updated_agent)
                    .map_err(|e| RuntimeError::before_effect(e.into()))?,
            },
            OrchestrationRecordUpdate {
                key: workstack_key(&workstack.workstack_id),
                expected_revision: Some(workstack.revision),
                value: serde_json::to_value(&updated_workstack)
                    .map_err(|e| RuntimeError::before_effect(e.into()))?,
            },
        ];
        self.core()
            .orchestration_cas_records(&writer, updates)
            .map_err(RuntimeError::before_effect)?;
        // Guide actions that need no new effect: owner asks become committed
        // messages before anything can act on them.
        for action in next_actions.drain(..) {
            if action.kind == AgentActionKind::Ask {
                if let Some(target_handle) = action.target {
                    if let Some(step::FactBinding::Agent { agent_id: target, allowed, .. }) =
                        ordered.binding(target_handle)
                    {
                        if *allowed && target != &agent.agent_id {
                            if updated_workstack.agents_asked.iter().any(|a| a == target) {
                                pending_reasons.push("busy_upstream".into());
                            } else if updated_workstack.depth >= MAX_ASK_DEPTH
                                || updated_workstack.expansion_count as u32 >= MAX_ASKS_PER_ROOT
                            {
                                pending_reasons.push("shared_root_limit_refused".into());
                            } else if let Some(agent_target) = self.load_agent(&scope, target)? {
                                if agent_target.accepts_new_messages() {
                                    let _ = self.enqueue_child_message(
                                        ctx,
                                        &agent_target,
                                        &updated_workstack,
                                        &message,
                                        &action,
                                    )?;
                                }
                            }
                        }
                    }
                }
            }
        }
        if !pending_reasons.is_empty() {
            updated_workstack.pending_reasons = pending_reasons;
            updated_workstack.updated_at_unix_ms = now_ms();
            updated_workstack.revision = updated_workstack
                .revision
                .checked_add(1)
                .unwrap_or(updated_workstack.revision);
            let writer = self
                .core()
                .orchestration_writer(ctx.operation, AGENT_DOMAIN, &workstack_key(&updated_workstack.workstack_id))
                .map_err(RuntimeError::before_effect)?;
            self.core()
                .orchestration_cas(
                    &writer,
                    Some(updated_workstack.revision.saturating_sub(1)),
                    serde_json::to_value(&updated_workstack)
                        .map_err(|e| RuntimeError::before_effect(e.into()))?,
                )
                .map_err(RuntimeError::before_effect)?;
        }
        Ok(Some(updated_workstack))
    }

    fn plan_step_outcome(
        &self,
        workstack: &WorkstackRecord,
        actions: &[step::StepAction],
        ordered: &step::OrderedFacts,
        status: u16,
    ) -> Result<(WorkstackRecord, Vec<step::StepAction>, Vec<String>), RuntimeError> {
        let mut next = workstack.clone();
        let mut pending = Vec::new();
        let mut deferred = Vec::new();
        if status == STATUS_NEEDS_REVIEW {
            next.lifecycle = WorkstackLifecycle::NeedsReview;
            pending.push("step_requested_review".into());
            return Ok((next, deferred, pending));
        }
        if actions.is_empty() {
            next.lifecycle = WorkstackLifecycle::NeedsReview;
            pending.push("step_returned_no_action".into());
            return Ok((next, deferred, pending));
        }
        for action in actions {
            match action.kind {
                AgentActionKind::Study => {
                    pending.push("study_pending_component_reader".into());
                    next.lifecycle = WorkstackLifecycle::Working;
                }
                AgentActionKind::Ask => {
                    deferred.push(action.clone());
                    next.lifecycle = WorkstackLifecycle::Working;
                }
                AgentActionKind::Finish => {
                    let satisfied = ordered
                        .facts
                        .entries
                        .iter()
                        .any(|entry| entry.kind == step::FACT_EVIDENCE
                            && entry.flags & step::FACT_FLAG_EVIDENCE_SATISFIED != 0);
                    if satisfied {
                        next.lifecycle = WorkstackLifecycle::Satisfied;
                        next.result = Some(WorkstackResult {
                            outcome: "satisfied".into(),
                            summary: "evidence satisfied".into(),
                            receipt_refs: Vec::new(),
                            reasoning_unverified: false,
                        });
                    } else {
                        next.lifecycle = WorkstackLifecycle::NeedsReview;
                        pending.push("missing_evidence".into());
                    }
                }
                AgentActionKind::Review => {
                    next.lifecycle = WorkstackLifecycle::NeedsReview;
                    pending.push(format!("review_code_{}", action.code));
                }
                AgentActionKind::Reply => {
                    pending.push("reply_requires_existing_receipts".into());
                    next.lifecycle = WorkstackLifecycle::Working;
                }
                AgentActionKind::Wait => {
                    next.lifecycle = WorkstackLifecycle::Working;
                    pending.push("waiting_for_named_result".into());
                }
                AgentActionKind::Think
                | AgentActionKind::Find
                | AgentActionKind::Call
                | AgentActionKind::Run
                | AgentActionKind::Improve
                | AgentActionKind::Split
                | AgentActionKind::Merge => {
                    next.lifecycle = WorkstackLifecycle::NeedsReview;
                    pending.push(format!("action_{:?}_requires_executor_or_authority", action.kind));
                }
            }
        }
        Ok((next, deferred, pending))
    }

    fn enqueue_child_message(
        &self,
        ctx: &BackendContext<'_>,
        target: &AgentRecord,
        workstack: &WorkstackRecord,
        parent: &MessageRecord,
        action: &step::StepAction,
    ) -> Result<(), RuntimeError> {
        let scope = private_scope(ctx);
        let Some(target_record) = self.load_agent_record_envelope(&scope, &target.agent_id)? else {
            return Ok(());
        };
        let mut target_agent: AgentRecord = serde_json::from_value(target_record.value.clone())
            .map_err(|e| RuntimeError::before_effect(e.into()))?;
        let sequence = target_agent.next_message_sequence;
        target_agent.next_message_sequence = sequence
            .checked_add(1)
            .ok_or_else(|| refused("message sequence exhausted"))?;
        target_agent.open_request_count = target_agent.open_request_count.saturating_add(1);
        target_agent.revision = target_agent
            .revision
            .checked_add(1)
            .ok_or_else(|| refused("agent revision exhausted"))?;
        target_agent.updated_at_unix_ms = now_ms();
        let child_scope = parent.scope.clone().map(|scope| MessageScope {
            project_id: scope.project_id.clone(),
            resources: scope.resources.clone(),
            read_only: scope.read_only,
        });
        let child = MessageRecord {
            message_id: format!("message:{}:{}", target.agent_id, sequence),
            agent_id: target.agent_id.clone(),
            sequence,
            sender: parent.agent_id.clone(),
            kind: AgentMessageKind::Request,
            workstack_id: Some(workstack.workstack_id.clone()),
            root_id: Some(workstack.root_id.clone()),
            budget_share: parent.budget_share.clone(),
            scope: child_scope,
            evidence_wanted: parent.evidence_wanted.clone(),
            text_ref: None,
            payload: json!({"reasoning": "owner ask", "budget_share": action.budget_share}),
            reply_to: Some(parent.message_id.clone()),
            receipts: Vec::new(),
            missing_evidence: Vec::new(),
            depth: parent.depth.saturating_add(1),
            read: false,
            created_at_unix_ms: now_ms(),
            revision: 1,
        };
        child
            .validate()
            .map_err(RuntimeError::before_effect)?;
        let mut updated_workstack = workstack.clone();
        updated_workstack.agents_asked.push(target.agent_id.clone());
        updated_workstack.expansion_count = updated_workstack
            .expansion_count
            .saturating_add(1);
        updated_workstack.ask_refs.push(child.message_id.clone());
        updated_workstack.updated_at_unix_ms = now_ms();
        updated_workstack.revision = updated_workstack
            .revision
            .checked_add(1)
            .ok_or_else(|| refused("workstack revision exhausted"))?;
        updated_workstack
            .validate()
            .map_err(RuntimeError::before_effect)?;
        let writer = self
            .core()
            .orchestration_writer(ctx.operation, AGENT_DOMAIN, &message_key(&child.agent_id, sequence))
            .map_err(RuntimeError::before_effect)?;
        let updates = vec![
            OrchestrationRecordUpdate {
                key: message_key(&child.agent_id, sequence),
                expected_revision: None,
                value: serde_json::to_value(&child)
                    .map_err(|e| RuntimeError::before_effect(e.into()))?,
            },
            OrchestrationRecordUpdate {
                key: agent_key(&target_agent.agent_id),
                expected_revision: Some(target_record.revision),
                value: serde_json::to_value(&target_agent)
                    .map_err(|e| RuntimeError::before_effect(e.into()))?,
            },
            OrchestrationRecordUpdate {
                key: workstack_key(&updated_workstack.workstack_id),
                expected_revision: Some(workstack.revision),
                value: serde_json::to_value(&updated_workstack)
                    .map_err(|e| RuntimeError::before_effect(e.into()))?,
            },
        ];
        self.core()
            .orchestration_cas_records(&writer, updates)
            .map(|_| ())
            .map_err(RuntimeError::before_effect)
    }

    fn load_definition_head(
        &self,
        scope: &StateScope,
        kind: &str,
        id: &str,
    ) -> Result<Option<(OrchestrationRecord, u64)>, RuntimeError> {
        let head = self
            .core()
            .orchestration_get(scope, AGENT_DOMAIN, &format!("{kind}:{id}"))
            .map_err(RuntimeError::before_effect)?;
        head.map(|record| {
            let version = record
                .value
                .get("version")
                .and_then(Value::as_u64)
                .ok_or_else(|| refused("definition head has no version"))?;
            Ok((record, version))
        })
        .transpose()
    }

    fn load_definition_body(
        &self,
        scope: &StateScope,
        kind: &str,
        id: &str,
        version: u64,
    ) -> Result<Option<Value>, RuntimeError> {
        Ok(self
            .core()
            .orchestration_get(
                scope,
                AGENT_DOMAIN,
                &format!("{kind}_version:{id}:{version:020}"),
            )
            .map_err(RuntimeError::before_effect)?
            .map(|record| record.value))
    }

    fn list_definitions(
        &self,
        scope: &StateScope,
        kind: &str,
        input: &PageInput,
    ) -> Result<RecordPage, RuntimeError> {
        let prefix = format!("{kind}:");
        let rows = self.page(scope, &prefix, input)?;
        let mut records = Vec::new();
        let mut last = None;
        for (key, record) in &rows {
            let id = key.strip_prefix(&prefix).unwrap_or(key);
            let version = record.value.get("version").and_then(Value::as_u64).unwrap_or(0);
            let body = if version > 0 {
                self.load_definition_body(scope, kind, id, version)?
            } else {
                None
            };
            let out = RecordOutput::available(
                json!({"head": record.value, "body": body}),
                record.revision,
            );
            records.push(out);
            last = Some(key.clone());
        }
        let truncated = rows.len() == usize::from(input.limit);
        Ok(RecordPage {
            records,
            next_after: if truncated { last } else { None },
            truncated,
            outcome: Some(MethodOutcome::Available),
            reason: None,
        })
    }

    fn get_definition(
        &self,
        scope: &StateScope,
        kind: &str,
        id: &str,
    ) -> Result<RecordOutput, RuntimeError> {
        let Some((head, version)) = self.load_definition_head(scope, kind, id)? else {
            return Ok(RecordOutput::not_found("definition not found"));
        };
        let body = self.load_definition_body(scope, kind, id, version)?;
        Ok(RecordOutput::available(
            json!({"head": head.value, "body": body}),
            head.revision,
        ))
    }

    async fn put_role(
        &self,
        ctx: &BackendContext<'_>,
        input: PutRoleInput,
    ) -> Result<BackendOutcome, RuntimeError> {
        input.validate().map_err(RuntimeError::before_effect)?;
        self.require_owner_person(ctx.caller).await?;
        let now = now_ms();
        input.role.budget.validate(now).map_err(RuntimeError::before_effect)?;
        if input.role.expires_unix_ms <= now
            || input.role.expires_unix_ms < input.role.budget.deadline_unix_ms
        {
            return Ok(outcome(
                ctx,
                serde_json::to_value(RecordOutput::refused(
                    "role expiry does not cover its budget deadline",
                ))
                .map_err(|e| RuntimeError::before_effect(e.into()))?,
            ));
        }
        for op in &input.role.operations {
            op.validate().map_err(RuntimeError::before_effect)?;
        }
        if let Some(inference) = &input.role.inference {
            inference.validate().map_err(RuntimeError::before_effect)?;
        }
        if let Some(judgment) = &input.role.judgment {
            judgment.validate().map_err(RuntimeError::before_effect)?;
        }
        if input.role.inference.is_some() != input.role.judgment.is_some() {
            return Ok(outcome(
                ctx,
                serde_json::to_value(RecordOutput::refused(
                    "inference and judgment groups must be supplied together",
                ))
                .map_err(|e| RuntimeError::before_effect(e.into()))?,
            ));
        }
        for prefix in &input.role.resource_prefixes {
            recipes::validate_resource_selector(prefix).map_err(RuntimeError::before_effect)?;
        }
        let scope = private_scope(ctx);
        let project = input.role.project_id.clone();
        let role_id = input.role.role_id.clone();
        let previous = self.load_definition_head(&scope, "role", &role_id)?;
        let previous_revision = previous.as_ref().map(|(record, _)| record.revision);
        let previous_version = previous.as_ref().map(|(_, version)| *version).unwrap_or(0);
        if let Some(expected) = input.expected_revision {
            if expected != previous_version && expected != previous_revision.unwrap_or(0) {
                return Ok(outcome(
                    ctx,
                    serde_json::to_value(RecordOutput::refused(
                        "execution role revision conflict",
                    ))
                    .map_err(|e| RuntimeError::before_effect(e.into()))?,
                ));
            }
        }
        let next_version = previous_version
            .checked_add(1)
            .ok_or_else(|| refused("execution role version exhausted"))?;
        let mut role = input.role;
        role.version = next_version;
        role.enabled = true;
        role.approved_by = ctx.caller.principal_id.clone();
        if let Err(error) = role.validate(now) {
            return Ok(outcome(
                ctx,
                serde_json::to_value(RecordOutput::refused(error.to_string()))
                    .map_err(|e| RuntimeError::before_effect(e.into()))?,
            ));
        }
        let writer = self
            .core()
            .owner_definition_writer(
                ctx.operation,
                &project,
                "role",
                &role_id,
                Some(next_version),
                previous_revision,
            )
            .map_err(RuntimeError::before_effect)?;
        let head = json!({"version": next_version, "disabled": false, "retired": []});
        let version_value = serde_json::to_value(&role)
            .map_err(|e| RuntimeError::before_effect(e.into()))?;
        let version_key = format!("role_version:{role_id}:{next_version:020}");
        self.core()
            .orchestration_publish_definition(
                &writer,
                previous_revision,
                head,
                &version_key,
                version_value,
            )
            .map_err(RuntimeError::before_effect)?;
        Ok(outcome(
            ctx,
            serde_json::to_value(RecordOutput::available(
                json!({"role": role, "version": next_version}),
                previous_revision.unwrap_or(0) + 1,
            ))
            .map_err(|e| RuntimeError::before_effect(e.into()))?,
        ))
    }

    async fn disable_definition(
        &self,
        ctx: &BackendContext<'_>,
        kind: &str,
        input: RevisionInput,
    ) -> Result<BackendOutcome, RuntimeError> {
        input.validate().map_err(RuntimeError::before_effect)?;
        self.require_owner_person(ctx.caller).await?;
        let scope = private_scope(ctx);
        let Some((head, version)) = self.load_definition_head(&scope, kind, &input.id)? else {
            return Ok(outcome(
                ctx,
                serde_json::to_value(RecordOutput::not_found("definition not found"))
                    .map_err(|e| RuntimeError::before_effect(e.into()))?,
            ));
        };
        if head.revision != input.expected_revision {
            return Ok(outcome(
                ctx,
                serde_json::to_value(RecordOutput::refused(
                    "definition expected revision mismatch",
                ))
                .map_err(|e| RuntimeError::before_effect(e.into()))?,
            ));
        }
        let body = self
            .load_definition_body(&scope, kind, &input.id, version)?
            .ok_or_else(|| refused("definition body is unavailable"))?;
        let project = body
            .get("project_id")
            .and_then(Value::as_str)
            .ok_or_else(|| refused("definition has no project"))?
            .to_owned();
        let writer = self
            .core()
            .owner_definition_writer(
                ctx.operation,
                &project,
                kind,
                &input.id,
                None,
                Some(head.revision),
            )
            .map_err(RuntimeError::before_effect)?;
        let disabled_head = json!({"version": version, "disabled": true, "retired": []});
        self.core()
            .orchestration_cas(&writer, Some(head.revision), disabled_head)
            .map_err(RuntimeError::before_effect)?;
        Ok(outcome(
            ctx,
            serde_json::to_value(RecordOutput::available(
                json!({"id": input.id, "kind": kind, "disabled": true}),
                head.revision + 1,
            ))
            .map_err(|e| RuntimeError::before_effect(e.into()))?,
        ))
    }

    async fn put_policy(
        &self,
        ctx: &BackendContext<'_>,
        input: PutUtilityPolicyInput,
    ) -> Result<BackendOutcome, RuntimeError> {
        self.require_owner_person(ctx.caller).await?;
        let scope = private_scope(ctx);
        let project = input.policy.project_id.clone();
        if input.policy.policy_id.is_empty()
            || input.policy.project_id.is_empty()
            || input.policy.features.is_empty()
        {
            return Ok(outcome(
                ctx,
                serde_json::to_value(RecordOutput::refused(
                    "utility policy lacks an identifier, project or features",
                ))
                .map_err(|e| RuntimeError::before_effect(e.into()))?,
            ));
        }
        let policy_id = input.policy.policy_id.clone();
        let previous = self.load_definition_head(&scope, "policy", &policy_id)?;
        let previous_revision = previous.as_ref().map(|(record, _)| record.revision);
        let previous_version = previous.as_ref().map(|(_, version)| *version).unwrap_or(0);
        if let Some(expected) = input.expected_revision {
            if expected != previous_version && expected != previous_revision.unwrap_or(0) {
                return Ok(outcome(
                    ctx,
                    serde_json::to_value(RecordOutput::refused(
                        "utility policy revision conflict",
                    ))
                    .map_err(|e| RuntimeError::before_effect(e.into()))?,
                ));
            }
        }
        let next_version = previous_version
            .checked_add(1)
            .ok_or_else(|| refused("utility policy version exhausted"))?;
        let mut policy = input.policy;
        policy.version = next_version;
        policy.approved_by = ctx.caller.principal_id.clone();
        policy.enabled = true;
        policy.validate().map_err(RuntimeError::before_effect)?;
        let writer = self
            .core()
            .owner_definition_writer(
                ctx.operation,
                &project,
                "policy",
                &policy_id,
                Some(next_version),
                previous_revision,
            )
            .map_err(RuntimeError::before_effect)?;
        let head = json!({"version": next_version, "disabled": false, "retired": []});
        let version_value = serde_json::to_value(&policy)
            .map_err(|e| RuntimeError::before_effect(e.into()))?;
        let version_key = format!("policy_version:{policy_id}:{next_version:020}");
        self.core()
            .orchestration_publish_definition(
                &writer,
                previous_revision,
                head,
                &version_key,
                version_value,
            )
            .map_err(RuntimeError::before_effect)?;
        Ok(outcome(
            ctx,
            serde_json::to_value(RecordOutput::available(
                json!({"policy": policy, "version": next_version}),
                previous_revision.unwrap_or(0) + 1,
            ))
            .map_err(|e| RuntimeError::before_effect(e.into()))?,
        ))
    }

    async fn check_step(
        &self,
        ctx: &BackendContext<'_>,
        input: StepVersionInput,
        submit: bool,
    ) -> Result<BackendOutcome, RuntimeError> {
        input.validate().map_err(RuntimeError::before_effect)?;
        let scope = private_scope(ctx);
        let Some(agent) = self.load_agent(&scope, &input.agent_id)? else {
            return Ok(outcome(
                ctx,
                serde_json::to_value(StepGateOutput {
                    agent_id: input.agent_id,
                    base_digest: input.base_digest,
                    candidate_digest: String::new(),
                    passed: false,
                    steps_run: Vec::new(),
                    first_failure: None,
                    outcome: Some(MethodOutcome::NotFound),
                    reason: Some("agent not found".into()),
                })
                .map_err(|e| RuntimeError::before_effect(e.into()))?,
            ));
        };
        let current = agent
            .step_digest
            .clone()
            .unwrap_or_else(|| runtime_step::BASE_STEP_DIGEST.to_owned());
        if let Some(base) = &input.base_digest {
            if base != &current && base != runtime_step::BASE_STEP_DIGEST {
                return Ok(outcome(
                    ctx,
                    serde_json::to_value(StepGateOutput {
                        agent_id: input.agent_id.clone(),
                        base_digest: input.base_digest.clone(),
                        candidate_digest: String::new(),
                        passed: false,
                        steps_run: Vec::new(),
                        first_failure: Some(GateStepResult {
                            step: 1,
                            name: "intake".into(),
                            passed: false,
                            detail: "base digest is not the version in use".into(),
                            digests: Vec::new(),
                        }),
                        outcome: Some(MethodOutcome::Refused),
                        reason: Some("step base digest mismatch".into()),
                    })
                    .map_err(|e| RuntimeError::before_effect(e.into()))?,
                ));
            }
        }
        let (_, candidate_digest) = match step::step_source_digest(&input.source_hex) {
            Ok(value) => value,
            Err(error) => {
                return Ok(outcome(
                    ctx,
                    serde_json::to_value(StepGateOutput {
                        agent_id: input.agent_id,
                        base_digest: input.base_digest,
                        candidate_digest: String::new(),
                        passed: false,
                        steps_run: Vec::new(),
                        first_failure: Some(GateStepResult {
                            step: 1,
                            name: "intake".into(),
                            passed: false,
                            detail: error.to_string(),
                            digests: Vec::new(),
                        }),
                        outcome: Some(MethodOutcome::Refused),
                        reason: Some("step source is malformed".into()),
                    })
                    .map_err(|e| RuntimeError::before_effect(e.into()))?,
                ));
            }
        };
        let mut steps_run = Vec::new();
        let intake_ok = input.source_hex.len() <= MAX_STEP_SOURCE_BYTES * 3;
        steps_run.push(GateStepResult {
            step: 1,
            name: "intake".into(),
            passed: intake_ok,
            detail: if intake_ok { "bounded source".into() } else { "source exceeds bound".into() },
            digests: vec![candidate_digest.clone()],
        });
        let mut first_failure = if intake_ok {
            None
        } else {
            Some(steps_run[0].clone())
        };
        if first_failure.is_none() {
            let launcher = StepLauncher::default();
            match launcher.verify_gate_toolchain() {
                Ok(()) => {
                    steps_run.push(GateStepResult {
                        step: 2,
                        name: "toolchain".into(),
                        passed: true,
                        detail: "pinned zero and guest-exec verified".into(),
                        digests: vec![runtime_step::ZERO_SHA256.into(), runtime_step::GUEST_EXEC_SHA256.into()],
                    });
                }
                Err(error) => {
                    let failure = GateStepResult {
                        step: 2,
                        name: "toolchain".into(),
                        passed: false,
                        detail: error.to_string(),
                        digests: Vec::new(),
                    };
                    steps_run.push(failure.clone());
                    first_failure = Some(failure);
                }
            }
        }
        if first_failure.is_none() {
            match runtime_step::verify_source_contract(&input.source_hex).await {
                Ok(()) => {
                    steps_run.push(GateStepResult {
                        step: 3,
                        name: "contract".into(),
                        passed: true,
                        detail: "zero verify-leaf --contract accepted".into(),
                        digests: vec![candidate_digest.clone()],
                    });
                }
                Err(detail) => {
                    let failure = GateStepResult {
                        step: 3,
                        name: "contract".into(),
                        passed: false,
                        detail,
                        digests: vec![candidate_digest.clone()],
                    };
                    steps_run.push(failure.clone());
                    first_failure = Some(failure);
                }
            }
        }
        let passed = first_failure.is_none();
        if passed && submit {
            let writer = self
                .core()
                .orchestration_writer(ctx.operation, AGENT_DOMAIN, &step_key(&candidate_digest))
                .map_err(RuntimeError::before_effect)?;
            let step_record = json!({
                "digest": candidate_digest,
                "source_hex": input.source_hex,
                "gate_passed": true,
                "gate_steps_run": steps_run,
                "first_failure": Value::Null,
                "created_at_unix_ms": now_ms(),
            });
            let mut updated_agent = agent.clone();
            updated_agent.previous_step_digest = updated_agent.step_digest.clone();
            updated_agent.step_digest = Some(candidate_digest.clone());
            updated_agent.revision = updated_agent
                .revision
                .checked_add(1)
                .ok_or_else(|| refused("agent revision exhausted"))?;
            updated_agent.updated_at_unix_ms = now_ms();
            updated_agent.validate().map_err(RuntimeError::before_effect)?;
            let existing_step = self
                .core()
                .orchestration_get(&scope, AGENT_DOMAIN, &step_key(&candidate_digest))
                .map_err(RuntimeError::before_effect)?;
            let mut updates = Vec::new();
            if existing_step.is_none() {
                updates.push(OrchestrationRecordUpdate {
                    key: step_key(&candidate_digest),
                    expected_revision: None,
                    value: step_record,
                });
            }
            updates.push(OrchestrationRecordUpdate {
                key: agent_key(&agent.agent_id),
                expected_revision: Some(agent.revision),
                value: serde_json::to_value(&updated_agent)
                    .map_err(|e| RuntimeError::before_effect(e.into()))?,
            });
            self.core()
                .orchestration_cas_records(&writer, updates)
                .map_err(RuntimeError::before_effect)?;
        }
        Ok(outcome(
            ctx,
            serde_json::to_value(StepGateOutput {
                agent_id: input.agent_id,
                base_digest: input.base_digest,
                candidate_digest,
                passed,
                steps_run,
                first_failure,
                outcome: Some(if passed {
                    MethodOutcome::Available
                } else {
                    MethodOutcome::Refused
                }),
                reason: None,
            })
            .map_err(|e| RuntimeError::before_effect(e.into()))?,
        ))
    }
}

fn decode_hex_exact(value: &str, expected: usize) -> Result<Vec<u8>, RuntimeError> {
    if value.len() != expected * 2 {
        return Err(refused("record hex buffer has the wrong length"));
    }
    let raw = value.as_bytes();
    let mut out = Vec::with_capacity(expected);
    for pair in raw.chunks_exact(2) {
        let hi = (pair[0] as char)
            .to_digit(16)
            .ok_or_else(|| refused("record hex buffer is malformed"))?;
        let lo = (pair[1] as char)
            .to_digit(16)
            .ok_or_else(|| refused("record hex buffer is malformed"))?;
        out.push(((hi << 4) | lo) as u8);
    }
    Ok(out)
}

fn message_kind_code(kind: AgentMessageKind) -> u16 {
    match kind {
        AgentMessageKind::Request => 1,
        AgentMessageKind::Reply => 2,
        AgentMessageKind::Event => 3,
        AgentMessageKind::Result => 4,
        AgentMessageKind::ComponentChanged => 5,
        AgentMessageKind::ComponentGone => 6,
        AgentMessageKind::Improve => 7,
        AgentMessageKind::BusyUpstream => 8,
        AgentMessageKind::Control => 9,
        AgentMessageKind::Review => 10,
        AgentMessageKind::Study => 11,
    }
}

pub(crate) async fn dispatch(
    ctx: &BackendContext<'_>,
    method: &str,
    args: &Value,
) -> Result<BackendOutcome, RuntimeError> {
    let controller = AgentController::new(ctx.runtime);
    let scope = private_scope(ctx);
    match method {
        "list_agents" => {
            let input: PageInput = parse(args)?;
            let rows = controller.page(&scope, "agent:", &input)?;
            let mut records = Vec::new();
            let mut seen = BTreeSet::new();
            for (key, record) in &rows {
                let id = key.strip_prefix("agent:").unwrap_or(key);
                let agent: AgentRecord = serde_json::from_value(record.value.clone())
                    .map_err(|e| RuntimeError::before_effect(e.into()))?;
                agent.validate().map_err(RuntimeError::before_effect)?;
                seen.insert(id.to_owned());
                records.push(RecordOutput::available(
                    serde_json::to_value(&agent).map_err(|e| RuntimeError::before_effect(e.into()))?,
                    record.revision,
                ));
            }
            for (agent, _) in builtin_agents() {
                if !seen.contains(&agent.agent_id) {
                    records.push(RecordOutput::available(
                        serde_json::to_value(&agent)
                            .map_err(|e| RuntimeError::before_effect(e.into()))?,
                        agent.revision,
                    ));
                }
            }
            let truncated = rows.len() == usize::from(input.limit);
            let next_after = if truncated {
                rows.last().map(|(key, _)| key.clone())
            } else {
                None
            };
            Ok(outcome(
                ctx,
                serde_json::to_value(RecordPage {
                    records,
                    next_after,
                    truncated,
                    outcome: Some(MethodOutcome::Available),
                    reason: None,
                })
                .map_err(|e| RuntimeError::before_effect(e.into()))?,
            ))
        }
        "get_agent" => {
            let input: IdInput = parse(args)?;
            input.validate().map_err(RuntimeError::before_effect)?;
            let output = match controller.load_agent(&scope, &input.id)? {
                Some(agent) => RecordOutput::available(
                    serde_json::to_value(&agent).map_err(|e| RuntimeError::before_effect(e.into()))?,
                    agent.revision,
                ),
                None => RecordOutput::not_found("agent not found"),
            };
            Ok(outcome(
                ctx,
                serde_json::to_value(output).map_err(|e| RuntimeError::before_effect(e.into()))?,
            ))
        }
        "find_owner" => {
            let input: ComponentInput = parse(args)?;
            input.validate().map_err(RuntimeError::before_effect)?;
            let output = match controller.owner_of(&scope, &input.component_id)? {
                Some(agent_id) => {
                    let record = controller.load_agent_record_envelope(&scope, &agent_id)?;
                    RecordOutput::available(
                        json!({
                            "component_id": input.component_id,
                            "agent_id": agent_id,
                            "owner": record.map(|r| r.value),
                        }),
                        record.map(|r| r.revision).unwrap_or(1),
                    )
                }
                None if input.component_id == "malkovich" || input.component_id == "researcher" => {
                    RecordOutput::available(
                        json!({"component_id": input.component_id, "agent_id": input.component_id}),
                        1,
                    )
                }
                None => RecordOutput::not_found("component has no owner"),
            };
            Ok(outcome(
                ctx,
                serde_json::to_value(output).map_err(|e| RuntimeError::before_effect(e.into()))?,
            ))
        }
        "submit_request" => submit_request(ctx, &controller, &scope, parse(args)?).await,
        "get_workstack" => {
            let input: IdInput = parse(args)?;
            input.validate().map_err(RuntimeError::before_effect)?;
            let output = match controller.load_workstack(&scope, &input.id)? {
                Some((ws, _)) => {
                    serde_json::to_value(controller.summarize(&ws))
                        .map_err(|e| RuntimeError::before_effect(e.into()))?
                }
                None => serde_json::to_value(RunSummary {
                    workstack_id: input.id,
                    root_id: String::new(),
                    requestor_principal_id: ctx.caller.principal_id.clone(),
                    requestor_session_id: ctx.caller.session_id.clone(),
                    lead_agent_id: None,
                    lifecycle: WorkstackLifecycle::OutcomeUnknown,
                    agents_asked: Vec::new(),
                    phases: Vec::new(),
                    budget: min_budget()?,
                    evidence: Vec::new(),
                    result: None,
                    revision: 1,
                    created_at_unix_ms: 0,
                    updated_at_unix_ms: 0,
                    pending_reasons: Vec::new(),
                    outcome: Some(MethodOutcome::NotFound),
                    reason: Some("workstack not found".into()),
                })
                .map_err(|e| RuntimeError::before_effect(e.into()))?,
            };
            Ok(outcome(ctx, output))
        }
        "list_workstacks" => {
            let input: PageInput = parse(args)?;
            let rows = controller.page(&scope, "workstack:", &input)?;
            let mut records = Vec::new();
            for (_, record) in &rows {
                let ws: WorkstackRecord = serde_json::from_value(record.value.clone())
                    .map_err(|e| RuntimeError::before_effect(e.into()))?;
                ws.validate().map_err(RuntimeError::before_effect)?;
                records.push(RecordOutput::available(
                    serde_json::to_value(controller.summarize(&ws))
                        .map_err(|e| RuntimeError::before_effect(e.into()))?,
                    record.revision,
                ));
            }
            let truncated = rows.len() == usize::from(input.limit);
            Ok(outcome(
                ctx,
                serde_json::to_value(RecordPage {
                    records,
                    next_after: if truncated {
                        rows.last().map(|(key, _)| key.clone())
                    } else {
                        None
                    },
                    truncated,
                    outcome: Some(MethodOutcome::Available),
                    reason: None,
                })
                .map_err(|e| RuntimeError::before_effect(e.into()))?,
            ))
        }
        "pause_workstack" | "resume_workstack" | "cancel_workstack" => {
            let input: RevisionInput = parse(args)?;
            workstack_transition(ctx, &controller, &scope, method, input).await
        }
        "add_notes" => add_notes(ctx, &controller, &scope, parse(args)?).await,
        "check_step" => controller.check_step(ctx, parse(args)?, false).await,
        "submit_step" => controller.check_step(ctx, parse(args)?, true).await,
        "set_step_goals" => set_step_goals(ctx, &controller, &scope, parse(args)?).await,
        "hold_agent" | "release_agent" | "disable_agent" => {
            agent_status_transition(ctx, &controller, &scope, method, parse(args)?).await
        }
        "correct_agent" => correct_agent(ctx, &controller, &scope, parse(args)?).await,
        "list_execution_roles" => {
            let input: PageInput = parse(args)?;
            let page = controller.list_definitions(&scope, "role", &input)?;
            Ok(outcome(
                ctx,
                serde_json::to_value(page).map_err(|e| RuntimeError::before_effect(e.into()))?,
            ))
        }
        "get_execution_role" => {
            let input: IdInput = parse(args)?;
            input.validate().map_err(RuntimeError::before_effect)?;
            let output = controller.get_definition(&scope, "role", &input.id)?;
            Ok(outcome(
                ctx,
                serde_json::to_value(output).map_err(|e| RuntimeError::before_effect(e.into()))?,
            ))
        }
        "list_utility_policies" => {
            let input: PageInput = parse(args)?;
            let page = controller.list_definitions(&scope, "policy", &input)?;
            Ok(outcome(
                ctx,
                serde_json::to_value(page).map_err(|e| RuntimeError::before_effect(e.into()))?,
            ))
        }
        "get_utility_policy" => {
            let input: IdInput = parse(args)?;
            input.validate().map_err(RuntimeError::before_effect)?;
            let output = controller.get_definition(&scope, "policy", &input.id)?;
            Ok(outcome(
                ctx,
                serde_json::to_value(output).map_err(|e| RuntimeError::before_effect(e.into()))?,
            ))
        }
        "put_execution_role" => controller.put_role(ctx, parse(args)?).await,
        "disable_execution_role" => {
            controller
                .disable_definition(ctx, "role", parse(args)?)
                .await
        }
        "put_utility_policy" => controller.put_policy(ctx, parse(args)?).await,
        "disable_utility_policy" => {
            controller
                .disable_definition(ctx, "policy", parse(args)?)
                .await
        }
        "get_workstack_result" => workstack_result(ctx, &controller, &scope, parse(args)?),
        "list_pending_checkpoints" => {
            let input: PageInput = parse(args)?;
            let rows = controller.page(&scope, "checkpoint:", &input)?;
            let mut records = Vec::new();
            for (_, record) in &rows {
                let checkpoint: PendingCheckpointRecord = serde_json::from_value(record.value.clone())
                    .map_err(|e| RuntimeError::before_effect(e.into()))?;
                checkpoint.validate().map_err(RuntimeError::before_effect)?;
                if !checkpoint.consumed {
                    records.push(RecordOutput::available(
                        serde_json::to_value(&checkpoint)
                            .map_err(|e| RuntimeError::before_effect(e.into()))?,
                        record.revision,
                    ));
                }
            }
            let truncated = rows.len() == usize::from(input.limit);
            Ok(outcome(
                ctx,
                serde_json::to_value(RecordPage {
                    records,
                    next_after: if truncated {
                        rows.last().map(|(key, _)| key.clone())
                    } else {
                        None
                    },
                    truncated,
                    outcome: Some(MethodOutcome::Available),
                    reason: None,
                })
                .map_err(|e| RuntimeError::before_effect(e.into()))?,
            ))
        }
        "resume_checkpoint" => resume_checkpoint(ctx, &controller, &scope, parse(args)?),
        other => Err(RuntimeError::unsupported_before_effect(format!(
            "unknown agents method {other}"
        ))),
    }
}

fn min_budget() -> Result<RunBudget, RuntimeError> {
    Ok(RunBudget {
        max_context_bytes: 1,
        reserved_output_bytes: 0,
        reserved_tool_bytes: 0,
        max_output_tokens: 1,
        max_cost_microunits: 1,
        max_tool_calls: 1,
        max_transitions: 1,
        deadline_unix_ms: now_ms().saturating_add(60_000),
    })
}

async fn submit_request(
    ctx: &BackendContext<'_>,
    controller: &AgentController<'_>,
    scope: &StateScope,
    input: SubmitIntentInput,
) -> Result<BackendOutcome, RuntimeError> {
    input.validate().map_err(RuntimeError::before_effect)?;
    let now = now_ms();
    let mut intent = input.intent;
    intent.budget.validate(now).map_err(RuntimeError::before_effect)?;
    for resource in &intent.resources {
        recipes::validate_resource_selector(resource).map_err(RuntimeError::before_effect)?;
    }
    if intent.budget.deadline_unix_ms <= now {
        return Ok(outcome(
            ctx,
            serde_json::to_value(RunSummary {
                workstack_id: String::new(),
                root_id: String::new(),
                requestor_principal_id: ctx.caller.principal_id.clone(),
                requestor_session_id: ctx.caller.session_id.clone(),
                lead_agent_id: None,
                lifecycle: WorkstackLifecycle::NeedsReview,
                agents_asked: Vec::new(),
                phases: Vec::new(),
                budget: intent.budget,
                evidence: Vec::new(),
                result: None,
                revision: 1,
                created_at_unix_ms: now,
                updated_at_unix_ms: now,
                pending_reasons: vec!["budget_deadline_expired".into()],
                outcome: Some(MethodOutcome::NeedsReview),
                reason: Some("request budget deadline has expired".into()),
            })
            .map_err(|e| RuntimeError::before_effect(e.into()))?,
        ));
    }
    let lead = if let Some(agent_id) = input.agent_id.clone() {
        controller.load_agent(scope, &agent_id)?
    } else if let Some(component) = input.component_id.clone() {
        match controller.owner_of(scope, &component)? {
            Some(agent_id) => controller.load_agent(scope, &agent_id)?,
            None => None,
        }
    } else {
        None
    };
    let Some(lead) = lead else {
        return Ok(outcome(
            ctx,
            serde_json::to_value(RunSummary {
                workstack_id: String::new(),
                root_id: String::new(),
                requestor_principal_id: ctx.caller.principal_id.clone(),
                requestor_session_id: ctx.caller.session_id.clone(),
                lead_agent_id: None,
                lifecycle: WorkstackLifecycle::NeedsReview,
                agents_asked: Vec::new(),
                phases: Vec::new(),
                budget: intent.budget,
                evidence: Vec::new(),
                result: None,
                revision: 1,
                created_at_unix_ms: now,
                updated_at_unix_ms: now,
                pending_reasons: vec!["no_lead_owner_or_named_agent".into()],
                outcome: Some(MethodOutcome::NeedsReview),
                reason: Some("no named agent or component owner could lead the request".into()),
            })
            .map_err(|e| RuntimeError::before_effect(e.into()))?,
        ));
    };
    if !lead.accepts_new_messages() {
        return Ok(outcome(
            ctx,
            serde_json::to_value(RecordOutput::refused("lead agent is disabled, retired or unavailable"))
                .map_err(|e| RuntimeError::before_effect(e.into()))?,
        ));
    }
    if let Some(component) = &input.component_id {
        if !lead.components.iter().any(|c| c == component) {
            return Ok(outcome(
                ctx,
                serde_json::to_value(RecordOutput::needs_review(
                    "named component has no owning lead agent",
                ))
                .map_err(|e| RuntimeError::before_effect(e.into()))?,
            ));
        }
    }
    controller.ensure_builtins_if_agent(ctx.operation, &lead.agent_id)?;
    let workstack_id = format!("workstack:{}", Uuid::new_v4());
    let mut agent_envelope = controller.load_agent_record_envelope(scope, &lead.agent_id)?;
    let mut lead_agent = controller
        .load_agent(scope, &lead.agent_id)?
        .ok_or_else(|| refused("lead agent disappeared"))?;
    let sequence = lead_agent.next_message_sequence;
    lead_agent.next_message_sequence = sequence
        .checked_add(1)
        .ok_or_else(|| refused("message sequence exhausted"))?;
    lead_agent.open_request_count = lead_agent.open_request_count.saturating_add(1);
    lead_agent.revision = lead_agent
        .revision
        .checked_add(1)
        .ok_or_else(|| refused("agent revision exhausted"))?;
    lead_agent.updated_at_unix_ms = now;
    lead_agent.validate().map_err(RuntimeError::before_effect)?;
    let message = MessageRecord {
        message_id: format!("message:{}:{}", lead.agent_id, sequence),
        agent_id: lead.agent_id.clone(),
        sequence,
        sender: ctx.caller.principal_id.clone(),
        kind: AgentMessageKind::Request,
        workstack_id: Some(workstack_id.clone()),
        root_id: Some(workstack_id.clone()),
        budget_share: Some(intent.budget.clone()),
        scope: Some(MessageScope {
            project_id: intent.project_id.clone(),
            resources: intent.resources.clone(),
            read_only: intent.read_only,
        }),
        evidence_wanted: intent.success_evidence.clone(),
        text_ref: input.text_ref,
        payload: Value::Null,
        reply_to: None,
        receipts: Vec::new(),
        missing_evidence: Vec::new(),
        depth: 0,
        read: false,
        created_at_unix_ms: now,
        revision: 1,
    };
    message.validate().map_err(RuntimeError::before_effect)?;
    let pinned_budget = intent.budget.clone();
    let workstack = WorkstackRecord {
        workstack_id: workstack_id.clone(),
        intent,
        requestor_principal_id: ctx.caller.principal_id.clone(),
        requestor_session_id: ctx.caller.session_id.clone(),
        lead_agent_id: Some(lead.agent_id.clone()),
        named_agent_id: input.agent_id.clone(),
        component_id: input.component_id.clone(),
        agents_asked: Vec::new(),
        phases: vec![WorkstackPhase {
            phase_id: "phase-1".into(),
            name: "initial".into(),
            status: "accepted".into(),
            lead_agent_id: Some(lead.agent_id.clone()),
            task_ids: Vec::new(),
            receipts: Vec::new(),
        }],
        budget: pinned_budget,
        evidence: Vec::new(),
        result: None,
        lifecycle: WorkstackLifecycle::Led,
        root_id: workstack_id.clone(),
        depth: 0,
        expansion_count: 1,
        pending_reasons: Vec::new(),
        workflow_refs: Vec::new(),
        ask_refs: Vec::new(),
        created_at_unix_ms: now,
        updated_at_unix_ms: now,
        revision: 1,
    };
    workstack.validate().map_err(RuntimeError::before_effect)?;
    let writer = controller
        .core()
        .orchestration_writer(ctx.operation, AGENT_DOMAIN, &workstack_key(&workstack_id))
        .map_err(RuntimeError::before_effect)?;
    let mut updates = vec![
        OrchestrationRecordUpdate {
            key: workstack_key(&workstack_id),
            expected_revision: None,
            value: serde_json::to_value(&workstack)
                .map_err(|e| RuntimeError::before_effect(e.into()))?,
        },
        OrchestrationRecordUpdate {
            key: message_key(&lead.agent_id, sequence),
            expected_revision: None,
            value: serde_json::to_value(&message)
                .map_err(|e| RuntimeError::before_effect(e.into()))?,
        },
        OrchestrationRecordUpdate {
            key: agent_key(&lead.agent_id),
            expected_revision: agent_envelope.as_ref().map(|r| r.revision),
            value: serde_json::to_value(&lead_agent)
                .map_err(|e| RuntimeError::before_effect(e.into()))?,
        },
    ];
    // If the lead was a builtin materialized in the same action, include its
    // definition version in the creation bundle.
    if agent_envelope.is_none() {
        if let Some((_, version)) = controller.builtin_bundle(&lead.agent_id)? {
            updates.push(OrchestrationRecordUpdate {
                key: agent_version_key(&lead.agent_id, version.version),
                expected_revision: None,
                value: serde_json::to_value(&version)
                    .map_err(|e| RuntimeError::before_effect(e.into()))?,
            });
        }
    }
    agent_envelope.take();
    controller
        .core()
        .orchestration_cas_records(&writer, updates)
        .map_err(RuntimeError::before_effect)?;
    let committed = controller
        .load_workstack(scope, &workstack_id)?
        .map(|(ws, _)| ws)
        .unwrap_or(workstack.clone());
    // The step runs only against committed state. A step failure leaves the
    // message unread and starts nothing.
    if let Err(error) = controller
        .process_queued_message(ctx, &lead_agent, &message, &committed)
        .await
    {
        tracing::warn!(agent_id = %lead.agent_id, %error, "agent step did not run; message remains unread");
    }
    let final_ws = controller
        .load_workstack(scope, &workstack_id)?
        .map(|(ws, _)| ws)
        .unwrap_or(committed);
    Ok(outcome(
        ctx,
        serde_json::to_value(controller.summarize(&final_ws))
            .map_err(|e| RuntimeError::before_effect(e.into()))?,
    ))
}

async fn workstack_transition(
    ctx: &BackendContext<'_>,
    controller: &AgentController<'_>,
    scope: &StateScope,
    method: &str,
    input: RevisionInput,
) -> Result<BackendOutcome, RuntimeError> {
    input.validate().map_err(RuntimeError::before_effect)?;
    let Some((mut ws, _)) = controller.load_workstack(scope, &input.id)? else {
        return Ok(outcome(
            ctx,
            serde_json::to_value(RecordOutput::not_found("workstack not found"))
                .map_err(|e| RuntimeError::before_effect(e.into()))?,
        ));
    };
    if ws.revision != input.expected_revision {
        return Ok(outcome(
            ctx,
            serde_json::to_value(RecordOutput::refused("workstack revision conflict"))
                .map_err(|e| RuntimeError::before_effect(e.into()))?,
        ));
    }
    if ws.is_terminal() && method != "cancel_workstack" {
        return Ok(outcome(
            ctx,
            serde_json::to_value(RecordOutput::refused("workstack is terminal"))
                .map_err(|e| RuntimeError::before_effect(e.into()))?,
        ));
    }
    ws.lifecycle = match method {
        "pause_workstack" => WorkstackLifecycle::Paused,
        "resume_workstack" => WorkstackLifecycle::Working,
        "cancel_workstack" => WorkstackLifecycle::Cancelled,
        _ => return Err(RuntimeError::unsupported_before_effect("unknown workstack control")),
    };
    if method == "cancel_workstack" {
        ws.pending_reasons.push("dispatch_stopped_no_rollback".into());
    }
    ws.revision = ws
        .revision
        .checked_add(1)
        .ok_or_else(|| refused("workstack revision exhausted"))?;
    ws.updated_at_unix_ms = now_ms();
    ws.validate().map_err(RuntimeError::before_effect)?;
    let writer = controller
        .core()
        .orchestration_writer(ctx.operation, AGENT_DOMAIN, &workstack_key(&ws.workstack_id))
        .map_err(RuntimeError::before_effect)?;
    controller
        .core()
        .orchestration_cas(
            &writer,
            Some(input.expected_revision),
            serde_json::to_value(&ws).map_err(|e| RuntimeError::before_effect(e.into()))?,
        )
        .map_err(RuntimeError::before_effect)?;
    Ok(outcome(
        ctx,
        serde_json::to_value(controller.summarize(&ws))
            .map_err(|e| RuntimeError::before_effect(e.into()))?,
    ))
}

async fn add_notes(
    ctx: &BackendContext<'_>,
    controller: &AgentController<'_>,
    scope: &StateScope,
    input: StudyNotesInput,
) -> Result<BackendOutcome, RuntimeError> {
    input.validate().map_err(RuntimeError::before_effect)?;
    let Some(record) = controller.load_agent_record_envelope(scope, &input.agent_id)? else {
        return Ok(outcome(
            ctx,
            serde_json::to_value(RecordOutput::not_found("agent not found"))
                .map_err(|e| RuntimeError::before_effect(e.into()))?,
        ));
    };
    let mut agent: AgentRecord = serde_json::from_value(record.value.clone())
        .map_err(|e| RuntimeError::before_effect(e.into()))?;
    for note in input.notes {
        if !agent.notes.iter().any(|existing| {
            existing.source_locator == note.source_locator && existing.digest == note.digest
        }) {
            agent.notes.push(StudyNoteRecord {
                source_locator: note.source_locator,
                digest: note.digest,
                lines: note.lines,
                notes: note.notes,
                added_at_unix_ms: now_ms(),
            });
        }
    }
    agent.notes_revision = agent.notes_revision.saturating_add(1);
    agent.revision = agent.revision.checked_add(1).ok_or_else(|| refused("agent revision exhausted"))?;
    agent.updated_at_unix_ms = now_ms();
    agent.validate().map_err(RuntimeError::before_effect)?;
    let writer = controller
        .core()
        .orchestration_writer(ctx.operation, AGENT_DOMAIN, &agent_key(&agent.agent_id))
        .map_err(RuntimeError::before_effect)?;
    controller
        .core()
        .orchestration_cas(
            &writer,
            Some(record.revision),
            serde_json::to_value(&agent).map_err(|e| RuntimeError::before_effect(e.into()))?,
        )
        .map_err(RuntimeError::before_effect)?;
    Ok(outcome(
        ctx,
        serde_json::to_value(RecordOutput::available(
            serde_json::to_value(&agent).map_err(|e| RuntimeError::before_effect(e.into()))?,
            agent.revision,
        ))
        .map_err(|e| RuntimeError::before_effect(e.into()))?,
    ))
}

async fn set_step_goals(
    ctx: &BackendContext<'_>,
    controller: &AgentController<'_>,
    scope: &StateScope,
    input: StepGoalsInput,
) -> Result<BackendOutcome, RuntimeError> {
    input.validate().map_err(RuntimeError::before_effect)?;
    controller.require_owner_person(ctx.caller).await?;
    let Some(agent_id) = input.agent_id.clone() else {
        return Ok(outcome(
            ctx,
            serde_json::to_value(RecordOutput::needs_review(
                "set_step_goals requires an explicit agent_id in this profile",
            ))
            .map_err(|e| RuntimeError::before_effect(e.into()))?,
        ));
    };
    let Some(record) = controller.load_agent_record_envelope(scope, &agent_id)? else {
        return Ok(outcome(
            ctx,
            serde_json::to_value(RecordOutput::not_found("agent not found"))
                .map_err(|e| RuntimeError::before_effect(e.into()))?,
        ));
    };
    let mut agent: AgentRecord = serde_json::from_value(record.value.clone())
        .map_err(|e| RuntimeError::before_effect(e.into()))?;
    let goal_value = serde_json::to_value(&input).map_err(|e| RuntimeError::before_effect(e.into()))?;
    let digest = sha256_hex(&serde_json::to_vec(&goal_value).map_err(|e| RuntimeError::before_effect(e.into()))?);
    agent.step_goals = Some(json!({"digest": digest, "goals": goal_value}));
    agent.revision = agent.revision.checked_add(1).ok_or_else(|| refused("agent revision exhausted"))?;
    agent.updated_at_unix_ms = now_ms();
    agent.validate().map_err(RuntimeError::before_effect)?;
    let writer = controller
        .core()
        .orchestration_writer(ctx.operation, AGENT_DOMAIN, &agent_key(&agent.agent_id))
        .map_err(RuntimeError::before_effect)?;
    controller
        .core()
        .orchestration_cas(
            &writer,
            Some(record.revision),
            serde_json::to_value(&agent).map_err(|e| RuntimeError::before_effect(e.into()))?,
        )
        .map_err(RuntimeError::before_effect)?;
    Ok(outcome(
        ctx,
        serde_json::to_value(RecordOutput::available(
            serde_json::to_value(&agent).map_err(|e| RuntimeError::before_effect(e.into()))?,
            agent.revision,
        ))
        .map_err(|e| RuntimeError::before_effect(e.into()))?,
    ))
}

async fn agent_status_transition(
    ctx: &BackendContext<'_>,
    controller: &AgentController<'_>,
    scope: &StateScope,
    method: &str,
    input: RevisionInput,
) -> Result<BackendOutcome, RuntimeError> {
    input.validate().map_err(RuntimeError::before_effect)?;
    controller.require_owner_person(ctx.caller).await?;
    let Some(record) = controller.load_agent_record_envelope(scope, &input.id)? else {
        return Ok(outcome(
            ctx,
            serde_json::to_value(RecordOutput::not_found("agent not found"))
                .map_err(|e| RuntimeError::before_effect(e.into()))?,
        ));
    };
    let mut agent: AgentRecord = serde_json::from_value(record.value.clone())
        .map_err(|e| RuntimeError::before_effect(e.into()))?;
    if agent.revision != input.expected_revision {
        return Ok(outcome(
            ctx,
            serde_json::to_value(RecordOutput::refused("agent revision conflict"))
                .map_err(|e| RuntimeError::before_effect(e.into()))?,
        ));
    }
    match method {
        "hold_agent" => {
            agent.status = AgentStatus::Held;
            agent.held_version = Some(agent.definition_version);
        }
        "release_agent" => {
            agent.status = AgentStatus::Active;
            agent.held_version = None;
        }
        "disable_agent" => {
            agent.status = AgentStatus::Disabled;
        }
        _ => return Err(RuntimeError::unsupported_before_effect("unknown agent status method")),
    }
    agent.revision = agent.revision.checked_add(1).ok_or_else(|| refused("agent revision exhausted"))?;
    agent.updated_at_unix_ms = now_ms();
    agent.validate().map_err(RuntimeError::before_effect)?;
    let writer = controller
        .core()
        .orchestration_writer(ctx.operation, AGENT_DOMAIN, &agent_key(&agent.agent_id))
        .map_err(RuntimeError::before_effect)?;
    controller
        .core()
        .orchestration_cas(
            &writer,
            Some(input.expected_revision),
            serde_json::to_value(&agent).map_err(|e| RuntimeError::before_effect(e.into()))?,
        )
        .map_err(RuntimeError::before_effect)?;
    Ok(outcome(
        ctx,
        serde_json::to_value(RecordOutput::available(
            serde_json::to_value(&agent).map_err(|e| RuntimeError::before_effect(e.into()))?,
            agent.revision,
        ))
        .map_err(|e| RuntimeError::before_effect(e.into()))?,
    ))
}

async fn correct_agent(
    ctx: &BackendContext<'_>,
    controller: &AgentController<'_>,
    scope: &StateScope,
    input: CorrectAgentInput,
) -> Result<BackendOutcome, RuntimeError> {
    input.validate().map_err(RuntimeError::before_effect)?;
    controller.require_owner_person(ctx.caller).await?;
    let Some(record) = controller.load_agent_record_envelope(scope, &input.agent_id)? else {
        return Ok(outcome(
            ctx,
            serde_json::to_value(RecordOutput::not_found("agent not found"))
                .map_err(|e| RuntimeError::before_effect(e.into()))?,
        ));
    };
    let mut agent: AgentRecord = serde_json::from_value(record.value.clone())
        .map_err(|e| RuntimeError::before_effect(e.into()))?;
    if agent.revision != input.expected_revision {
        return Ok(outcome(
            ctx,
            serde_json::to_value(RecordOutput::refused("agent revision conflict"))
                .map_err(|e| RuntimeError::before_effect(e.into()))?,
        ));
    }
    if let Some(components) = &input.components {
        agent.components = components.clone();
    }
    if let Some(role) = &input.role {
        agent.role = role.clone();
    }
    let old_version = agent.definition_version;
    let old_definition = controller
        .load_agent_version(scope, &agent.agent_id, old_version)?;
    let next_version = old_version.checked_add(1).ok_or_else(|| refused("definition version exhausted"))?;
    let mut definition = match old_definition {
        Some(version) => AgentDefinition {
            agent_id: version.agent_id,
            version: next_version,
            content_digest: String::new(),
            name: input.name.clone().unwrap_or(version.name),
            purpose: input.purpose.clone().unwrap_or(version.purpose),
            status: RecipeStatus::Enabled,
            components: agent.components.clone(),
            neighbours: version.neighbours,
            source_refs: version.source_refs,
            piece_refs: version.piece_refs,
            input_contract: version.input_contract,
            output_contract: version.output_contract,
            execution_role_id: version.execution_role_id,
            required_operations: version.required_operations,
            origin: version.origin,
        },
        None => AgentDefinition {
            agent_id: agent.agent_id.clone(),
            version: next_version,
            content_digest: String::new(),
            name: input.name.clone().unwrap_or_else(|| agent.agent_id.clone()),
            purpose: input.purpose.clone().unwrap_or_else(|| "corrected agent".into()),
            status: RecipeStatus::Enabled,
            components: agent.components.clone(),
            neighbours: Vec::new(),
            source_refs: vec![SourceRef {
                source_id: format!("owner:correction:{}", agent.agent_id),
                revision: old_version.to_string(),
                content_digest: input.reason.clone(),
                trust: "owner_correction".into(),
                access_scope: "catalog_visible".into(),
            }],
            piece_refs: Vec::new(),
            input_contract: json!({"type": "object"}),
            output_contract: json!({"type": "object"}),
            execution_role_id: Some(agent.role.clone()),
            required_operations: Vec::new(),
            origin: op_agents::recipes::AgentOrigin::CreatedFor,
        },
    };
    definition
        .seal()
        .map_err(RuntimeError::before_effect)?;
    definition.validate().map_err(RuntimeError::before_effect)?;
    let version_record = AgentVersion::from_definition(&definition, Some(old_version), input.reason.clone());
    version_record.validate().map_err(RuntimeError::before_effect)?;
    agent.definition_version = next_version;
    agent.revision = agent.revision.checked_add(1).ok_or_else(|| refused("agent revision exhausted"))?;
    agent.updated_at_unix_ms = now_ms();
    agent.validate().map_err(RuntimeError::before_effect)?;
    let writer = controller
        .core()
        .orchestration_writer(ctx.operation, AGENT_DOMAIN, &agent_key(&agent.agent_id))
        .map_err(RuntimeError::before_effect)?;
    controller
        .core()
        .orchestration_cas_records(
            &writer,
            vec![
                OrchestrationRecordUpdate {
                    key: agent_key(&agent.agent_id),
                    expected_revision: Some(input.expected_revision),
                    value: serde_json::to_value(&agent)
                        .map_err(|e| RuntimeError::before_effect(e.into()))?,
                },
                OrchestrationRecordUpdate {
                    key: agent_version_key(&agent.agent_id, next_version),
                    expected_revision: None,
                    value: serde_json::to_value(&version_record)
                        .map_err(|e| RuntimeError::before_effect(e.into()))?,
                },
            ],
        )
        .map_err(RuntimeError::before_effect)?;
    Ok(outcome(
        ctx,
        serde_json::to_value(RecordOutput::available(
            serde_json::to_value(&agent).map_err(|e| RuntimeError::before_effect(e.into()))?,
            agent.revision,
        ))
        .map_err(|e| RuntimeError::before_effect(e.into()))?,
    ))
}

fn workstack_result(
    ctx: &BackendContext<'_>,
    controller: &AgentController<'_>,
    scope: &StateScope,
    input: IdInput,
) -> Result<BackendOutcome, RuntimeError> {
    input.validate().map_err(RuntimeError::before_effect)?;
    let output = match controller.load_workstack(scope, &input.id)? {
        None => WorkstackResultOutput::not_satisfied(
            input.id,
            "workstack not found",
            Vec::new(),
            Vec::new(),
        ),
        Some((ws, _)) => {
            let effect_refs = ws
                .evidence
                .iter()
                .map(|e| e.reference.clone())
                .collect::<Vec<_>>();
            let missing = ws
                .evidence
                .iter()
                .filter(|e| !e.satisfied)
                .map(|e| e.reference.clone())
                .collect::<Vec<_>>();
            if ws.lifecycle == WorkstackLifecycle::Satisfied {
                WorkstackResultOutput {
                    workstack_id: ws.workstack_id.clone(),
                    result: ReasoningResult::Available {
                        result: json!({
                            "outcome": ws.result.as_ref().map(|r| r.outcome.as_str()).unwrap_or("satisfied"),
                            "summary": ws.result.as_ref().map(|r| r.summary.as_str()).unwrap_or(""),
                        }),
                        reasoning_unverified: ReasoningUnverified::ReasoningUnverified,
                        receipt_refs: ws
                            .result
                            .as_ref()
                            .map(|r| r.receipt_refs.clone())
                            .unwrap_or_default(),
                    },
                    reasoning_unverified: true,
                    classification: ReasoningUnverified::ReasoningUnverified,
                    notes: vec!["reasoning remains explicitly unverified until receipt-grounded by its owner".into()],
                }
            } else if !missing.is_empty() {
                WorkstackResultOutput::not_satisfied(
                    ws.workstack_id.clone(),
                    "requested evidence is not satisfied",
                    missing,
                    effect_refs,
                )
            } else {
                WorkstackResultOutput::pending(
                    ws.workstack_id.clone(),
                    "work is not complete",
                )
            }
        }
    };
    Ok(outcome(
        ctx,
        serde_json::to_value(output).map_err(|e| RuntimeError::before_effect(e.into()))?,
    ))
}

fn resume_checkpoint(
    ctx: &BackendContext<'_>,
    controller: &AgentController<'_>,
    scope: &StateScope,
    input: ResumeCheckpointInput,
) -> Result<BackendOutcome, RuntimeError> {
    input.validate().map_err(RuntimeError::before_effect)?;
    let key = format!("checkpoint:{}", input.checkpoint_id);
    let record = controller
        .core()
        .orchestration_get(scope, AGENT_DOMAIN, &key)
        .map_err(RuntimeError::before_effect)?;
    let Some(record) = record else {
        return Ok(outcome(
            ctx,
            serde_json::to_value(RecordOutput::not_found("checkpoint not found"))
                .map_err(|e| RuntimeError::before_effect(e.into()))?,
        ));
    };
    let checkpoint: PendingCheckpointRecord = serde_json::from_value(record.value.clone())
        .map_err(|e| RuntimeError::before_effect(e.into()))?;
    checkpoint.validate().map_err(RuntimeError::before_effect)?;
    if checkpoint.consumed
        || checkpoint.revision != input.expected_revision
        || checkpoint.approver_capability.is_empty()
    {
        return Ok(outcome(
            ctx,
            serde_json::to_value(RecordOutput::refused(
                "checkpoint is consumed, stale or lacks its approver binding",
            ))
            .map_err(|e| RuntimeError::before_effect(e.into()))?,
        ));
    }
    let mut consumed = checkpoint;
    consumed.consumed = true;
    let writer = controller
        .core()
        .orchestration_writer(ctx.operation, AGENT_DOMAIN, &key)
        .map_err(RuntimeError::before_effect)?;
    controller
        .core()
        .orchestration_cas(
            &writer,
            Some(input.expected_revision),
            serde_json::to_value(&consumed)
                .map_err(|e| RuntimeError::before_effect(e.into()))?,
        )
        .map_err(RuntimeError::before_effect)?;
    Ok(outcome(
        ctx,
        serde_json::to_value(RecordOutput::available(
            json!({"checkpoint": consumed, "decision": input.decision, "response": input.response}),
            input.expected_revision + 1,
        ))
        .map_err(|e| RuntimeError::before_effect(e.into()))?,
    ))
}
