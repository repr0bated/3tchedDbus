//! Ownership is exact. Only a request without an owner enters semantic fit;
//! only an ambiguous fit enters the numeric, isolated lead-choice routine.
use super::*;
use crate::runtime_execution_delegation::{resolve_binding, resolve_role_binding};
use op_agents::recipes::{IntentSpec, LeadChoiceRecording, lead::{Candidate, Counts, FitEvidence, Table}};

mod gate;

pub(super) const CHOICE_ID: &str = "lead_choice";
const SOURCE: &str = include_str!("../../../op-agents/steps/lead/source.hex");
const CONTRACT: &str = include_str!("../../../op-agents/steps/lead/contract.json");
const DIGEST: &str = "5bae0713b164e741a7b47a17ff36f32e42a52aed01c4f1514ab6b9061334d346";

struct Eligible {
    agent: AgentRecord,
    definition: AgentVersion,
    binding: String,
    estimate: u64,
    judgment: recipes::JudgmentDelegation,
    claimed: bool,
}

impl Eligible {
    fn fit_pin(&self) -> Result<String, RuntimeError> {
        Ok(recipes::digest(&(&self.definition.content_digest, &self.agent.step_digest, &self.binding))?)
    }

    fn description(&self, full: bool) -> CandidateDescription {
        let mut description = clip(&self.definition.purpose, if full { 2048 } else { 512 }).to_owned();
        if full {
            for component in &self.definition.components {
                if description.len() + component.len() + 1 > 2048 { break; }
                description.push(' ');
                description.push_str(component);
            }
        }
        CandidateDescription { id: self.agent.agent_id.clone(), description }
    }
}

fn reject(decision: &mut WorkstackDecision, id: &str, reason: &str) {
    decision.rejected.push(SelectionRejection {
        candidate_id: id.into(), feasibility_reason: reason.into(),
    });
}

fn pins(agent: &AgentRecord, version: &AgentVersion) -> Vec<String> {
    vec![
        format!("agent:{}:{}", agent.agent_id, agent.revision),
        format!("definition:{}:{}", version.version, version.content_digest),
        format!("step:{}", agent.pinned_step().unwrap_or(runtime_step::BASE_STEP_DIGEST)),
    ]
}

fn touched(path: &str) -> Option<String> {
    if let Some(component) = resource_component(path) { return Some(component); }
    let relative = path.strip_prefix("/run/mounts/3tchedFS/").unwrap_or_else(|| path.trim_start_matches('/'));
    for prefix in ["operations/", "plugins/", "org/opdbus/v1/plugins/"] {
        if let Some(plugin) = relative.strip_prefix(prefix).and_then(|s| s.split('/').next()).filter(|s| !s.is_empty()) {
            return Some(format!("plugin:{plugin}"));
        }
    }
    let service = path.strip_prefix("/etc/runit/sv/")?.split('/').next()?;
    Some(format!("service:{service}"))
}

fn count_request(counts: &mut Counts, ws: &WorkstackRecord, now: i64) {
    match ws.lifecycle {
        WorkstackLifecycle::Satisfied => counts.finished += 1,
        WorkstackLifecycle::Failed | WorkstackLifecycle::Interrupted | WorkstackLifecycle::OutcomeUnknown => counts.failed += 1,
        WorkstackLifecycle::NeedsReview => counts.reviews += 1,
        _ if !ws.is_terminal() && ws.budget.deadline_unix_ms < now => counts.overdue += 1,
        _ => {}
    }
    if !ws.decision_history.is_empty() && ws.decision_history.iter().any(|d| d.chosen_agent_id != ws.lead_agent_id) {
        counts.sent_back += 1;
    }
}

impl AgentController<'_> {
    fn lead_version(&self, scope: &StateScope, agent: &AgentRecord) -> Result<Option<AgentVersion>, RuntimeError> {
        let mut version = self.load_agent_version(scope, &agent.agent_id, agent.definition_version)?;
        if version.is_none() && self.load_agent_record_envelope(scope, &agent.agent_id)?.is_none() {
            version = self.builtin_bundle(&agent.agent_id)?.map(|(_, v)| v);
        }
        Ok(version.filter(|v| v.agent_id == agent.agent_id && v.version == agent.definition_version
            && v.execution_role_id.as_deref() == Some(agent.role.as_str())))
    }

    fn dependencies_met(&self, scope: &StateScope, intent: &IntentSpec) -> Result<bool, RuntimeError> {
        for id in &intent.dependencies {
            let Some((ws, _)) = self.load_workstack(scope, id)? else { return Ok(false); };
            if ws.lifecycle != WorkstackLifecycle::Satisfied || ws.intent.project_id != intent.project_id {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn lead_policy(&self, scope: &StateScope, project: &str) -> Result<Option<UtilityPolicy>, RuntimeError> {
        let mut policy = None;
        let mut after = None;
        loop {
            let page = self.core().orchestration_list(scope, AGENT_DOMAIN, "policy:", after.as_deref(), 256)
                .map_err(RuntimeError::before_effect)?;
            for (key, head) in &page {
                if head.value["disabled"] != false { continue; }
                let Some(version) = head.value["version"].as_u64() else { return Ok(None); };
                let id = key.trim_start_matches("policy:");
                let Some(body) = self.load_definition_body(scope, "policy", id, version)? else { return Ok(None); };
                let value: UtilityPolicy = parse(&body)?;
                if !value.enabled || value.project_id != project { continue; }
                if policy.is_some() || value.validate().is_err() || value.policy_id != id || value.version != version
                    || value.judgment_policy_version != judgment::POLICY_VERSION { return Ok(None); }
                policy = Some(value);
            }
            if page.len() < 256 { return Ok(policy); }
            after = page.last().map(|(key, _)| key.clone());
        }
    }

    fn lead_capacity(&self, scope: &StateScope, agent: &AgentRecord, claimed: bool) -> Result<bool, RuntimeError> {
        let (progress, _) = self.step_progress(scope, &agent.agent_id)?;
        let Some(other_requests) = agent.open_request_count.checked_sub(u32::from(claimed)) else { return Ok(false); };
        Ok(agent.accepts_new_messages() && other_requests < step::MAX_AGENT_REQUESTS
            && (!progress.on_trial() || other_requests == 0) && progress.takes_requests(now_ms()))
    }

    pub(super) async fn participant_cost(&self, ctx: &BackendContext<'_>, scope: &StateScope,
        intent: &IntentSpec, id: &str) -> Result<u64, RuntimeError>
    {
        self.eligible(ctx, scope, intent, id, false, false).await.map(|c| c.estimate).map_err(RuntimeError::review)
    }

    pub(super) async fn participant_recheck(&self, ctx: &BackendContext<'_>, scope: &StateScope,
        intent: &IntentSpec, id: &str) -> Result<u64, RuntimeError>
    {
        self.eligible(ctx, scope, intent, id, false, true).await.map(|c| c.estimate).map_err(RuntimeError::review)
    }

    async fn eligible(&self, ctx: &BackendContext<'_>, scope: &StateScope, intent: &IntentSpec, id: &str,
        semantic: bool, claimed: bool)
        -> Result<Eligible, &'static str>
    {
        let agent = self.load_agent(scope, id).map_err(|_| "agent_unavailable")?.ok_or("agent_missing")?;
        if !semantic && (!intent.read_only || !self.dependencies_met(scope, intent).map_err(|_| "dependencies_unavailable")?) {
            return Err("participant requires a resolved read-only request");
        }
        if agent.agent_id != id || !self.lead_capacity(scope, &agent, claimed).map_err(|_| "status_unavailable")? {
            return Err("agent_unavailable");
        }
        let definition = self.lead_version(scope, &agent).map_err(|_| "definition_unavailable")?.ok_or("definition_unavailable")?;
        let role = Self::executor_role_for_agent(&agent.role).ok_or("role_missing")?;
        let binding = resolve_role_binding(self.runtime, ctx.caller, role).await.map_err(|_| "delegation_missing")?;
        binding.role.permits_intent(&ctx.caller.principal_id, intent, now_ms()).map_err(|_| "scope_or_budget_denied")?;
        let judge = binding.role.judgment.as_ref().ok_or("judgment_not_delegated")?;
        let provider = binding.role.inference.as_ref().ok_or("provider_not_delegated")?;
        if !binding.role.disclose_result { return Err("disclosure_not_authorized"); }
        if provider.profile.provider_reference != "xai.grok_47" || provider.profile.model != "grok-4.7" {
            return Err("provider_not_approved");
        }
        if semantic && (judge.question_policy_version != judgment::POLICY_VERSION
            || judge.operation.plugin_id != op_plugins::state_plugins::jev::PLUGIN_NAME || judge.operation.method != "judge") {
            return Err("judgment_policy_changed");
        }
        let estimate = judge.spend_quote_microunits.checked_mul(if semantic { 2 } else { 0 })
            .and_then(|cost| cost.checked_add(provider.spend_quote_microunits)).ok_or("cost_overflow")?;
        if estimate > intent.budget.max_cost_microunits || provider.token_quote > intent.budget.max_output_tokens
            || intent.budget.max_tool_calls < if semantic { 3 } else { 1 } {
            return Err("budget_insufficient");
        }
        // Specialist operation pins describe potential calls, not mandatory
        // effects. An unaddressed request can use only its bound reasoning path.
        for operation in std::iter::once(&provider.operation).chain(semantic.then_some(&judge.operation)) {
            let requested = ResolveExecutorInput {
                role, plugin_id: operation.plugin_id.clone(), method: operation.method.clone(),
                project_id: intent.project_id.clone(), resources: intent.resources.clone(),
                read_only: intent.read_only, budget: intent.budget.clone(),
            };
            let current = resolve_binding(self.runtime, ctx.caller, &requested).await.map_err(|_| "operation_denied")?;
            if current.operation != *operation || current.binding.revision != binding.revision {
                return Err("operation_pin_changed");
            }
        }
        Ok(Eligible { agent, definition, claimed,
            binding: recipes::digest(&(binding.revision, &binding.role)).map_err(|_| "role_pin_unavailable")?,
            estimate, judgment: judge.clone() })
    }

    fn lead_row(&self, scope: &StateScope, intent: &IntentSpec, entry: &Eligible, fit: &FitEvidence, now: i64)
        -> Result<Candidate, RuntimeError>
    {
        let agent = &entry.agent;
        let id = &agent.agent_id;
        let history = self.agent_request_history(scope, id, 100)?;
        let mut last = Counts::default();
        let mut similar = Counts::default();
        let oldest = self.core().unread_agent_messages(scope, Some(id), None)
            .map_err(RuntimeError::before_effect)?.first().map(|message| message.created_at_unix_ms);
        for ws in &history {
            count_request(&mut last, ws, now);
            if ws.intent.project_id == intent.project_id && ws.intent.resources.iter().any(|r| intent.resources.contains(r)) {
                count_request(&mut similar, ws, now);
            }
        }
        let (progress, _) = self.step_progress(scope, id)?;
        let watching = agent.previous_step_digest.is_some() && progress.results.steps_recorded < improvement::WATCH_STEPS;
        let neighbour = intent.resources.iter().filter_map(|path| touched(path)).any(|component| entry.definition.neighbours.contains(&component));
        let flags = u32::from(history.len() < improvement::MIN_STEPS as usize)
            | (u32::from(agent.notes_revision < agent.definition_version) << 1)
            | (u32::from(watching) << 2) | (u32::from(neighbour) << 3);
        Ok(Candidate {
            probability: *fit.probabilities.get(id).ok_or_else(|| refused("choice evidence absent"))?,
            coverage: *fit.coverage.get(id).ok_or_else(|| refused("coverage evidence absent"))?,
            last, similar, open: agent.open_request_count,
            oldest_ms: oldest.map_or(0, |time| now.saturating_sub(time).max(0) as u64),
            average_cost: (agent.results.finished_requests != 0 && agent.results.average_cost_microunits != 0)
                .then_some(agent.results.average_cost_microunits),
            estimate: entry.estimate, flags,
        })
    }

    pub(super) async fn select_lead(&self, ctx: &BackendContext<'_>, scope: &StateScope,
        input: &SubmitIntentInput, intent: &IntentSpec, root: &str) -> Result<(Option<AgentRecord>, WorkstackDecision), RuntimeError>
    {
        let mut decision = WorkstackDecision {
            decision_revision: 1, outcome: "no_authorized_candidate".into(), candidates_considered: Vec::new(),
            rejected: Vec::new(), stage1_request_digest: None, stage1_question_revision: None,
            stage2_request_digest: None, stage2_question_revision: None, chosen_agent_id: None,
            chosen_pins: Vec::new(), policy_revision: None, utility_inputs: None, utility_result: None,
            budget_allocation: intent.budget.clone(), parent_receipts: vec![ctx.operation_id.to_string()],
            child_receipts: Vec::new(), lead_choice: None,
        };
        if judgment::validate_intent(intent, now_ms()).is_err() || !self.dependencies_met(scope, intent)? {
            decision.outcome = "intent_or_dependencies_unresolved".into();
            return Ok((None, decision));
        }
        let operation_component = input.operation.as_ref().and_then(|operation| {
            match (operation.plugin_id.as_str(), operation.method.as_str()) {
                // Transport wrappers do not own the underlying resource.
                ("identity_sled", "execute_in_owned_container") | ("workflows", "run_workflow") => None,
                _ => Some(format!("plugin:{}", operation.plugin_id)),
            }
        });
        let mut component = input.component_id.clone();
        if component.is_none() && input.agent_id.is_none() { component = operation_component; }
        for path in &intent.resources {
            let parent = touched(path);
            if component.is_some() && component != parent { continue; }
            if component.is_none() && input.agent_id.is_some() { break; }
            if let Some(nearest) = self.owned_resource(scope, path)?.or(parent) {
                component = Some(nearest);
                break;
            }
        }
        let named = match &input.agent_id {
            Some(id) => Some(self.current_successor(scope, id)?.unwrap_or_else(|| id.clone())),
            None => None,
        };
        if component.is_some() || named.is_some() || input.operation.is_some() {
            let id = match (&component, &named, &input.operation) {
                (Some(c), _, _) => self.ensure_owner(ctx, c)?,
                (_, Some(id), _) => Some(id.clone()),
                (_, _, Some(operation)) if operation.plugin_id == "identity_sled"
                    && operation.method == "execute_in_owned_container" => {
                    let role = CanonicalExecutorRole::Builder;
                    let Some(builder) = self.load_agent(scope, role.as_str())? else { return Ok((None, decision)); };
                    self.validate_request(ctx, &builder, intent, operation).await?;
                    Some(builder.agent_id)
                }
                _ => None,
            };
            let Some(id) = id else { decision.outcome = "owner_unavailable".into(); return Ok((None, decision)); };
            decision.candidates_considered.push(id.clone());
            let Some(agent) = self.load_agent(scope, &id)? else { return Ok((None, decision)); };
            let Some(version) = self.lead_version(scope, &agent)? else { return Ok((None, decision)); };
            if !self.lead_capacity(scope, &agent, false)?
                || named.as_ref().is_some_and(|named| *named != id)
                || component.as_ref().is_some_and(|c| !agent.components.contains(c)) {
                reject(&mut decision, &id, "owner_or_named_agent_unavailable");
                return Ok((None, decision));
            }
            // Ownership is not an operation grant. The caller still binds the
            // exact requested operation and its arguments before accepting it.
            decision.outcome = "selected".into();
            decision.chosen_agent_id = Some(id);
            decision.chosen_pins = pins(&agent, &version);
            return Ok((Some(agent), decision));
        }
        let Some(policy) = self.lead_policy(scope, &intent.project_id)? else {
            decision.outcome = "utility_policy_unresolved".into();
            return Ok((None, decision));
        };
        decision.policy_revision = Some(policy.version);
        let mut recording = LeadChoiceRecording {
            policy_digest: Some(recipes::digest(&policy).map_err(RuntimeError::before_effect)?),
            ..Default::default()
        };
        let lead = self.semantic_lead(ctx, scope, intent, &policy, &mut decision, &mut recording, root).await?;
        decision.lead_choice = Some(recording);
        Ok((lead, decision))
    }

    /// This is a new, tracked root in the bound executor's mount. The actor
    /// supplies the sealed Jev route, never an endpoint, key or model override.
    async fn judge_fit(&self, ctx: &BackendContext<'_>, root: &str, intent: &IntentSpec,
        candidate: &Eligible, request: &judgment::SystemOneInput, decision: &mut WorkstackDecision)
        -> Result<judgment::SystemOneOutput, RuntimeError>
    {
        let judge = &candidate.judgment;
        let role = Self::executor_role_for_agent(&candidate.agent.role).ok_or_else(|| refused("judgment role changed"))?;
        let target = ResolveExecutorInput {
            role, plugin_id: judge.operation.plugin_id.clone(), method: judge.operation.method.clone(),
            project_id: intent.project_id.clone(), resources: intent.resources.clone(), read_only: intent.read_only,
            budget: decision.budget_allocation.clone(),
        };
        let mut resolved = resolve_binding(self.runtime, ctx.caller, &target).await?;
        if resolved.operation != judge.operation || resolved.binding.role.judgment.as_ref() != Some(judge)
            || recipes::digest(&(resolved.binding.revision, &resolved.binding.role))? != candidate.binding
            || !resolved.binding.role.disclose_result {
            return Err(RuntimeError::denied("judgment authority or pins changed"));
        }
        let operation_id = Uuid::new_v4();
        let arguments = serde_json::to_value(request)?;
        let attribution = DelegationAttribution {
            requestor_principal_id: ctx.caller.principal_id.clone(),
            requestor_session_id: ctx.caller.session_id.clone(),
            requestor_session_genesis: ctx.caller.session_genesis.clone(),
            executor_principal_id: resolved.executor.principal_id.clone(),
            executor_session_id: resolved.executor.session_id.clone(),
            executor_session_genesis: resolved.executor.session_genesis.clone(),
            policy_id: resolved.binding.role.role_id.clone(), policy_revision: resolved.binding.revision,
            run_id: root.into(), root_id: root.into(), task_id: format!("task:{operation_id}"),
            attempt_id: format!("attempt:{operation_id}"), agent_id: None,
        };
        let checkpoint = CallCheckpoint {
            policy: CheckpointPolicy::DeterministicOnly,
            class: CallClass::JudgmentInfrastructure { parent_operation_id: ctx.operation_id.to_string(), depth: 1 },
            native_agent_alias: Some(judge.agent_alias.clone()),
            attribution: attribution.clone(),
            owner: Arc::new(AgentOperationCheckpoint {
                requestor: ctx.caller.clone(), intent: target, operation: resolved.operation,
                inference: None,
                binding_digest: BridgeCore::method_value_digest(&serde_json::to_value(&resolved.binding)?)?,
                child_operation_id: operation_id, arguments_digest: BridgeCore::method_value_digest(&arguments)?,
                executor_principal_id: resolved.executor.principal_id.clone(),
                executor_session_id: resolved.executor.session_id.clone(),
                executor_session_genesis: resolved.executor.session_genesis.clone(), attribution,
            }),
        };
        // Charge the full quote even when the SDK omits usage, the call fails
        // or the result is uncertain. A late response never reopens this slot.
        let remaining = &mut decision.budget_allocation;
        remaining.max_cost_microunits = remaining.max_cost_microunits.checked_sub(judge.spend_quote_microunits)
            .ok_or_else(|| refused("judgment quote exceeds budget"))?;
        remaining.max_tool_calls = remaining.max_tool_calls.checked_sub(1).ok_or_else(|| refused("judgment call limit"))?;
        remaining.validate(now_ms()).map_err(RuntimeError::before_effect)?;
        resolved.executor.set_parent_operation_id(ctx.operation_id);
        let completed = ctx.await_mounted_callback(ctx.runtime.invoke_fuse_with_checkpoint(
            &resolved.executor, &judge.operation.plugin_id, &judge.operation.method, arguments, operation_id, checkpoint,
        )).await??;
        decision.child_receipts.push(completed.receipt.operation_id.clone());
        if !completed.receipt.success || completed.receipt.operation_id != operation_id.to_string() {
            return Err(RuntimeError::review("judgment receipt unavailable"));
        }
        judgment::SystemOneOutput::from_sealed(request, completed.result).map_err(RuntimeError::before_effect)
    }

    #[allow(clippy::too_many_arguments)]
    async fn semantic_lead(&self, ctx: &BackendContext<'_>, scope: &StateScope, intent: &IntentSpec,
        policy: &UtilityPolicy, decision: &mut WorkstackDecision, recording: &mut LeadChoiceRecording, root: &str)
        -> Result<Option<AgentRecord>, RuntimeError>
    {
        let mut ids: BTreeSet<_> = builtin_agents().into_iter().map(|(a, _)| a.agent_id).collect();
        for (key, _) in self.core().agent_shared_list("agent:", None, 129).map_err(RuntimeError::before_effect)? {
            if let Some(id) = key.strip_prefix("agent:") { ids.insert(id.to_owned()); }
        }
        if ids.len() > 128 { decision.outcome = "judgment_capacity_exceeded".into(); return Ok(None); }
        let mut candidates = Vec::new();
        for id in ids {
            decision.candidates_considered.push(id.clone());
            match self.eligible(ctx, scope, intent, &id, true, false).await {
                Ok(candidate) => candidates.push(candidate),
                Err(reason) => reject(decision, &id, reason),
            }
        }
        let Some(first) = candidates.first() else { return Ok(None); };
        let judge = first.judgment.clone();
        if candidates.iter().any(|c| c.judgment != judge) {
            decision.outcome = "judgment_binding_ambiguous".into();
            return Ok(None);
        }
        for full in [false, true] {
            let descriptions: Vec<_> = candidates.iter().map(|c| c.description(full)).collect();
            let Ok(request) = judgment::selection_request(&intent.goal, &descriptions, full) else {
                decision.outcome = "judgment_unavailable".into(); return Ok(None);
            };
            let request_bytes = serde_json::to_vec(&request).map_err(|e| RuntimeError::before_effect(e.into()))?;
            if request_bytes.len() as u64 > intent.budget.max_context_bytes - intent.budget.reserved_output_bytes - intent.budget.reserved_tool_bytes
                || intent.budget.deadline_unix_ms <= now_ms() {
                decision.outcome = "judgment_budget_insufficient".into(); return Ok(None);
            }
            let digest = Some(sha256_hex(&request_bytes));
            if full { decision.stage2_request_digest = digest; decision.stage2_question_revision = Some(judgment::POLICY_VERSION.into()); }
            else { decision.stage1_request_digest = digest; decision.stage1_question_revision = Some(judgment::POLICY_VERSION.into()); }
            let Ok(reply) = self.judge_fit(ctx, root, intent, &candidates[0], &request, decision).await else {
                decision.outcome = "judgment_unavailable".into(); return Ok(None);
            };
            let Ok(fit) = FitEvidence::from_reply(&request, &reply) else {
                decision.outcome = "judgment_unavailable".into(); return Ok(None);
            };
            if fit.model != judge.profile.model || fit.usage.as_ref().is_some_and(|usage|
                usage.input_tokens.checked_add(usage.output_tokens).is_none_or(|tokens| tokens > u64::from(judge.token_quote))) {
                decision.outcome = "judgment_pin_or_budget_changed".into(); return Ok(None);
            }
            recording.judgments.push(fit);
            match judgment::shortlist(&request, &reply) {
                ShortlistOutcome::Candidates { ids } => candidates.retain(|candidate| {
                    let id = &candidate.agent.agent_id;
                    if ids.contains(id) { return true; }
                    reject(decision, id, "not_shortlisted"); false
                }),
                ShortlistOutcome::NoSemanticMatch if !full => { decision.outcome = "no_semantic_match".into(); return Ok(None); }
                ShortlistOutcome::JudgmentUnavailable => { decision.outcome = "judgment_unavailable".into(); return Ok(None); }
                _ => { decision.outcome = "needs_review".into(); return Ok(None); }
            }
        }
        let fit = &recording.judgments[1];
        candidates.retain(|entry| {
            let id = &entry.agent.agent_id;
            if fit.coverage.get(id).is_some_and(|&p| p > judgment::YES_ABOVE) { return true; }
            reject(decision, id, "coverage_insufficient"); false
        });
        self.choose_fitting(ctx, scope, intent, policy, candidates, decision, recording).await
    }

    /// Reprice only the original, unread request. Do not spend on a second
    /// judgment or move a partially executed chain to a different agent.
    pub(super) async fn reevaluate_undispatched_workstacks(&self, ctx: &BackendContext<'_>,
        scope: &StateScope, project: &str) -> Result<(), RuntimeError>
    {
        let policy = self.lead_policy(scope, project)?;
        let messages = self.core().unread_agent_messages(scope, None, None).map_err(RuntimeError::before_effect)?;
        for mut message in messages {
            if message.kind != AgentMessageKind::Request || message.depth != 0 || !message.receipts.is_empty() { continue; }
            let Some(id) = message.workstack_id.as_deref() else { continue; };
            let Some((mut ws, envelope)) = self.load_workstack(scope, id)? else { continue; };
            if ws.intent.project_id != project || ws.requestor_principal_id != ctx.caller.principal_id
                || ws.requestor_session_id != ctx.caller.session_id
                || !matches!(ws.lifecycle, WorkstackLifecycle::Led | WorkstackLifecycle::Accepted)
                || ws.lead_agent_id.as_deref() != Some(&message.agent_id)
                || !ws.evidence.is_empty() || ws.result.is_some() || !ws.agents_asked.is_empty()
                || !ws.workflow_refs.is_empty() || !ws.ask_refs.is_empty()
                || ws.phases.iter().any(|p| p.status != "accepted" || !p.receipts.is_empty() || !p.task_ids.is_empty()) {
                continue;
            }
            let Some(previous) = ws.decision.as_ref() else { continue; };
            let Some(original) = previous.lead_choice.as_ref() else { continue; };
            let mut next = previous.clone();
            next.decision_revision = previous.decision_revision.checked_add(1).ok_or_else(|| refused("decision revision exhausted"))?;
            next.chosen_agent_id = None;
            next.chosen_pins.clear();
            next.utility_inputs = None;
            next.utility_result = None;
            next.policy_revision = policy.as_ref().map(|p| p.version);
            next.parent_receipts.push(ctx.operation_id.to_string());
            next.outcome = "utility_policy_unresolved".into();
            let mut recording = LeadChoiceRecording { judgments: original.judgments.clone(), ..Default::default() };
            let mut selected = None;
            if let Some(policy) = &policy {
                recording.policy_digest = Some(recipes::digest(policy)?);
                if recording.policy_digest == original.policy_digest { continue; }
                let mut entries = Vec::new();
                for (offered, pin) in &original.offered {
                    match self.eligible(ctx, scope, &ws.intent, offered, true, offered == &message.agent_id).await {
                        Ok(candidate) if candidate.fit_pin()? == *pin => entries.push(candidate),
                        Ok(_) => reject(&mut next, offered, "fit_evidence_stale"),
                        Err(reason) => reject(&mut next, offered, reason),
                    }
                }
                next.outcome = "authorization_changed".into();
                if entries.len() == original.offered.len() && previous.stage2_question_revision.as_deref() == Some(judgment::POLICY_VERSION) {
                    selected = self.choose_fitting(ctx, scope, &ws.intent, policy, entries, &mut next, &mut recording).await?;
                }
            }
            next.lead_choice = Some(recording);
            let mut updates = Vec::new();
            if ws.decision_history.len() >= 16 {
                ws.pending_reasons.push("decision_history_limit".into());
                ws.lifecycle = WorkstackLifecycle::NeedsReview;
            } else {
                ws.decision_history.push(previous.clone());
                if selected.is_none() {
                    ws.lifecycle = WorkstackLifecycle::NeedsReview;
                    ws.pending_reasons.push(next.outcome.clone());
                }
                ws.decision = Some(next);
            }
            // Only transfer an unread, unstarted request, in the same commit
            // as its new lead, original mailbox retirement and agent counts.
            if ws.lifecycle == WorkstackLifecycle::NeedsReview || selected.as_ref().is_some_and(|a| a.agent_id != message.agent_id) {
                let Some(mut old) = self.load_agent(scope, &message.agent_id)? else { return Err(refused("lead disappeared")); };
                old.open_request_count = old.open_request_count.checked_sub(1).ok_or_else(|| refused("open count inconsistent"))?;
                old.revision = old.revision.checked_add(1).ok_or_else(|| refused("agent revision exhausted"))?;
                old.updated_at_unix_ms = now_ms();
                updates.push(OrchestrationRecordUpdate { key: agent_key(&old.agent_id), expected_revision: Some(old.revision - 1),
                    value: serde_json::to_value(&old)? });
                let previous_message = message.revision;
                message.read = true;
                message.revision = previous_message.checked_add(1).ok_or_else(|| refused("message revision exhausted"))?;
                updates.push(OrchestrationRecordUpdate { key: message_key(&old.agent_id, message.sequence),
                    expected_revision: Some(previous_message), value: serde_json::to_value(&message)? });
                if let Some(mut new) = selected.filter(|_| ws.lifecycle != WorkstackLifecycle::NeedsReview) {
                    self.ensure_builtins_if_agent(ctx.operation, &new.agent_id)?;
                    message.read = false;
                    message.agent_id = new.agent_id.clone();
                    message.sequence = new.next_message_sequence;
                    message.message_id = format!("message:{}:{}", new.agent_id, message.sequence);
                    message.revision = 1;
                    message.validate().map_err(RuntimeError::before_effect)?;
                    new.next_message_sequence = new.next_message_sequence.checked_add(1).ok_or_else(|| refused("message sequence exhausted"))?;
                    new.open_request_count = new.open_request_count.checked_add(1).ok_or_else(|| refused("open count exhausted"))?;
                    new.revision = new.revision.checked_add(1).ok_or_else(|| refused("agent revision exhausted"))?;
                    new.updated_at_unix_ms = now_ms();
                    new.validate().map_err(RuntimeError::before_effect)?;
                    updates.push(OrchestrationRecordUpdate { key: agent_key(&new.agent_id),
                        expected_revision: Some(new.revision - 1), value: serde_json::to_value(&new)? });
                    updates.push(OrchestrationRecordUpdate { key: message_key(&new.agent_id, message.sequence),
                        expected_revision: None, value: serde_json::to_value(&message)? });
                    ws.lead_agent_id = Some(new.agent_id);
                } else {
                    ws.lead_agent_id = None;
                }
                for phase in &mut ws.phases { phase.lead_agent_id.clone_from(&ws.lead_agent_id); }
            }
            ws.revision = ws.revision.checked_add(1).ok_or_else(|| refused("workstack revision exhausted"))?;
            ws.updated_at_unix_ms = now_ms();
            ws.validate().map_err(RuntimeError::before_effect)?;
            let key = workstack_key(&ws.workstack_id);
            let writer = self.core().orchestration_writer(ctx.operation, AGENT_DOMAIN, &key).map_err(RuntimeError::before_effect)?;
            updates.insert(0, OrchestrationRecordUpdate { key, expected_revision: Some(envelope.revision), value: serde_json::to_value(ws)? });
            self.core().orchestration_cas_records(&writer, updates).map_err(RuntimeError::before_effect)?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn choose_fitting(&self, ctx: &BackendContext<'_>, scope: &StateScope, intent: &IntentSpec,
        policy: &UtilityPolicy, candidates: Vec<Eligible>, decision: &mut WorkstackDecision,
        recording: &mut LeadChoiceRecording) -> Result<Option<AgentRecord>, RuntimeError> {
        decision.outcome = "needs_review".into();
        if candidates.is_empty() { return Ok(None); }
        let now = now_ms();
        let Some(fit) = recording.judgments.last() else { return Ok(None); };
        let mut rows = Vec::with_capacity(candidates.len());
        for entry in &candidates {
            let row = self.lead_row(scope, intent, entry, fit, now)?;
            if row.inputs(policy).and_then(|inputs| policy.score(&inputs)).is_err() {
                reject(decision, &entry.agent.agent_id, "utility_estimate_unavailable_or_out_of_bounds");
                return Ok(None);
            }
            rows.push(row);
            recording.offered.push((entry.agent.agent_id.clone(), entry.fit_pin()?));
        }
        let index = if candidates.len() == 1 { 0 } else {
            let Ok(table) = Table::new(policy, &rows, &intent.budget, now) else { return Ok(None); };
            recording.table = Some(improvement::pack(&table.0));
            let Some(selected) = self.run_lead_choice(ctx, &table, recording).await? else { return Ok(None); };
            selected
        };
        let chosen = &candidates[index];
        let id = &chosen.agent.agent_id;
        let inputs = rows[index].inputs(policy).map_err(RuntimeError::before_effect)?;
        let (score, _) = policy.score(&inputs).map_err(RuntimeError::before_effect)?;
        if score < policy.minimum_score { reject(decision, id, "below_minimum_score"); return Ok(None); }
        decision.outcome = "authorization_changed".into();
        let Ok(current) = self.eligible(ctx, scope, intent, id, true, chosen.claimed).await else { return Ok(None); };
        let Some(active) = self.lead_policy(scope, &intent.project_id)? else { return Ok(None); };
        if current.binding != chosen.binding || current.agent.revision != chosen.agent.revision
            || current.agent.definition_version != chosen.agent.definition_version
            || current.agent.step_digest != chosen.agent.step_digest || current.definition.content_digest != chosen.definition.content_digest
            || Some(recipes::digest(&active).map_err(RuntimeError::before_effect)?) != recording.policy_digest
            || !self.dependencies_met(scope, intent)? || intent.budget.deadline_unix_ms <= now_ms() {
            return Ok(None);
        }
        decision.chosen_agent_id = Some(id.clone());
        decision.chosen_pins = pins(&current.agent, &current.definition);
        decision.chosen_pins.push(format!("delegation:{}", current.binding));
        decision.chosen_pins.push(format!("policy:{}:{}", policy.policy_id, policy.version));
        decision.utility_inputs = Some(inputs);
        decision.utility_result = Some(score);
        decision.outcome = "selected".into();
        Ok(Some(current.agent))
    }
}
