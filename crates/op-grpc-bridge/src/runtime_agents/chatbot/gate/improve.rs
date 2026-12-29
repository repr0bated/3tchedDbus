use super::*;

#[derive(Serialize, Deserialize)]
struct Approval {
    operation: String,
    goals: StepGoalsInput,
}

fn owner_goals(ctx: &BackendContext<'_>) -> Result<Option<Approval>, RuntimeError> {
    let Some(record) = shared(ctx, GOALS)? else { return Ok(None) };
    let approval: Approval = parse(&record.value)?;
    if !ctx.runtime.core().agent_owner_approved(&approval.operation, "set_step_goals")
        .map_err(RuntimeError::before_effect)? { return Err(refused("owner goal receipt not committed")); }
    Ok(Some(approval))
}

fn recorded(ctx: &BackendContext<'_>) -> Result<Vec<Sample>, RuntimeError> {
    ctx.runtime.core().agent_shared_list("chatbot_plan:sample:", None, SLOTS as usize)
        .map_err(RuntimeError::before_effect)?.into_iter().map(|(_, record)| parse(&record.value)).collect()
}

// A different selection is not evidence that the same answer would improve.
// Compare to an actually observed alternative for this class, including the
// number of rows of each source kind. Unknown alternatives cannot win.
fn signature(sample: &Sample, rows: &[[u32; 3]]) -> Option<[u32; 11]> {
    let mut keys = [0; 11];
    keys[0] = sample.facts[1];
    keys[10] = u32::from(sample.drawn || sample.repairs > 0);
    for row in rows {
        let kind = sample.offers.iter().find(|r| r[1] == row[0])?[0] as usize;
        if !(1..=9).contains(&kind) { return None; }
        keys[kind] += 1;
    }
    Some(keys)
}

async fn replay(ctx: &BackendContext<'_>, baseline: &Pin, source: &str, digest: &str) -> Result<(), &'static str> {
    let rows = recorded(ctx).map_err(|_| "recordings unavailable")?;
    let mut actual = Scores::default();
    let mut proposed = Scores::default();
    for sample in rows.iter().filter(|s| !s.exploration && s.version == baseline.version && !s.refused) {
        let advice = sample.advice_bytes as usize;
        let old = sample.run(&baseline.source, &baseline.digest, advice, false).await.ok_or("baseline replay refused")?;
        if old.rows != sample.chosen { return Err("unreproducible baseline"); }
        let new = sample.run(source, digest, advice, false).await.ok_or("candidate replay refused")?;
        actual.add(sample, false);
        if new.rows == old.rows {
            proposed.add(sample, false);
            continue;
        }
        let desired = signature(sample, &new.rows).ok_or("invalid source selection")?;
        let mut alternatives = rows.iter().filter(|s| !s.refused && signature(s, &s.chosen) == Some(desired));
        let alternative = alternatives.next().ok_or("alternative has no measured outcome")?;
        // Exploratory turns can supply evidence for an otherwise unobserved
        // choice. They never enter either deployed version's own totals.
        let mut estimate = alternative.clone();
        estimate.exploration = false;
        proposed.add(&estimate, false);
    }
    if actual.by_kind[0][0] < improvement::MIN_REPLAY { return Err("insufficient eligible replays"); }
    if !proposed.improves(&actual) { return Err("hard or subgroup regression, or insufficient repeat/repair improvement"); }
    Ok(())
}

async fn cases(source: &str, digest: &str, cases: &[StepCase], timeout: u32) -> Result<(), &'static str> {
    for case in cases {
        let input = improvement::unpack(&case.input_hex, 8448).map_err(|_| "invalid case input")?;
        let output = improvement::unpack(&case.output_hex, 2048).map_err(|_| "invalid case output")?;
        if input.len() != 8448 || output.len() != 2048 { return Err("case buffer size differs"); }
        let (facts, items) = input.split_at(256);
        let (status, result) = runtime_step::run_pinned_leaf(source, digest, 2048, &[facts, items], timeout.min(50).into())
            .await.map_err(|_| "case execution refused")?;
        if status != 0 || result != output { return Err("owner case did not pass"); }
    }
    Ok(())
}

impl AgentController<'_> {
    pub(crate) async fn set_chat_goals(&self, ctx: &BackendContext<'_>, scope: &StateScope, mut input: StepGoalsInput)
        -> Result<BackendOutcome, RuntimeError>
    {
        self.require_owner_person(ctx.caller).await?;
        input.validate().map_err(RuntimeError::before_effect)?;
        if input.agent_id.as_deref() != Some(PLAN_ID) || input.public_cases.is_empty() || input.hidden_cases.is_empty()
            || input.limits.max_input_bytes < 8448 { return Err(refused("chatbot goals need public and hidden cases and both input buffers")); }
        for case in input.public_cases.iter_mut().chain(&mut input.hidden_cases) {
            let raw = improvement::unpack(&case.input_hex, 8448).map_err(RuntimeError::before_effect)?;
            let expected = improvement::unpack(&case.output_hex, 2048).map_err(RuntimeError::before_effect)?;
            if raw.len() != 8448 || expected.len() != 2048 { return Err(refused("wrong chatbot case form")); }
            case.input_hex = improvement::pack(&raw);
            case.output_hex = improvement::pack(&expected);
        }
        for (supplied, digest) in [
            (&mut input.intent_digest, sha256_hex(input.intent.as_bytes())),
            (&mut input.public_cases_digest, recipes::digest(&input.public_cases)?),
            (&mut input.hidden_cases_digest, recipes::digest(&input.hidden_cases)?),
        ] {
            if supplied.as_ref().is_some_and(|p| *p != digest) { return Err(refused("chat goal digest mismatch")); }
            *supplied = Some(digest);
        }
        self.ensure_builtins_if_agent(ctx.operation, KEEPER)?;
        let keeper = self.load_agent(scope, KEEPER)?.ok_or_else(|| refused("chatbot unavailable"))?;
        let revision = shared(ctx, GOALS)?.map(|record| record.revision);
        let approval = Approval { operation: ctx.operation_id.to_string(), goals: input };
        put(ctx, vec![update(GOALS, revision, &approval)?])?;
        Ok(outcome(ctx, serde_json::to_value(AgentOutput::available(self.agent_view(scope, &keeper)?, keeper.revision))?))
    }

    pub(crate) async fn check_chat_step(&self, ctx: &BackendContext<'_>, input: StepVersionInput, submit: bool)
        -> Result<BackendOutcome, RuntimeError>
    {
        self.chat_gate(ctx, input, submit, false).await
    }

    async fn chat_gate(&self, ctx: &BackendContext<'_>, input: StepVersionInput, submit: bool, reserved: bool)
        -> Result<BackendOutcome, RuntimeError>
    {
        input.validate().map_err(RuntimeError::before_effect)?;
        let (mut current, revision) = head(ctx)?;
        let approval = owner_goals(ctx)?.ok_or_else(|| refused("no approved chatbot goals"))?;
        let goals = approval.goals;
        let keeper = self.load_agent(&private_scope(ctx), KEEPER)?.ok_or_else(|| refused("chatbot unavailable"))?;
        let prefs = settings(ctx)?;
        if keeper.status != AgentStatus::Active || keeper.held_version.is_some() || prefs.off || prefs.held.is_some()
            || current.watching || input.agent_id != PLAN_ID || input.base_digest.as_ref() != Some(&current.digest)
            || input.intent_digest != goals.intent_digest || input.public_cases_digest != goals.public_cases_digest
            || input.hidden_cases_digest != goals.hidden_cases_digest { return Err(refused("chatbot held, under watch or pin mismatch")); }
        if submit && !reserved { put(ctx, self.attempt_updates(PLAN_ID, &goals.limits, 0)?)?; }
        let (_, candidate) = step::step_source_digest(&input.source_hex).map_err(|_| refused("invalid chatbot source"))?;
        if candidate == current.digest || candidate == plan::DIGEST || shared(ctx, &format!("chatbot_plan:failed:{candidate}"))?.is_some() {
            return Err(refused("unchanged or previously refused routine"));
        }
        let mut steps = Vec::new();
        let mut name = "intake";
        let result: Result<(), &'static str> = async {
            macro_rules! passed {
                ($detail:expr,$next:literal) => {{
                    steps.push(GateStepResult { step: (steps.len() + 1) as u8, name: name.into(), passed: true,
                        detail: $detail.into(), digests: vec![candidate.clone()] });
                    name = $next;
                }};
            }
            passed!("owner intent and version pins admitted", "fmt_lint");
            runtime_step::verify_format_and_lint(&input.source_hex).await.map_err(|_| "format or lint refused")?;
            passed!("pinned format and lint accepted", "contract");
            runtime_step::verify_leaf_contract(&input.source_hex, plan::CONTRACT).await.map_err(|_| "leaf contract refused")?;
            passed!("three-buffer contract accepted", "public_cases");
            cases(&input.source_hex, &candidate, &goals.public_cases, goals.limits.timeout_ms).await?;
            passed!("public cases passed", "hidden_cases");
            cases(&input.source_hex, &candidate, &goals.hidden_cases, goals.limits.timeout_ms).await?;
            passed!("hidden cases passed", "replay");
            let baseline = pin(ctx, current.version).map_err(|_| "active routine unavailable")?;
            replay(ctx, &baseline, &input.source_hex, &candidate).await?;
            passed!("observed alternatives support the candidate", "buffer_gate");
            let (mut facts, mut items) = Sample::default().buffers(0, false);
            for i in 0..128 { items[i*64+60..i*64+64].copy_from_slice(&(i as u32).wrapping_mul(2654435761).to_le_bytes()); }
            let (status, out) = runtime_step::run_pinned_leaf(&input.source_hex, &candidate, 2048, &[&facts, &items], 50)
                .await.map_err(|_| "seeded case refused")?;
            if status != 0 || Sample::default().decode(&out, 0, false).is_none() { return Err("seeded form invalid"); }
            facts[32..36].fill(0xff);
            let (status, out) = runtime_step::run_pinned_leaf(&input.source_hex, &candidate, 2048, &[&facts, &items], 50)
                .await.map_err(|_| "unknown form dispatch failed")?;
            if status != 2 || out.iter().any(|b| *b != 0) { return Err("unknown form not refused"); }
            passed!("seed and unknown form passed", "coverage");
            let requires = |s: &str| goals.measures.iter().any(|m| m.to_ascii_lowercase().contains(s)) || goals.intent.to_ascii_lowercase().contains(s);
            if requires("coverage") { return Err("required guest coverage unavailable"); }
            passed!("optional coverage not requested; not run", "prove");
            if requires("proof") || requires("property") || requires("prove") { return Err("required solver unavailable"); }
            passed!("optional proof not requested; not run", "compare");
            Ok(())
        }.await;
        let passed = result.is_ok();
        let detail = result.err().unwrap_or("no hard or subgroup regression; estimated repeat/repair cost improved by at least 2%");
        let last = GateStepResult { step: (steps.len()+1) as u8, name: name.into(), passed, detail: detail.into(), digests: vec![candidate.clone()] };
        steps.push(last.clone());
        let response = StepGateOutput { agent_id: PLAN_ID.into(), base_digest: input.base_digest,
            candidate_digest: candidate.clone(), passed, steps_run: steps, first_failure: (!passed).then_some(last),
            outcome: Some(if passed { MethodOutcome::Available } else { MethodOutcome::Refused }), reason: (!passed).then(|| detail.into()) };
        if submit {
            if owner_goals(ctx)?.is_none_or(|a| a.operation != approval.operation) { return Err(refused("goal approval changed during gate")); }
            let mut updates = vec![update(&format!("chatbot_plan:gate:{}", ctx.operation_id), None, &response)?];
            if passed {
                current.previous = Some((current.version, std::mem::replace(&mut current.digest, candidate.clone())));
                current.version = current.next_version;
                current.next_version += 1;
                current.baseline = std::mem::take(&mut current.observed);
                current.watching = true;
                current.progress.attempted();
                updates.push(update(HEAD, revision, &current)?);
                updates.push(update(&format!("chatbot_plan:version:{}", current.version), None, &json!({
                    "digest": candidate, "source_hex": input.source_hex, "passed": true, "version": current.version,
                }))?);
            } else {
                updates.push(update(&format!("chatbot_plan:failed:{candidate}"), None, &true)?);
            }
            put(ctx, updates)?;
        }
        Ok(outcome(ctx, serde_json::to_value(response)?))
    }

    pub(crate) async fn after_chat_turn(&self, ctx: &BackendContext<'_>) -> Result<(), RuntimeError> {
        let (mut current, revision) = head(ctx)?;
        if current.watching || current.progress.due.is_none() { return Ok(()); }
        let Some(approval) = owner_goals(ctx)? else { return Ok(()) };
        let goals = approval.goals;
        let prefs = settings(ctx)?;
        if prefs.off || prefs.held.is_some() { return Ok(()); }
        let Some(keeper) = self.load_agent(&private_scope(ctx), KEEPER)? else { return Ok(()) };
        if keeper.status != AgentStatus::Active || keeper.held_version.is_some() { return Ok(()); }
        let binding = crate::runtime_execution_delegation::resolve_role_binding(self.runtime, ctx.caller, CanonicalExecutorRole::Builder).await?;
        let role = binding.role;
        let now = now_ms();
        role.validate(now).map_err(RuntimeError::before_effect)?;
        let Some(inference) = &role.inference else { return Ok(()) };
        if !role.disclose_result || inference.profile.provider_reference != "xai.grok_47"
            || inference.profile.model != "grok-4.7" { return Ok(()); }
        let budget = RunBudget { max_tool_calls: 1, max_transitions: 1,
            deadline_unix_ms: role.budget.deadline_unix_ms.min(now + 3_600_000), ..role.budget.clone() };
        let parent = ctx.operation_id.to_string();
        let work = WorkstackRecord {
            workstack_id: format!("workstack:chatbot-plan:{parent}"), root_id: parent,
            requestor_principal_id: ctx.caller.principal_id.clone(), requestor_session_id: ctx.caller.session_id.clone(),
            lead_agent_id: Some(KEEPER.into()), named_agent_id: Some(KEEPER.into()), component_id: None,
            intent: recipes::IntentSpec { goal: "Propose a bounded numeric chat preparation routine".into(),
                desired_output_contract: json!({"type":"string"}), success_evidence: vec!["pinned routine candidate".into()],
                project_id: role.project_id.clone(), resources: Vec::new(), read_only: true, constraints: Vec::new(),
                dependencies: Vec::new(), source_refs: Vec::new(), budget: budget.clone() },
            budget, agents_asked: Vec::new(), phases: Vec::new(), evidence: Vec::new(), result: None,
            lifecycle: WorkstackLifecycle::Led, depth: 0, expansion_count: 1, pending_reasons: Vec::new(),
            workflow_refs: Vec::new(), ask_refs: Vec::new(), decision: None, decision_history: Vec::new(),
            coordination: None, replies: Vec::new(), created_at_unix_ms: now, updated_at_unix_ms: now, revision: 1,
        };
        work.validate().map_err(RuntimeError::before_effect)?;
        role.permits_intent(&ctx.caller.principal_id, &work.intent, now).map_err(RuntimeError::before_effect)?;
        let baseline = pin(ctx, current.version)?;
        let prompt = json!({"task":"Return one fenced block with x86-64 hex for prepare(out,facts,items); no calls or state. u32 LE: facts phase,mode,time,bytes,size,attempt,failure,consent,version=1,count,history_cap,canvas_cap,search_offer. Each 64-byte row: kind,handle,score,age,bytes,wait,past_use,flags (1 fixed,2 required,4 drawing). Output count,action,search,wait then [handle,bytes,wait] rows. Return 0 planned, 2 unknown. Reduce repeated questions and drawing repairs without delaying first word or increasing failures or stops.",
            "intent":goals.intent,"measures":goals.measures,"public_cases":goals.public_cases,
            "contract":plan::CONTRACT,"routine":baseline.source,"results":current.observed}).to_string();
        if prompt.len() as u64 > work.budget.max_context_bytes - work.budget.reserved_output_bytes - work.budget.reserved_tool_bytes
            || inference.spend_quote_microunits > work.budget.max_cost_microunits { return Err(refused("builder budget insufficient")); }
        let mut updates = self.attempt_updates(PLAN_ID, &goals.limits, inference.spend_quote_microunits)?;
        current.progress.attempted();
        updates.push(update(HEAD, revision, &current)?);
        put(ctx, updates)?;
        let op = &inference.operation;
        let (result, receipt) = self.call_via_fuse_as_pinned(ctx, KEEPER, &keeper.role, CanonicalExecutorRole::Builder,
            &work, &op.plugin_id, &op.method, thinking_arguments(inference, &prompt), Some(binding.revision)).await?;
        if !receipt.success || receipt.result != result { return Err(refused("builder response lacks evidence")); }
        let source_hex = result["text"].as_str().or_else(|| result["content"].as_str()).and_then(improvement::candidate_source)
            .ok_or_else(|| refused("no chatbot candidate supplied"))?;
        self.chat_gate(ctx, StepVersionInput { agent_id: PLAN_ID.into(), base_digest: Some(current.digest), source_hex,
            intent_digest: goals.intent_digest, public_cases_digest: goals.public_cases_digest,
            hidden_cases_digest: goals.hidden_cases_digest }, true, true).await?;
        Ok(())
    }
}
