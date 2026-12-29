//! Group questions and pre-dispatch refusals share the ordinary inbox. No
//! execution handles, role settings or authority come from a participant.
use super::*;
use op_agents::orchestration::CoordinationStrategy as Strategy;
use step::{OrderedFacts, QuestionError, StepAction};

impl AgentController<'_> {
    pub(super) fn offer_agent_status(
        &self, scope: &StateScope, id: &str, facts: &mut FactsBuilder, _now: i64,
    ) -> Result<u32, RuntimeError> {
        let agent = self.load_agent(scope, id)?.ok_or_else(|| refused("agent not found"))?;
        let (progress, _) = self.step_progress(scope, id)?;
        facts.offer_agent_status(&agent, &progress, None).map_err(|e| refused(e.to_string()))
    }

    pub(super) async fn offer_coordination(
        &self, ctx: &BackendContext<'_>, agent: &AgentRecord, ws: &WorkstackRecord,
        facts: &mut FactsBuilder, now: i64,
    ) -> Result<bool, RuntimeError> {
        let Some(group) = &ws.coordination else { return Ok(false) };
        let scope = private_scope(ctx);
        if ws.budget.deadline_unix_ms <= now || !ws.intent.read_only {
            return Err(RuntimeError::review("group scope or deadline changed"));
        }
        if ws.lead_agent_id.as_deref() != Some(&agent.agent_id) {
            if !ws.agents_asked.contains(&agent.agent_id) {
                return Err(RuntimeError::denied("agent was not asked"));
            }
            // Recheck the role, scope and quote at the point of use; the
            // committed message is not permission to change providers.
            if !ws.replies.iter().any(|r| r.agent_id == agent.agent_id) {
                self.participant_recheck(ctx, &scope, &ws.intent, &agent.agent_id).await?;
            }
            return Ok(false);
        }
        let received = ws.replies.len() as u32;
        let (_, matching) = ballot(ws, group.strategy);
        facts.offer_coordination(group, ws.agents_asked.len() as u32, received, matching)
            .map_err(|e| refused(e.to_string()))?;
        let mut cost = 0u64;
        for id in &group.agents {
            if ws.agents_asked.contains(id) { continue }
            let quote = self.participant_cost(ctx, &scope, &ws.intent, id).await?;
            cost = cost.checked_add(quote).ok_or_else(|| refused("group estimate overflow"))?;
            if cost > ws.budget.max_cost_microunits {
                return Err(RuntimeError::review("group exceeds the shared budget"));
            }
            let target = self.load_agent(&scope, id)?.ok_or_else(|| refused("participant not found"))?;
            let (progress, _) = self.step_progress(&scope, id)?;
            facts.offer_agent_status(&target, &progress, Some(quote)).map_err(|e| refused(e.to_string()))?;
        }
        // One immutable vote per reader, after the contiguous ask rows. Use
        // first-occurrence ordinals, not text, hashes or persistent handles.
        let mut classes = BTreeMap::new();
        for reply in &ws.replies {
            let next = classes.len() as u32 + 1;
            let class = classes.entry(reply.answer.summary.as_str()).or_insert(next);
            facts.offer_vote(&reply.evidence_ref, *class).map_err(|e| refused(e.to_string()))?;
        }
        Ok(true)
    }

    /// The caller has a typed slot refusal, before opening a turn. Consume
    /// exactly the refused request and append the result in one fenced CAS.
    pub(super) fn queue_question_failure(
        &self, ctx: &BackendContext<'_>, ws: &WorkstackRecord, message: &MessageRecord,
        code: QuestionError,
    ) -> Result<(), RuntimeError> {
        if message.read || message.kind != AgentMessageKind::Request || code != QuestionError::Busy
            || !fresh_question(ws, message) || ws.budget.deadline_unix_ms <= now_ms()
        {
            return Err(RuntimeError::review("not an undispatched question"));
        }
        let attempt = match message.payload.get("retry_attempt") {
            None => 1,
            Some(n) => n.as_u64().filter(|n| (2..=3).contains(n))
                .ok_or_else(|| refused("invalid question attempt"))? as u32,
        };
        let mut agent = self.load_agent(&private_scope(ctx), &message.agent_id)?
            .ok_or_else(|| refused("refused question recipient is missing"))?;
        let previous = agent.revision;
        let sequence = agent.next_message_sequence;
        agent.next_message_sequence = sequence.checked_add(1).ok_or_else(|| refused("agent sequence exhausted"))?;
        agent.revision = previous.checked_add(1).ok_or_else(|| refused("agent revision exhausted"))?;
        agent.updated_at_unix_ms = now_ms();
        agent.validate()?;
        let mut consumed = message.clone();
        consumed.read = true;
        consumed.revision = message.revision.checked_add(1).ok_or_else(|| refused("message revision exhausted"))?;
        let mut result = message.clone();
        result.sequence = sequence;
        result.message_id = format!("message:{}:{sequence}", agent.agent_id);
        result.revision = 1;
        result.created_at_unix_ms = now_ms();
        result.kind = AgentMessageKind::Result;
        let mut request = ws.clone();
        request.revision = ws.revision.checked_add(1).ok_or_else(|| refused("request revision exhausted"))?;
        request.updated_at_unix_ms = now_ms();
        result.payload["question_failure"] = serde_json::to_value(QuestionFailure {
            source: message.message_id.clone(), code, attempt, revision: request.revision,
            deadline: message.budget_share.as_ref().map_or(ws.budget.deadline_unix_ms,
                |b| b.deadline_unix_ms.min(ws.budget.deadline_unix_ms)),
        })?;
        result.validate()?;
        inbox::append(ctx, vec![
            inbox::update(workstack_key(&ws.workstack_id), Some(ws.revision), request)?,
            inbox::update(agent_key(&agent.agent_id), Some(previous), &agent)?,
            inbox::update(message_key(&agent.agent_id, message.sequence), Some(message.revision), consumed)?,
            inbox::update(message_key(&agent.agent_id, sequence), None, result)?,
        ])
    }

    /// Called only on the accepted Wait. The timer supplies the new sequence
    /// and rechecks the exact epoch, message, workstack and deadline at expiry.
    pub(super) fn retry_message(
        &self, message: &MessageRecord, action: &StepAction, ordered: &OrderedFacts,
    ) -> Result<MessageRecord, RuntimeError> {
        let failure = failure(message)?.ok_or_else(|| refused("retry lacks a refusal"))?;
        let Some(step::FactBinding::Result { result_ref, satisfied: false }) = ordered.binding(action.target)
            else { return Err(refused("retry lacks its original attempt")) };
        let row = ordered.entry(action.target).ok_or_else(|| refused("missing refusal row"))?;
        if !message.read || action.kind != AgentActionKind::Wait || result_ref != &failure.source
            || failure.code != QuestionError::Busy || !(1..=2).contains(&failure.attempt)
            || row.count != failure.attempt || row.value1 != failure.code as i64
            || row.flags & step::FACT_FLAG_RETRY_ALLOWED == 0 || row.flags & step::FACT_FLAG_UNKNOWN_EFFECT != 0
            || action.deadline_unix_ms < row.value2 || action.deadline_unix_ms >= failure.deadline
        {
            return Err(RuntimeError::review("retry is not bound to a refused question"));
        }
        let mut retry = message.clone();
        retry.kind = AgentMessageKind::Request;
        let payload = retry.payload.as_object_mut().ok_or_else(|| refused("missing question payload"))?;
        payload.remove("question_failure");
        payload.insert("retry_attempt".into(), json!(failure.attempt + 1));
        payload.insert("retry_of".into(), Value::String(failure.source));
        Ok(retry)
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct QuestionFailure {
    source: String,
    code: QuestionError,
    attempt: u32,
    revision: u64,
    deadline: i64,
}

fn failure(message: &MessageRecord) -> Result<Option<QuestionFailure>, RuntimeError> {
    let Some(value) = message.payload.get("question_failure") else { return Ok(None) };
    if message.kind != AgentMessageKind::Result { return Err(refused("not a question result")) }
    Ok(Some(serde_json::from_value(value.clone())?))
}

fn fresh_question(ws: &WorkstackRecord, message: &MessageRecord) -> bool {
    ws.intent.read_only && ws.evidence.is_empty() && ws.agents_asked.is_empty() && ws.workflow_refs.is_empty()
        && ws.result.is_none() && message.receipts.is_empty() && message.depth == 0
        && message.scope.as_ref().is_some_and(|s| s.read_only)
        && message.payload.get("operation_pin").is_none() && message.payload.get("workflow_id").is_none()
        && message.workstack_id.as_ref() == Some(&ws.workstack_id) && message.root_id.as_ref() == Some(&ws.root_id)
        && ws.lead_agent_id.as_ref() == Some(&message.agent_id)
}

pub(super) fn offer_failure(
    facts: &mut FactsBuilder, ws: &WorkstackRecord, message: &MessageRecord,
) -> Result<bool, RuntimeError> {
    let Some(failure) = failure(message)? else { return Ok(false) };
    if failure.revision != ws.revision || !fresh_question(ws, message) || message.read
        || failure.deadline > ws.budget.deadline_unix_ms || failure.code != QuestionError::Busy
    {
        return Err(RuntimeError::review("stale or unproven question refusal"));
    }
    facts.offer_question_error(&failure.source, failure.code, failure.attempt, true, failure.deadline)
        .map_err(|e| refused(e.to_string()))?;
    Ok(true)
}

pub(super) fn pipeline_input<'a>(ws: &'a WorkstackRecord, id: &str) -> Result<Option<&'a str>, RuntimeError> {
    let Some(group) = &ws.coordination else { return Ok(None) };
    if group.strategy != Strategy::Pipeline { return Ok(None) }
    let stage = group.agents.iter().position(|a| a == id).ok_or_else(|| refused("unknown pipeline stage"))?;
    if stage == 0 { return Ok(None) }
    let previous = ws.replies.get(stage - 1).filter(|r| r.agent_id == group.agents[stage - 1])
        .ok_or_else(|| RuntimeError::review("pipeline dependency not satisfied"))?;
    Ok(Some(&previous.answer.summary))
}

pub(super) fn evidence<'a>(ws: &'a WorkstackRecord, id: &str) -> impl Iterator<Item = &'a EvidenceRef> {
    let reader = ws.coordination.is_some() && ws.lead_agent_id.as_deref() != Some(id);
    let own = ws.replies.iter().find(|r| r.agent_id == id);
    ws.evidence.iter().filter(move |e| !reader || own.is_some_and(|r| r.evidence_ref == e.reference))
}

pub(super) fn record_reply(ws: &mut WorkstackRecord, id: &str, reference: &str) -> Result<(), RuntimeError> {
    if ws.coordination.is_none() { return Ok(()) }
    if !ws.agents_asked.iter().any(|a| a == id)
        || ws.replies.iter().any(|r| r.agent_id == id || r.evidence_ref == reference)
        || !ws.evidence.iter().any(|e| e.reference == reference && e.satisfied)
    {
        return Err(RuntimeError::review("unattributed or repeated participant evidence"));
    }
    let answer = ws.result.take().ok_or_else(|| RuntimeError::review("question has no answer"))?;
    if answer.summary.is_empty() || answer.summary.len() >= MAX_ANSWER_BYTES {
        return Err(RuntimeError::review("incomplete answer cannot be counted"));
    }
    ws.replies.push(AgentReply { agent_id: id.into(), evidence_ref: reference.into(), answer });
    Ok(())
}

/// Count exact complete answer classes, not interpreted text. A tie is
/// resolved by the first class to reach that count, in committed order.
fn ballot(ws: &WorkstackRecord, strategy: Strategy) -> (Option<&AgentReply>, u32) {
    if !matches!(strategy, Strategy::Vote { .. } | Strategy::Unanimous) {
        let reply = if strategy == Strategy::FirstGood { ws.replies.first() } else { ws.replies.last() };
        return (reply, ws.replies.len() as u32);
    }
    let mut votes = BTreeMap::new();
    let mut best = (None, 0);
    let threshold = match strategy {
        Strategy::Vote { threshold } => threshold,
        _ => ws.replies.len() as u32,
    };
    for reply in &ws.replies {
        let n = votes.entry(reply.answer.summary.as_str()).or_insert(0u32);
        *n += 1;
        if *n > best.1 { best = (Some(reply), *n); }
        if *n == threshold { break; }
    }
    best
}

pub(super) fn admit(ws: &WorkstackRecord, id: &str, actions: &[StepAction]) -> Result<(), RuntimeError> {
    let Some(group) = &ws.coordination else { return Ok(()) };
    let lead = ws.lead_agent_id.as_deref() == Some(id);
    let allowed = match actions {
        [a] if matches!(a.kind, AgentActionKind::Review | AgentActionKind::Study) => true,
        [a] if lead && a.kind == AgentActionKind::Wait => ws.agents_asked.len() > ws.replies.len()
            || a.deadline_unix_ms != 0,
        [a] if lead && a.kind == AgentActionKind::Finish => true,
        [a] if !lead => {
            let answered = ws.replies.iter().any(|r| r.agent_id == id);
            if answered { a.kind == AgentActionKind::Reply && a.target == 0 }
            else { matches!(a.kind, AgentActionKind::Call | AgentActionKind::Think) }
        }
        _ => lead && !actions.is_empty() && actions.iter().all(|a| a.kind == AgentActionKind::Ask)
            && (!matches!(group.strategy, Strategy::Pipeline | Strategy::InTurn)
                || (actions.len() == 1 && ws.agents_asked.len() == ws.replies.len())),
    };
    if !allowed { return Err(RuntimeError::review("unoffered group action")) }
    Ok(())
}

pub(super) fn join(ws: &mut WorkstackRecord, actions: &[StepAction]) -> Result<(), RuntimeError> {
    let Some(group) = &ws.coordination else { return Ok(()) };
    if !matches!(actions, [a] if a.kind == AgentActionKind::Finish) { return Ok(()) }
    let (selected, matching) = ballot(ws, group.strategy);
    let required = match group.strategy {
        Strategy::FirstGood => 1,
        Strategy::Vote { threshold } => threshold,
        _ => group.agents.len() as u32,
    };
    if matching < required || ws.evidence.iter().any(|e| !e.satisfied) {
        return Err(RuntimeError::review("requested agreement has not been reached"));
    }
    let mut result = selected.ok_or_else(|| refused("missing group answer"))?.answer.clone();
    if matches!(group.strategy, Strategy::InTurn | Strategy::SideBySide) {
        result.summary.clear();
        for id in &group.agents {
            let reply = ws.replies.iter().find(|r| r.agent_id == *id).ok_or_else(|| refused("missing participant"))?;
            if !result.summary.is_empty() { result.summary.push('\n'); }
            if result.summary.len() + reply.answer.summary.len() > MAX_ANSWER_BYTES {
                return Err(RuntimeError::review("group answer exceeds output bound"));
            }
            result.summary.push_str(&reply.answer.summary);
        }
    }
    result.receipt_refs = ws.replies.iter().flat_map(|r| r.answer.receipt_refs.iter().cloned()).collect();
    ws.result = Some(result);
    Ok(())
}
