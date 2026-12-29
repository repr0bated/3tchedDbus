//! Bounded observations over the caller's committed requests, not a result store.
//! No read offered by specialists or workflows proves immutable source freshness:
//! code search lacks a corpus revision, property reads are live state, and graph
//! literals and predecessor ports are inputs to their own run, not read receipts.
use super::*;

const DAY_MS: i64 = 86_400_000;
const MIN_USES: u32 = 3;
const SAMPLE_LIMIT: usize = 32;

#[derive(Default, serde::Serialize)]
pub(super) struct Observations {
    requests: u32,
    linked_studies: u32,
    historical_searches: u32,
    sequences: Vec<Sequence>,
}

#[derive(serde::Serialize)]
struct Sequence {
    // Local to this sample, not handles: lead first, then committed ask order.
    anonymous_order: Vec<u32>,
    uses: u32,
    latest_age_seconds: u32,
    linked_studies: u32,
    historical_searches: u32,
}

fn same_scope(previous: &WorkstackRecord, current: &WorkstackRecord) -> bool {
    let policy = |ws: &WorkstackRecord| ws.decision.as_ref().and_then(|d| d.policy_revision);
    previous.requestor_principal_id == current.requestor_principal_id
        && previous.requestor_session_id == current.requestor_session_id
        && previous.lead_agent_id == current.lead_agent_id
        && previous.component_id == current.component_id
        && previous.intent.project_id == current.intent.project_id
        && previous.intent.resources == current.intent.resources
        && previous.intent.read_only == current.intent.read_only
        && previous.intent.source_refs == current.intent.source_refs
        && policy(previous) == policy(current)
        && previous.decision.as_ref().map(|d| &d.chosen_pins)
            == current.decision.as_ref().map(|d| &d.chosen_pins)
        && previous.coordination.as_ref().map(|c| (c.strategy, &c.agents))
            == current.coordination.as_ref().map(|c| (c.strategy, &c.agents))
}

impl AgentController<'_> {
    fn visit_recent_requests(
        &self, ctx: &BackendContext<'_>, agent: &AgentRecord, current: &WorkstackRecord,
        recent: &[Value], mut visit: impl FnMut(WorkstackRecord, u32) -> std::ops::ControlFlow<()>,
    ) -> Result<(), RuntimeError> {
        if current.requestor_principal_id != ctx.caller.principal_id
            || current.requestor_session_id != ctx.caller.session_id
            || current.lead_agent_id.as_ref() != Some(&agent.agent_id)
        {
            return Ok(());
        }
        let scope = private_scope(ctx);
        let now = now_ms();
        let mut roots = BTreeSet::new();
        // Activity is a bounded locator window, not proof of completion. Count
        // only distinct satisfied roots, never a repeated turn or the live root.
        let requests = recent.iter().rev().filter(|row| {
            row["agent_id"] == agent.agent_id && row["kind"] == AgentActivityKind::RequestAccepted.as_str()
        }).filter_map(|row| row["workstack_id"].as_str());
        for id in requests.filter(|id| *id != current.workstack_id).take(SAMPLE_LIMIT) {
            let Some((mut prior, record)) = self.load_workstack(&scope, id)? else { continue };
            let age = now.saturating_sub(prior.updated_at_unix_ms);
            if prior.workstack_id != id || prior.revision != record.revision
                || prior.lifecycle != WorkstackLifecycle::Satisfied || prior.root_id == current.root_id
                || !(0..DAY_MS).contains(&age) || !same_scope(&prior, current)
                || !roots.insert(std::mem::take(&mut prior.root_id))
            {
                continue;
            }
            if visit(prior, (age / 1000) as u32).is_break() { break }
        }
        Ok(())
    }

    pub(super) fn sequence_observations(
        &self, ctx: &BackendContext<'_>, agent: &AgentRecord, current: &WorkstackRecord,
    ) -> Result<Option<Observations>, RuntimeError> {
        let recent = self.recent_activity(&private_scope(ctx), agent);
        let mut sample = Observations::default();
        let mut names = BTreeMap::new();
        self.visit_recent_requests(ctx, agent, current, &recent, |prior, seconds| {
            let id = prior.workstack_id.as_str();
            // Count only linked historical observations. Neither a search link
            // nor a study note sets evidence-satisfied, receipt or access bits.
            let mut studied = false;
            let mut searched = false;
            for row in recent.iter().filter(|row| row["workstack_id"] == id && row["agent_id"] == agent.agent_id) {
                let Some(operation) = row["operation_id"].as_str() else { continue };
                let detail = &row["detail"];
                if !detail["terminal_event_id"].as_u64().is_some_and(|n| n > 0) { continue }
                studied |= row["kind"] == AgentActivityKind::StudyNoteAdded.as_str()
                    && row["status"] == "studied" && detail["component"].as_str() == current.component_id.as_deref();
                searched |= row["kind"] == AgentActivityKind::CallReceiptLinked.as_str()
                    && row["status"] == "succeeded" && detail["plugin"] == "cognitive" && detail["method"] == "code_search"
                    && prior.evidence.iter().any(|e| e.kind == "cognitive.code_search" && e.satisfied
                        && e.reference == operation && e.digest.is_some());
            }
            sample.requests += 1;
            sample.linked_studies += u32::from(studied);
            sample.historical_searches += u32::from(searched);
            if !(1..=9).contains(&prior.agents_asked.len()) || prior.ask_refs.len() != prior.agents_asked.len()
                || prior.agents_asked.contains(&agent.agent_id)
            {
                return std::ops::ControlFlow::Continue(());
            }
            let mut order = Vec::with_capacity(prior.agents_asked.len() + 1);
            order.push(1);
            for asked in prior.agents_asked {
                let next = names.len() as u32 + 2;
                order.push(*names.entry(asked).or_insert(next));
            }
            if let Some(sequence) = sample.sequences.iter_mut().find(|s| s.anonymous_order == order) {
                sequence.uses += 1;
                sequence.latest_age_seconds = sequence.latest_age_seconds.min(seconds);
                sequence.linked_studies += u32::from(studied);
                sequence.historical_searches += u32::from(searched);
            } else {
                sample.sequences.push(Sequence {
                    anonymous_order: order, uses: 1, latest_age_seconds: seconds,
                    linked_studies: studied.into(), historical_searches: searched.into(),
                });
            }
            std::ops::ControlFlow::Continue(())
        })?;
        sample.sequences.retain(|s| s.uses >= MIN_USES);
        Ok((sample.requests > 0).then_some(sample))
    }

    pub(super) fn offer_sequence_observations(
        &self, ctx: &BackendContext<'_>, agent: &AgentRecord, current: &WorkstackRecord,
        message: &MessageRecord, facts: &mut FactsBuilder,
    ) -> Result<(), RuntimeError> {
        if message.kind != AgentMessageKind::Request || message.read || message.depth != 0
            || message.agent_id != agent.agent_id || message.root_id.as_ref() != Some(&current.root_id)
            || message.workstack_id.as_ref() != Some(&current.workstack_id)
        {
            return Ok(());
        }
        let Some(sample) = self.sequence_observations(ctx, agent, current)? else { return Ok(()) };
        if let Some(id) = &current.component_id {
            facts.observe_component(id, sample.requests, sample.linked_studies);
        }
        for sequence in sample.sequences {
            match facts.offer_sequence(sequence.anonymous_order.len() as u32, sequence.uses,
                sequence.latest_age_seconds, sequence.linked_studies, sequence.historical_searches)
            {
                Ok(_) => {}
                Err(step::StepError::Length("facts capacity")) => break,
                Err(error) => return Err(RuntimeError::before_effect(error.into())),
            }
        }
        Ok(())
    }

    /// A tie-break for notes already authorized by the specialist, never a
    /// request to fetch a source, start an agent, or extend a note's lifetime.
    pub(super) fn anticipate_study<'a>(
        &self, ctx: &BackendContext<'_>, agent: &AgentRecord, current: &'a WorkstackRecord,
        recent: &[Value],
    ) -> Result<Option<&'a str>, RuntimeError> {
        let Some(component) = &current.component_id else { return Ok(None) };
        if !agent.components.contains(component) { return Ok(None) }
        let mut requests = 0;
        self.visit_recent_requests(ctx, agent, current, recent, |_, _| {
            requests += 1;
            if requests >= MIN_USES { std::ops::ControlFlow::Break(()) } else { std::ops::ControlFlow::Continue(()) }
        })?;
        Ok((requests >= MIN_USES).then_some(component.as_str()))
    }
}
