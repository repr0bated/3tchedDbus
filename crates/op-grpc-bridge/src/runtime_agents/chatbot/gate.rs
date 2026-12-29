//! Shared chatbot preparation, separate from the step that answers an agent's
//! inbox. Only the anonymous numeric sample is shared, never its UI address.
use super::*;
use std::borrow::Cow;

mod improve;

const HEAD: &str = "chatbot_plan:head";
const GOALS: &str = "chatbot_plan:goals";
const KEEPER: &str = "chatbot";
const SLOTS: u64 = 128;

pub(super) struct Pin {
    pub source: Cow<'static, str>,
    pub digest: String,
    pub version: u64,
}

#[derive(Default, Clone, Serialize, Deserialize)]
struct Scores {
    // All, talk, drawing, memory, search and delegation. A better average
    // cannot pay for making a class worse.
    by_kind: [[u64; METRICS]; 6],
}

impl Scores {
    fn add(&mut self, sample: &Sample, subtract: bool) {
        let draw = sample.drawn || sample.facts[1] == 5 || sample.repairs > 0;
        let classes = [true, !draw, draw, sample.offers.iter().any(|r| r[0] <= 3),
            sample.offers.iter().any(|r| r[0] == 8), sample.handoff != 0];
        let measures = sample.measures();
        for (row, selected) in self.by_kind.iter_mut().zip(classes) {
            if !selected { continue; }
            for (counter, delta) in row.iter_mut().zip(measures) {
                *counter = if subtract { counter.saturating_sub(delta) } else { counter.saturating_add(delta) };
            }
        }
    }

    fn regression(&self, before: &Self) -> bool {
        self.by_kind.iter().zip(&before.by_kind).any(|(new, old)| {
            if new[0] == 0 || old[0] == 0 { return false; }
            let worse = |n: usize, denominator: usize| {
                u128::from(new[n]) * u128::from(old[denominator]) > u128::from(old[n]) * u128::from(new[denominator])
            };
            worse(2, 0) || worse(3, 0) || worse(4, 5) || (old[5] > 0 && new[5] == 0)
                || worse(6, 1) || worse(7, 1)
                || u128::from(new[10]) * u128::from(old[0]) < u128::from(old[10]) * u128::from(new[0])
        })
    }

    fn improves(&self, before: &Self) -> bool {
        let new = self.by_kind[0];
        let old = before.by_kind[0];
        !self.regression(before) && old[1] > 0 && new[1] > 0 && old[6] + old[7] > 0
            && u128::from(new[6] + new[7]) * u128::from(old[1]) * 100
                <= u128::from(old[6] + old[7]) * u128::from(new[1]) * 98
    }
}

#[derive(Serialize, Deserialize)]
struct Head {
    version: u64,
    next_version: u64,
    digest: String,
    previous: Option<(u64, String)>,
    observed: Scores,
    baseline: Scores,
    progress: StepProgress,
    sequence: u64,
    watching: bool,
}

impl Default for Head {
    fn default() -> Self {
        Self { version: 1, next_version: 2, digest: plan::DIGEST.into(), previous: None,
            observed: Scores::default(), baseline: Scores::default(), progress: StepProgress::default(),
            sequence: 0, watching: false }
    }
}

fn shared(ctx: &BackendContext<'_>, key: &str) -> Result<Option<OrchestrationRecord>, RuntimeError> {
    ctx.runtime.core().agent_shared_get(key).map_err(RuntimeError::before_effect)
}

fn head(ctx: &BackendContext<'_>) -> Result<(Head, Option<u64>), RuntimeError> {
    match shared(ctx, HEAD)? {
        Some(record) => Ok((parse(&record.value)?, Some(record.revision))),
        None => Ok((Head::default(), None)),
    }
}

fn put(ctx: &BackendContext<'_>, updates: Vec<OrchestrationRecordUpdate>) -> Result<(), RuntimeError> {
    ctx.runtime.core().agent_shared_cas_records(ctx.operation, updates).map_err(RuntimeError::before_effect)?;
    Ok(())
}

fn pin(ctx: &BackendContext<'_>, version: u64) -> Result<Pin, RuntimeError> {
    if version == 1 {
        return Ok(Pin { version, source: Cow::Borrowed(plan::SOURCE), digest: plan::DIGEST.into() });
    }
    let mut record = shared(ctx, &format!("chatbot_plan:version:{version}"))?
        .ok_or_else(|| refused("chatbot routine absent"))?.value;
    if record["passed"] != true || record["version"] != version {
        return Err(refused("chatbot routine not admitted"));
    }
    let digest = record["digest"].as_str().ok_or_else(|| refused("routine pin absent"))?.to_owned();
    if shared(ctx, &format!("chatbot_plan:failed:{digest}"))?.is_some() {
        return Err(refused("chatbot routine withdrawn"));
    }
    let Value::String(source) = record["source_hex"].take() else { return Err(refused("routine source absent")); };
    Ok(Pin { version, source: Cow::Owned(source), digest })
}

pub(super) fn active(ctx: &BackendContext<'_>) -> Result<Option<Pin>, RuntimeError> {
    let settings = settings(ctx)?;
    if settings.off { return Ok(None); }
    let controller = AgentController::new(ctx.runtime);
    let agent = controller.load_agent(&private_scope(ctx), KEEPER)?.ok_or_else(|| refused("chatbot unavailable"))?;
    if agent.role != KEEPER || !matches!(agent.status, AgentStatus::Active | AgentStatus::Held) { return Ok(None); }
    let (head, _) = head(ctx)?;
    let pin = pin(ctx, settings.held.unwrap_or(head.version))?;
    if pin.version == head.version && pin.digest != head.digest { return Err(refused("chatbot head changed")); }
    Ok(Some(pin))
}

pub(super) fn current(ctx: &BackendContext<'_>) -> Result<u64, RuntimeError> { Ok(head(ctx)?.0.version) }

pub(super) fn observe(ctx: &BackendContext<'_>, sample: &mut Sample, updates: &mut Vec<OrchestrationRecordUpdate>) -> Result<(), RuntimeError> {
    let (mut head, revision) = head(ctx)?;
    if sample.version != head.version || sample.facts[1] == 0 { return Ok(()); }
    let key = format!("chatbot_plan:sample:{:03}", head.sequence % SLOTS);
    let rev = shared(ctx, &key)?.map(|record| record.revision);
    head.sequence += 1;
    sample.generation = head.sequence;
    updates.push(update(&key, rev, sample)?);
    if !sample.exploration {
        head.observed.add(sample, false);
        let event = if sample.failed || sample.stopped { Turn::Failed } else { Turn::Finished };
        let rollback = head.progress.record(&head.digest, event, now_ms()).is_some();
        if head.watching && (rollback || sample.refused || head.observed.by_kind[0][0] >= improvement::WATCH_STEPS) {
            head.watching = false;
            if (rollback || sample.refused || !head.observed.improves(&head.baseline))
                && let Some((version, digest)) = head.previous.take()
            {
                updates.push(update(&format!("chatbot_plan:failed:{}", head.digest), None, &true)?);
                head.digest = digest;
                head.version = version;
                head.observed = std::mem::take(&mut head.baseline);
                head.progress.due = Some("chat preparation regressed during watch".into());
            }
        }
    }
    updates.push(update(HEAD, revision, &head)?);
    Ok(())
}

pub(super) fn rate(ctx: &BackendContext<'_>, before: &Sample, up: bool, updates: &mut Vec<OrchestrationRecordUpdate>) -> Result<(), RuntimeError> {
    if before.exploration || before.generation == 0 { return Ok(()); }
    let (mut head, revision) = head(ctx)?;
    if before.version != head.version { return Ok(()); }
    let mut rated = before.clone();
    rated.up = Some(up);
    let key = format!("chatbot_plan:sample:{:03}", (before.generation - 1) % SLOTS);
    if let Some(record) = shared(ctx, &key)? && record.value["generation"] == before.generation {
        updates.push(update(&key, Some(record.revision), &rated)?);
    }
    head.observed.add(before, true);
    head.observed.add(&rated, false);
    if !up { head.progress.due = Some("user sent a reply back".into()); }
    updates.push(update(HEAD, revision, &head)?);
    Ok(())
}
