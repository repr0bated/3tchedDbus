//! The UI's private turn index stays with the verified requester. Neither the
//! index nor agent records go into the numeric material used for replay.
use super::*;
use op_plugins::state_plugins::chat_sdk::{TurnInput, TurnOutput, TurnStatus};
use op_plugins::state_plugins::project::ChatMode;
use serde::{Deserialize, Serialize};

mod gate;
mod plan;
mod prepare;
pub(crate) use plan::Move;
pub(crate) use prepare::{Prepared, handoff_evidence};

const INDEX: &str = "agent_state:chatbot:index";
const SETTINGS: &str = "agent_state:chatbot:settings";
pub(super) const PLAN_ID: &str = "chatbot-plan";
const RETAIN: usize = 128;
const METRICS: usize = 14;

// Each offer is [kind, ephemeral handle, score, age, bytes, wait ms, past use,
// flags]. Each chosen row is [handle, bytes, wait ms]. No text or stable ids.
#[derive(Default, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Sample {
    generation: u64,
    pub(crate) advice_bytes: u32,
    pub(crate) refused: bool,
    pub(crate) facts: [u32; 8],
    pub(crate) offers: Vec<[u32; 8]>,
    pub(crate) chosen: Vec<[u32; 3]>,
    pub(crate) exploration: bool,
    pub(crate) version: u64,
    pub(crate) repairs: u32,
    pub(crate) cited: u32,
    pub(crate) looked_up: u32,
    pub(crate) search_used: u32,
    pub(crate) handoff: i8,
    elapsed_ms: u64,
    first_ms: Option<u64>,
    input_tokens: u64,
    output_tokens: u64,
    failed: bool,
    stopped: bool,
    drawn: bool,
    repeated: bool,
    up: Option<bool>,
}

impl Sample {
    pub(crate) fn for_turn(input: &TurnInput) -> Self {
        let mode = match input.mode {
            ChatMode::Personal => 0, ChatMode::ControlPlane => 1, ChatMode::Project => 2,
            ChatMode::Accountability => 3, ChatMode::NotebookLm => 4, ChatMode::UiRender => 5,
        };
        Self {
            facts: [0, mode, input.max_seconds.saturating_mul(1000), 12_000,
                input.message.len() as u32, 0, 0, u32::from(input.semantic_search)],
            version: 1,
            ..Default::default()
        }
    }

    fn measures(&self) -> [u64; METRICS] {
        if self.exploration { return [0; METRICS]; }
        let complete = !self.failed && !self.stopped;
        // A rating decides the subjective outcome, never the hard safety measures.
        let positive = self.up.unwrap_or(complete && !self.repeated && self.repairs == 0
            && self.handoff >= 0 && self.looked_up == 0);
        [1, complete as u64, self.failed as u64, self.stopped as u64,
            self.first_ms.unwrap_or_default(), self.first_ms.is_some() as u64,
            self.repeated as u64, self.repairs as u64, self.drawn as u64,
            (self.drawn && self.repairs == 0) as u64, positive as u64,
            self.cited as u64, self.search_used as u64, (self.handoff > 0) as u64]
    }
}

/// The envelope exists only inside the live turn guard. The mounted request
/// carries its parent's operation id, never an externally writable score.
pub(crate) struct Packet {
    pub(crate) principal: String,
    pub(crate) session: String,
    pub(crate) genesis: String,
    sample: Sample,
}

fn retained(input: &TurnInput) -> bool {
    // Compact drawing history is retained by the client, not the gateway.
    input.keep_memory || input.render_context.is_some()
}

pub(crate) async fn finish(
    ctx: &BackendContext<'_>, live: &crate::chat_stream::TurnGuard, input: &TurnInput,
    output: &TurnOutput, mut prepared: Prepared, elapsed_ms: u64, first_ms: Option<u64>,
) {
    if input.mode == ChatMode::Personal || !retained(input) || prepared.sample.facts[1] == 0
        || !matches!(output.status, TurnStatus::Complete | TurnStatus::Error)
    {
        return;
    }
    let used = prepared.observe(output);
    let mut sample = prepared.sample;
    sample.handoff = live.handoff();
    let (included, omitted) = live.memory_use();
    sample.cited += included;
    sample.looked_up = omitted;
    sample.elapsed_ms = elapsed_ms;
    sample.first_ms = first_ms.or_else(|| (output.status == TurnStatus::Complete && !output.text.is_empty()).then_some(elapsed_ms));
    sample.input_tokens = output.input_tokens;
    sample.output_tokens = output.output_tokens;
    sample.failed = output.status == TurnStatus::Error;
    sample.drawn = output.view.is_some();
    let packet = Packet {
        principal: ctx.caller.principal_id.clone(), session: ctx.caller.session_id.clone(),
        genesis: ctx.caller.session_genesis.clone(), sample,
    };
    if !live.stage_record(input.mode, retained(input), packet) { return; }
    if input.semantic_search && let Some((search_id, hit)) = used {
        let _ = ctx.canvas_call("cognitive", "search_outcome", json!({"search_id":search_id,"hit":hit})).await;
    }
    if ctx.canvas_call("agents", "record_chat_turn", json!({"operation_id": ctx.operation_id.to_string()})).await.is_err() {
        tracing::debug!("chat preparation record not accepted");
    }
}

#[derive(Default, Serialize, Deserialize)]
struct TurnIndex {
    // Private feedback addresses only. Never projected to the learner.
    operations: Vec<[u8; 16]>,
    next: usize,
    measures: [u64; METRICS],
    previous: [u64; METRICS],
    version: u64,
    previous_version: Option<u64>,
}

#[derive(Default, Serialize, Deserialize)]
pub(crate) struct Settings {
    pub(crate) off: bool,
    pub(crate) held: Option<u64>,
}

fn load<T: DeserializeOwned + Default>(ctx: &BackendContext<'_>, key: &str) -> Result<(T, Option<u64>), RuntimeError> {
    let record = ctx.runtime.core().orchestration_get(&private_scope(ctx), AGENT_DOMAIN, key)
        .map_err(RuntimeError::before_effect)?;
    match record {
        Some(record) => Ok((serde_json::from_value(record.value).map_err(|e| RuntimeError::before_effect(e.into()))?, Some(record.revision))),
        None => Ok((T::default(), None)),
    }
}

pub(crate) fn settings(ctx: &BackendContext<'_>) -> Result<Settings, RuntimeError> {
    Ok(load(ctx, SETTINGS)?.0)
}

fn update(key: &str, expected_revision: Option<u64>, data: &impl Serialize) -> Result<OrchestrationRecordUpdate, RuntimeError> {
    Ok(OrchestrationRecordUpdate {
        key: key.to_owned(), expected_revision,
        value: serde_json::to_value(data).map_err(|e| RuntimeError::before_effect(e.into()))?,
    })
}

fn commit(ctx: &BackendContext<'_>, updates: Vec<OrchestrationRecordUpdate>) -> Result<(), RuntimeError> {
    let core = ctx.runtime.core();
    let writer = core.orchestration_writer(ctx.operation, AGENT_DOMAIN, &updates[0].key)
        .map_err(RuntimeError::before_effect)?;
    core.orchestration_cas_records(&writer, updates).map_err(RuntimeError::before_effect)?;
    Ok(())
}

fn operation(args: &Value) -> Result<Uuid, RuntimeError> {
    args["operation_id"].as_str().and_then(|id| Uuid::parse_str(id).ok())
        .ok_or_else(|| refused("a chat turn operation is required"))
}

fn sample_key(slot: usize) -> String { format!("agent_state:chatbot:sample:{slot:03}") }

fn locate(index: &TurnIndex, args: &Value) -> Result<String, RuntimeError> {
    let id = operation(args)?;
    index.operations.iter().position(|op| op == id.as_bytes()).map(sample_key)
        .ok_or_else(|| refused("no retained preparation for that turn"))
}

fn view(ctx: &BackendContext<'_>, settings: &Settings, index: &TurnIndex, sample: &Sample) -> BackendOutcome {
    let mode = if settings.off { "off" } else if settings.held.is_some() { "hold" } else { "on" };
    let version = settings.held.unwrap_or(index.version.max(1));
    outcome(ctx, json!({
        "mode": mode, "version": version.to_string(), "previous": index.previous_version.map(|v| v.to_string()),
        "offered": sample.offers.len(), "chosen": sample.chosen.iter().map(|row| row[0]).collect::<Vec<_>>(),
        "chosen_bytes": sample.chosen.iter().map(|row| row[1]).sum::<u32>(), "elapsed_ms": sample.elapsed_ms,
        "exploration": sample.exploration, "up": sample.up,
        "metrics": index.measures, "previous_metrics": index.previous,
    }))
}

pub(super) fn record(ctx: &BackendContext<'_>, args: &Value) -> Result<BackendOutcome, RuntimeError> {
    let parent = operation(args)?;
    let packet = crate::chat_stream::take_record(parent, ctx.caller)
        .ok_or_else(|| RuntimeError::denied("no active host-attested chat preparation"))?;
    let mut sample = packet.sample;
    let settings = settings(ctx)?;
    let (mut index, revision) = load::<TurnIndex>(ctx, INDEX)?;
    if index.operations.contains(parent.as_bytes()) { return Err(refused("already recorded")); }
    let slot = index.next;
    if slot == index.operations.len() { index.operations.push(*parent.as_bytes()); }
    else { index.operations[slot] = *parent.as_bytes(); }
    index.next = (slot + 1) % RETAIN;
    if sample.version != index.version {
        index.previous_version = (index.version != 0).then_some(index.version);
        index.previous = std::mem::take(&mut index.measures);
        index.version = sample.version;
    }
    for (total, n) in index.measures.iter_mut().zip(sample.measures()) { *total = total.saturating_add(n); }
    let key = sample_key(slot);
    let row_revision = ctx.runtime.core().orchestration_get(&private_scope(ctx), AGENT_DOMAIN, &key)
        .map_err(RuntimeError::before_effect)?.map(|record| record.revision);
    let mut updates = vec![update(INDEX, revision, &index)?];
    if !settings.off {
        gate::observe(ctx, &mut sample, &mut updates)?;
    }
    updates.push(update(&key, row_revision, &sample)?);
    commit(ctx, updates)?;
    Ok(view(ctx, &settings, &index, &sample))
}

pub(super) fn feedback(ctx: &BackendContext<'_>, args: &Value) -> Result<BackendOutcome, RuntimeError> {
    if !ctx.caller.direct_user_action() { return Err(RuntimeError::denied("only a direct user may rate a turn")); }
    let up = args["up"].as_bool().ok_or_else(|| refused("a rating is required"))?;
    let settings = settings(ctx)?;
    let (mut index, revision) = load::<TurnIndex>(ctx, INDEX)?;
    let key = locate(&index, args)?;
    let (mut sample, sample_revision) = load::<Sample>(ctx, &key)?;
    if sample_revision.is_none() { return Err(refused("turn preparation unavailable")); }
    let mut updates = Vec::new();
    gate::rate(ctx, &sample, up, &mut updates)?;
    let before = sample.measures();
    sample.up = Some(up);
    let scores = if sample.version == index.version { Some(&mut index.measures) }
        else if Some(sample.version) == index.previous_version { Some(&mut index.previous) } else { None };
    if let Some(scores) = scores {
        for ((n, old), new) in scores.iter_mut().zip(before).zip(sample.measures()) {
            *n = n.saturating_sub(old).saturating_add(new);
        }
    }
    updates.push(update(INDEX, revision, &index)?);
    updates.push(update(&key, sample_revision, &sample)?);
    commit(ctx, updates)?;
    Ok(view(ctx, &settings, &index, &sample))
}

pub(super) fn inspect(ctx: &BackendContext<'_>, args: &Value) -> Result<BackendOutcome, RuntimeError> {
    let (index, _) = load::<TurnIndex>(ctx, INDEX)?;
    let sample = if args["operation_id"].is_null() { Sample::default() } else {
        load(ctx, &locate(&index, args)?)?.0
    };
    Ok(view(ctx, &settings(ctx)?, &index, &sample))
}

pub(super) fn control(ctx: &BackendContext<'_>, args: &Value) -> Result<BackendOutcome, RuntimeError> {
    let (index, _) = load::<TurnIndex>(ctx, INDEX)?;
    let (mut settings, revision) = load::<Settings>(ctx, SETTINGS)?;
    settings = match args["mode"].as_str() {
        Some("on") => Settings::default(),
        Some("off") => Settings { off: true, held: None },
        Some("hold") => Settings { off: false, held: Some(settings.held.unwrap_or(gate::current(ctx)?)) },
        _ => return Err(refused("unsupported chat preparation mode")),
    };
    commit(ctx, vec![update(SETTINGS, revision, &settings)?])?;
    Ok(view(ctx, &settings, &index, &Sample::default()))
}
