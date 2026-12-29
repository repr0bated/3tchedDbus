//! Decision rules for agents that improve their own step (design §1.6): when
//! an attempt is due, whether a candidate beats the step in use, and when the
//! previous step comes back. Pure code over recorded steps; the controller in
//! the bridge runs the steps and stores the results.
use crate::agent::{AgentActionKind, AgentMessageKind, MeasuredResults};
use crate::recipes::RunBudget;
use crate::step::{
    self, FactBinding, FactsBuilder, OrderedFacts, StepFacts, StepMessage, StepState, FACTS_BYTES,
    FACT_FLAG_UNKNOWN_EFFECT, FACT_OPERATION, MESSAGE_BYTES, STATE_BYTES,
};
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};

/// Steps a new version is watched for.
pub const WATCH_STEPS: u64 = 50;
/// Steps after which an agent looks at its step again without a complaint.
pub const REVIEW_STEPS: u64 = 500;
/// Two blocks of this many steps are compared with each other.
pub const BLOCK_STEPS: u64 = 100;
/// Fewer steps than this say nothing about a version.
pub const MIN_STEPS: u64 = 10;
/// Recordings kept per agent, and the fewest a candidate is judged on.
pub const RECORDINGS: u64 = 16;
pub const MIN_REPLAY: u64 = 5;

/// Work and money are distinct objectives. The gate never translates a
/// token quote, elapsed time or a work counter into a monetary charge.
pub fn work_objective(measures: &[String]) -> bool {
    let mut selected = false;
    for measure in measures {
        match measure.as_str() {
            "work_per_finished_request" if !selected => selected = true,
            "failed_requests" | "finished_requests" | "reviews_asked" | "replies_sent_back"
            | "open_past_deadline" | "refused_answers" | "choices_sent_back" | "proof" => {}
            other if coverage_threshold(other, 100).is_some() => {}
            _ => return false,
        }
    }
    selected
}

pub fn coverage_threshold(measure: &str, instructions: usize) -> Option<usize> {
    let (unit, bound) = measure.split_once(">=")?;
    match unit.trim() {
        "coverage_hits" => bound.trim().parse::<usize>().ok().filter(|n| *n > 0),
        "coverage" => {
            let percent = bound.trim().strip_suffix('%')?.trim().parse::<usize>().ok()?;
            if !(1..=100).contains(&percent) { return None; }
            Some(instructions.checked_mul(percent)?.div_ceil(100))
        }
        _ => None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkUnit {
    SettledRootSteps,
    SearchWork,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeasuredWork {
    pub unit: WorkUnit,
    pub count: u64,
}

/// Hex with runs of zeros left out: `z<length>;offset:hex;offset:hex…`. A step's
/// buffers are nearly all zeros, and one written out exceeds a core record.
pub fn pack(bytes: &[u8]) -> String {
    const GAP: usize = 16;
    let mut out = format!("z{}", bytes.len());
    let mut at = 0;
    while let Some(start) = bytes[at..].iter().position(|b| *b != 0).map(|n| at + n) {
        let mut end = start + 1;
        while let Some(next) = bytes[end..].iter().position(|b| *b != 0) {
            if next >= GAP {
                break;
            }
            end += next + 1;
        }
        out.push_str(&format!(";{start}:"));
        for byte in &bytes[start..end] {
            out.push_str(&format!("{byte:02x}"));
        }
        at = end;
    }
    out
}

/// Read [`pack`]ed bytes, or plain hex.
pub fn unpack(text: &str, max: usize) -> Result<Vec<u8>> {
    let Some(packed) = text.strip_prefix('z') else {
        ensure!(text.len() <= max * 2, "bytes exceed their bound");
        return unhex(text);
    };
    let mut parts = packed.split(';');
    let len: usize = parts.next().context("packed length is missing")?.parse()?;
    ensure!(len <= max, "packed bytes exceed their bound");
    let mut out = vec![0; len];
    for part in parts {
        let (offset, hex) = part.split_once(':').context("packed run has no offset")?;
        let run = unhex(hex)?;
        let start: usize = offset.parse()?;
        let end = start
            .checked_add(run.len())
            .context("packed run overflows")?;
        out.get_mut(start..end)
            .context("packed run is outside its bytes")?
            .copy_from_slice(&run);
    }
    Ok(out)
}

fn unhex(text: &str) -> Result<Vec<u8>> {
    let digits = text
        .chars()
        .map(|c| c.to_digit(16).and_then(|d| u8::try_from(d).ok()))
        .collect::<Option<Vec<u8>>>()
        .context("not hexadecimal")?;
    ensure!(digits.len() % 2 == 0, "odd number of hex digits");
    Ok(digits.chunks_exact(2).map(|p| p[0] << 4 | p[1]).collect())
}

/// Reconstruct only the anonymous handles the host offered. The flags still
/// constrain every call; this table cannot be used to execute an operation.
pub fn recorded_facts(facts: StepFacts) -> OrderedFacts {
    let bindings = facts.entries.iter().map(|entry| match entry.kind {
        FACT_OPERATION => FactBinding::Operation {
            plugin_id: "recorded".into(),
            method: "recorded".into(),
            schema_hash: String::new(),
            required_capability: String::new(),
            unknown_effect: entry.flags & FACT_FLAG_UNKNOWN_EFFECT != 0,
            arguments_ref: None,
        },
        _ => FactBinding::TextRef { reference: String::new() },
    }).collect();
    OrderedFacts { facts, bindings }
}

/// Replay is an estimate, never a successful real request. Counts and cost
/// are fixed point so a changed decision can use the observed distribution
/// for that decision rather than awarding credit for merely taking an action.
const SCALE: u64 = 1_000_000;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ReplayScore {
    pub steps: u64,
    pub refused: u64,
    pub reviews: u64,
    pub idle: u64,
    pub failed: u64,
    pub sent_back: u64,
    pub overdue: u64,
    /// Requests finished with evidence, in millionths.
    pub advanced: u64,
    /// Sum of recorded work in millionths of a single, tagged work unit.
    pub work: u64,
}

impl ReplayScore {
    /// Add one real observation, or the mean of matched observations. Absent
    /// observations are unknown, not zero-cost failures or successes.
    pub fn estimate(&mut self, observations: impl Iterator<Item = (Turn, u64)>) -> Result<(), String> {
        let mut sample = MeasuredResults::default();
        let mut total_work = 0u128;
        let mut n = 0u64;
        for (turn, units) in observations {
            count(&mut sample, turn, 0);
            total_work += u128::from(units);
            n += 1;
        }
        if n == 0 {
            return Err("no measured outcome for the changed decision".into());
        }
        let mean = |amount: u64| amount * SCALE / n;
        let work = u64::try_from(total_work * u128::from(SCALE) / u128::from(n))
            .map_err(|_| "recorded work exceeds replay range")?;
        self.work = self.work.checked_add(work).ok_or("replay work overflow")?;
        self.steps += 1;
        self.refused += mean(sample.refused_answers);
        self.reviews += mean(sample.reviews_asked);
        self.failed += mean(sample.failed_requests);
        self.sent_back += mean(sample.replies_sent_back);
        self.overdue += mean(sample.open_past_deadline);
        self.advanced += mean(sample.finished_requests);
        Ok(())
    }

    fn measures(self) -> MeasuredResults {
        MeasuredResults {
            steps_recorded: self.steps * SCALE,
            finished_requests: self.advanced,
            failed_requests: self.failed,
            refused_answers: self.refused,
            reviews_asked: self.reviews,
            replies_sent_back: self.sent_back,
            open_past_deadline: self.overdue,
            ..Default::default()
        }
    }
}

/// Compare paired observations. Never trade a hard measure or a completed
/// request for a cheaper, less useful answer.
pub fn compare(candidate: &ReplayScore, current: &ReplayScore) -> Result<String, String> {
    if current.steps < MIN_REPLAY || candidate.steps != current.steps {
        return Err(format!(
            "{} measured steps; at least {MIN_REPLAY} are needed to compare",
            current.steps
        ));
    }
    if candidate.refused != 0 || candidate.advanced < current.advanced {
        return Err("refused answer or lost finished request".into());
    }
    for (name, new, old) in [
        ("failures", candidate.failed, current.failed),
        ("reviews asked", candidate.reviews, current.reviews),
        ("replies sent back", candidate.sent_back, current.sent_back),
        ("overdue requests", candidate.overdue, current.overdue),
        ("messages left without an action", candidate.idle, current.idle),
    ] {
        if new > old {
            return Err(format!("more {name} than the step in use"));
        }
    }
    let better = candidate.advanced > 0
        && u128::from(candidate.work) * u128::from(current.advanced) * 100
            <= u128::from(current.work) * u128::from(candidate.advanced) * 98;
    if better && (current.work != 0 || current.advanced == 0) {
        Ok(format!("estimated work per finished request improved on {} measured outcomes", current.steps))
    } else {
        Err("estimated work per finished request did not improve by 2%".into())
    }
}

/// The first hard measure on which `now` is more than 5% worse, per step.
pub fn worse(now: &MeasuredResults, before: &MeasuredResults) -> Option<&'static str> {
    if now.steps_recorded < MIN_STEPS || before.steps_recorded < MIN_STEPS {
        return None;
    }
    [
        (
            "refused answers",
            now.refused_answers,
            before.refused_answers,
        ),
        (
            "failed requests",
            now.failed_requests,
            before.failed_requests,
        ),
        ("reviews asked", now.reviews_asked, before.reviews_asked),
        (
            "replies sent back",
            now.replies_sent_back,
            before.replies_sent_back,
        ),
        (
            "requests past their deadline",
            now.open_past_deadline,
            before.open_past_deadline,
        ),
    ]
    .into_iter()
    .find(|(_, now_bad, before_bad)| {
        u128::from(*now_bad) * u128::from(before.steps_recorded) * 100
            > u128::from(*before_bad) * u128::from(now.steps_recorded) * 105
    })
    .map(|(name, ..)| name)
}

/// What one turn of an agent came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Turn {
    Finished,
    Failed,
    Review,
    Open {
        past_deadline: bool,
    },
    Refused,
    /// The one who asked found a reply not good enough. Not a turn of its own.
    SentBack,
}

pub fn count(results: &mut MeasuredResults, turn: Turn, now_unix_ms: i64) {
    if turn == Turn::SentBack {
        results.replies_sent_back = results.replies_sent_back.saturating_add(1);
        return;
    }
    let counter = match turn {
        Turn::Finished => Some(&mut results.finished_requests),
        Turn::Failed => Some(&mut results.failed_requests),
        Turn::Review => Some(&mut results.reviews_asked),
        Turn::Open {
            past_deadline: true,
        } => Some(&mut results.open_past_deadline),
        Turn::Open {
            past_deadline: false,
        }
        | Turn::SentBack => None,
        Turn::Refused => Some(&mut results.refused_answers),
    };
    if let Some(counter) = counter {
        *counter = counter.saturating_add(1);
    }
    results.steps_recorded = results.steps_recorded.saturating_add(1);
    results.updated_at_unix_ms = now_unix_ms;
}

/// Failures in a row after which an agent gets no more than one trial request.
pub const FAILURES_BEFORE_PAUSE: u32 = 5;
const PAUSE_MS: i64 = 60_000;
/// A trial that never reports back stops blocking the next one after this.
const TRIAL_MS: i64 = 600_000;

/// One agent's results per step version (`step_progress:<agent>`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepProgress {
    /// The version `results` belong to.
    pub digest: String,
    pub results: MeasuredResults,
    /// Results of the version in use before it.
    pub previous: MeasuredResults,
    pub block: MeasuredResults,
    pub block_before: MeasuredResults,
    pub steps_since_attempt: u64,
    /// Why an attempt is due, until one is made.
    pub due: Option<String>,
    #[serde(default)]
    pub failures_in_a_row: u32,
    #[serde(default)]
    pub last_failure_unix_ms: i64,
    #[serde(default)]
    pub last_trial_unix_ms: i64,
    #[serde(default)]
    pub watch_estimate: Option<ReplayScore>,
    #[serde(default)]
    pub cost_samples: u64,
    #[serde(default)]
    pub work_samples: u64,
    #[serde(default)]
    pub committed_work: u64,
    #[serde(default)]
    pub measured_finishes: u64,
    #[serde(default)]
    pub lifetime: MeasuredResults,
}

impl StepProgress {
    fn follow(&mut self, digest: &str) {
        if self.digest != digest {
            self.previous = std::mem::take(&mut self.results);
            self.digest = digest.to_owned();
            self.cost_samples = 0;
            self.work_samples = 0;
            self.committed_work = 0;
            self.measured_finishes = 0;
            self.watch_estimate = None;
            // Blocks of two versions say nothing about one.
            self.block = MeasuredResults::default();
            self.block_before = MeasuredResults::default();
        }
    }

    pub fn start_watch(&mut self, digest: &str, estimate: ReplayScore) {
        self.follow(digest);
        self.watch_estimate = Some(estimate);
        self.attempted();
    }

    pub fn restore(&mut self, digest: &str) {
        self.follow(digest);
        self.due = Some("a watched version was rolled back".into());
    }

    pub fn record(&mut self, digest: &str, turn: Turn, now_unix_ms: i64) -> Option<String> {
        self.record_measured(digest, turn, now_unix_ms, None, false)
    }

    /// A Search rejection is itself the outcome of that search. An ordinary
    /// reply rejection is feedback on a turn that has already been counted.
    pub fn record_measured(
        &mut self,
        digest: &str,
        turn: Turn,
        now_unix_ms: i64,
        work: Option<MeasuredWork>,
        search: bool,
    ) -> Option<String> {
        self.follow(digest);
        for results in [&mut self.results, &mut self.block, &mut self.lifetime] {
            count(results, turn, now_unix_ms);
            if search && turn == Turn::SentBack {
                results.steps_recorded = results.steps_recorded.saturating_add(1);
                results.updated_at_unix_ms = now_unix_ms;
            }
        }
        if !search && turn == Turn::SentBack {
            return None;
        }
        if let Some(work) = work {
            self.work_samples = self.work_samples.saturating_add(1);
            self.committed_work = self.committed_work.saturating_add(work.count);
            if turn == Turn::Finished {
                self.measured_finishes = self.measured_finishes.saturating_add(1);
            }
        }
        self.steps_since_attempt = self.steps_since_attempt.saturating_add(1);
        match turn {
            Turn::Failed | Turn::Refused => {
                self.failures_in_a_row = self.failures_in_a_row.saturating_add(1);
                self.last_failure_unix_ms = now_unix_ms;
            }
            Turn::Finished => {
                self.failures_in_a_row = 0;
                self.last_trial_unix_ms = 0;
            }
            Turn::Review | Turn::SentBack if self.on_trial() => {
                self.last_failure_unix_ms = now_unix_ms;
            }
            Turn::Review | Turn::SentBack => self.failures_in_a_row = 0,
            Turn::Open { .. } => {}
        }
        if turn == Turn::Refused {
            self.due = Some("the host refused an answer".into());
        }
        if self.block.steps_recorded >= BLOCK_STEPS {
            if let Some(measure) = worse(&self.block, &self.block_before) {
                self.due = Some(format!("the last {BLOCK_STEPS} steps had more {measure}"));
            }
            self.block_before = std::mem::take(&mut self.block);
        }
        if self.due.is_none() && self.steps_since_attempt >= REVIEW_STEPS {
            self.due = Some(format!("{REVIEW_STEPS} steps since the last attempt"));
        }
        if self.watch_estimate.is_some() && turn == Turn::Refused {
            return Some("watched step refused".into());
        }
        if self.results.steps_recorded != WATCH_STEPS {
            return None;
        }
        let estimate = self.watch_estimate.take();
        if let Some(predicted) = estimate {
            if self.results.finished_requests == 0 && predicted.advanced != 0 {
                return Some("no finished request during watch".into());
            }
            // Intermediate turns are not completed roots. Count their work
            // only in the settled root total and never use an unmeasured
            // finish in the denominator.
            if self.work_samples < MIN_REPLAY
                || self.measured_finishes != self.results.finished_requests
                || self.work_samples < self.results.finished_requests.saturating_add(self.results.failed_requests)
            {
                return Some("watch ended without enough settled work measurements".into());
            }
            if u128::from(self.committed_work) * u128::from(predicted.advanced) * 100
                > u128::from(predicted.work) * u128::from(self.measured_finishes) * 105
            {
                return Some("work per finished request exceeded replay estimate".into());
            }
        }
        let baseline = estimate.map(ReplayScore::measures);
        worse(&self.results, baseline.as_ref().unwrap_or(&self.previous))
            .map(|measure| format!("more {measure} over {WATCH_STEPS} watched steps"))
    }

    /// On trial: it failed too often to be given work freely.
    pub fn on_trial(&self) -> bool {
        self.failures_in_a_row >= FAILURES_BEFORE_PAUSE
    }

    /// Whether a new request may go to this agent now. One that keeps failing
    /// rests, then gets a single request at a time until one succeeds.
    pub fn takes_requests(&self, now_unix_ms: i64) -> bool {
        !self.on_trial()
            || (now_unix_ms.saturating_sub(self.last_failure_unix_ms) >= PAUSE_MS
                && (self.last_trial_unix_ms <= self.last_failure_unix_ms
                    || now_unix_ms.saturating_sub(self.last_trial_unix_ms) >= TRIAL_MS))
    }

    pub fn attempted(&mut self) {
        self.due = None;
        self.steps_since_attempt = 0;
    }
}

pub fn message_kind_code(kind: AgentMessageKind) -> u16 {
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

/// Inputs shared by the public catalog and the existing hidden variations.
/// The latter use other sizes, handles and depths.
pub fn standard_inputs(hidden: bool) -> Result<Vec<(&'static str, Vec<u8>)>> {
    let n: u32 = if hidden { 3 } else { 0 };
    let mut out = Vec::new();
    for (name, kind, studied, owned, owner, evidence) in [
        (
            "studies_first",
            AgentMessageKind::Request,
            false,
            true,
            false,
            false,
        ),
        (
            "asks_the_owner",
            AgentMessageKind::Request,
            true,
            false,
            true,
            false,
        ),
        (
            "reviews_without_owner",
            AgentMessageKind::Request,
            true,
            false,
            false,
            false,
        ),
        (
            "finishes_with_evidence",
            AgentMessageKind::Request,
            true,
            true,
            false,
            true,
        ),
        (
            "reviews_without_evidence",
            AgentMessageKind::Request,
            true,
            true,
            false,
            false,
        ),
        (
            "replies_with_evidence",
            AgentMessageKind::Reply,
            true,
            true,
            false,
            true,
        ),
        (
            "reviews_empty_reply",
            AgentMessageKind::Reply,
            true,
            true,
            false,
            false,
        ),
        (
            "studies_a_change",
            AgentMessageKind::ComponentChanged,
            true,
            true,
            false,
            false,
        ),
        (
            "ignores_an_event",
            AgentMessageKind::Event,
            true,
            true,
            false,
            false,
        ),
    ] {
        let budget = RunBudget {
            max_context_bytes: 64 * 1024,
            reserved_output_bytes: 4096,
            reserved_tool_bytes: 4096,
            max_output_tokens: 1024,
            max_cost_microunits: 1000 + u64::from(n) * 777,
            max_tool_calls: 8 + n,
            max_transitions: 32 + n,
            deadline_unix_ms: 9_000,
        };
        let mut facts =
            FactsBuilder::new(1_000 + i64::from(n), &budget, budget.max_cost_microunits);
        facts.set_depth(n as u8);
        for extra in 0..n {
            facts.offer_agent(format!("other-{extra}"), false, false, None)?;
        }
        let workstack = facts.offer_workstack("request", 9_000, false, !studied, n)?;
        facts.offer_component("component", owned, !studied)?;
        if owner {
            facts.offer_agent("owner", true, false, None)?;
        }
        if evidence {
            facts.offer_evidence("evidence", true)?;
            facts.set_evidence_required(1);
        }
        let mut message = StepMessage {
            kind_code: message_kind_code(kind),
            depth: n as u8,
            workstack_handle: workstack,
            root_handle: workstack,
            sequence: 1 + u64::from(n),
            budget_cost_microunits: budget.max_cost_microunits,
            budget_tool_calls: budget.max_tool_calls,
            budget_transitions: budget.max_transitions,
            deadline_unix_ms: 9_000,
            ..StepMessage::default()
        };
        if !studied {
            message.flags |= step::MSG_FLAG_NEEDS_STUDY;
        }
        if owned {
            message.flags |= step::MSG_FLAG_OWNED_COMPONENT;
        }
        if evidence {
            message.flags |= step::MSG_FLAG_EVIDENCE_SATISFIED;
        }
        let state = StepState {
            steps_served: if studied { 4 + n } else { 0 },
            ..StepState::default()
        };
        let mut input = Vec::with_capacity(STATE_BYTES + MESSAGE_BYTES + FACTS_BYTES);
        input.extend(state.encode()?);
        input.extend(message.encode()?);
        input.extend(facts.finish().facts.encode()?);
        out.push((name, input));
    }
    Ok(out)
}

/// Materialize the shared public rules only when the owner requests defaults.
/// The catalog supplies complete action expectations, never candidate output.
/// Invalid input forms are outside this valid-input ABI: Gate::seeded_buffers
/// independently requires STATUS_STATE_FORM_UNKNOWN for a broken state.
pub fn public_cases() -> Result<Vec<crate::orchestration::StepCase>> {
    use crate::orchestration::{Coordination, CoordinationStrategy, StepCase};
    use step::{QuestionError, StepAction};

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Catalog {
        schema: String,
        step: String,
        cases: Vec<Case>,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Case {
        name: String,
        input: Option<Input>,
        expected_actions: Vec<Expected>,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Expected {
        kind: AgentActionKind,
        #[serde(default)]
        target: u32,
        #[serde(default)]
        secondary: u32,
        #[serde(default)]
        tertiary: u32,
        #[serde(default)]
        flags: u16,
        #[serde(default)]
        code: u32,
        #[serde(default)]
        budget_share: u64,
        #[serde(default)]
        deadline_unix_ms: i64,
        #[serde(default)]
        evidence_mask: u32,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Input {
        kind: AgentMessageKind,
        #[serde(default)]
        depth: u8,
        #[serde(default)]
        needs_study: bool,
        rows: Vec<Row>,
    }

    #[derive(Deserialize)]
    #[serde(tag = "fact", rename_all = "snake_case", deny_unknown_fields)]
    enum Row {
        Workstack,
        Component { owned: bool },
        Reader { open: u32, failures: u32, age_ms: i64, quote: Option<u64> },
        Group { strategy: CoordinationStrategy, total: u32, asked: u32, received: u32, matching: u32 },
        Vote { class: u32 },
        Error { code: QuestionError, attempt: u32, undispatched: bool, deadline: i64 },
        Operation { plugin: String, method: String, allowed: bool, requested: bool, unknown: bool },
        Workflow,
        Ready { node: String },
        Skill { priority: i32, ordinal: u32 },
        Evidence { satisfied: bool },
        Sequence { length: u32, uses: u32, age: u32, studies: u32, reads: u32 },
    }

    let catalog: Catalog = serde_json::from_str(include_str!("../steps/base/public_cases.json"))?;
    ensure!(catalog.schema == "op-agents-step-public-cases-v1" && catalog.step == "agents/step_base",
        "wrong public step catalog");
    let mut shared: std::collections::BTreeMap<_, _> = standard_inputs(false)?.into_iter().collect();
    let mut reader = crate::agent::builtin_agents().into_iter()
        .find(|(a, _)| a.agent_id == "researcher").context("missing reader role")?.0;
    let budget = RunBudget {
        max_context_bytes: 64 * 1024, reserved_output_bytes: 4096, reserved_tool_bytes: 4096,
        max_output_tokens: 1024, max_cost_microunits: 1000, max_tool_calls: 8,
        max_transitions: 32, deadline_unix_ms: 109_000,
    };
    let mut cases = Vec::with_capacity(catalog.cases.len());
    let mut names = std::collections::BTreeSet::new();
    for case in catalog.cases {
        ensure!(names.insert(case.name.clone()), "duplicate public rule");
        let input = if let Some(input) = case.input {
            let mut facts = FactsBuilder::new(100_000, &budget, budget.max_cost_microunits);
            facts.set_depth(input.depth);
            let mut message = StepMessage {
                kind_code: message_kind_code(input.kind), depth: input.depth, sequence: 1,
                budget_cost_microunits: budget.max_cost_microunits, budget_tool_calls: budget.max_tool_calls,
                budget_transitions: budget.max_transitions, deadline_unix_ms: budget.deadline_unix_ms,
                ..StepMessage::default()
            };
            if input.needs_study { message.flags |= step::MSG_FLAG_NEEDS_STUDY; }
            let mut evidence = 0u32;
            let mut mask = 0u64;
            for (index, row) in input.rows.into_iter().enumerate() {
                match row {
                    Row::Workstack => {
                        let handle = facts.offer_workstack("request", budget.deadline_unix_ms, false, input.needs_study, 1)?;
                        message.workstack_handle = handle;
                        message.root_handle = handle;
                    }
                    Row::Component { owned } => {
                        facts.offer_component("component", owned, input.needs_study)?;
                        if owned { message.flags |= step::MSG_FLAG_OWNED_COMPONENT; }
                    }
                    Row::Reader { open, failures, age_ms, quote } => {
                        reader.agent_id = format!("reader-{index}");
                        reader.open_request_count = open;
                        let progress = StepProgress {
                            failures_in_a_row: failures, last_failure_unix_ms: 100_000 - age_ms,
                            ..StepProgress::default()
                        };
                        facts.offer_agent_status(&reader, &progress, quote)?;
                    }
                    Row::Group { strategy, total, asked, received, matching } => {
                        let group = Coordination { strategy, agents: (1..=total).map(|i| format!("reader-{i}")).collect() };
                        facts.offer_coordination(&group, asked, received, matching)?;
                    }
                    Row::Vote { class } => { facts.offer_vote(&format!("reply-{index}"), class)?; }
                    Row::Error { code, attempt, undispatched, deadline } => {
                        facts.offer_question_error("question", code, attempt, undispatched, deadline)?;
                    }
                    Row::Operation { plugin, method, allowed, requested, unknown } => {
                        facts.offer_operation(plugin, method, "", "", allowed, requested, unknown)?;
                    }
                    Row::Workflow => { facts.offer_workflow("workflow")?; }
                    Row::Ready { node } => { facts.offer_ready_node("run", node)?; }
                    Row::Skill { priority, ordinal } => {
                        facts.offer_skill(format!("skill-{ordinal}"), priority, ordinal)?;
                    }
                    Row::Evidence { satisfied } => {
                        facts.offer_evidence(format!("evidence-{index}"), satisfied)?;
                        if satisfied { mask |= 1 << evidence; }
                        evidence += 1;
                    }
                    Row::Sequence { length, uses, age, studies, reads } => {
                        facts.observe_component("component", uses, studies);
                        facts.offer_sequence(length, uses, age, studies, reads)?;
                    }
                }
            }
            facts.set_evidence_required(mask);
            if evidence != 0 && mask.count_ones() == evidence {
                message.flags |= step::MSG_FLAG_EVIDENCE_SATISFIED;
            }
            let mut bytes = Vec::with_capacity(STATE_BYTES + MESSAGE_BYTES + FACTS_BYTES);
            bytes.extend(StepState::default().encode()?);
            bytes.extend(message.encode()?);
            bytes.extend(facts.finish().facts.encode()?);
            bytes
        } else {
            shared.remove(case.name.as_str()).context("missing shared public input")?
        };
        let expected = case.expected_actions.into_iter().map(|item| StepAction {
            kind: item.kind, flags: item.flags, code: item.code,
            target: item.target, secondary: item.secondary, tertiary: item.tertiary,
            budget_share: item.budget_share, deadline_unix_ms: item.deadline_unix_ms,
            evidence_mask: item.evidence_mask, ..StepAction::default()
        }).collect::<Vec<_>>();
        cases.push(StepCase {
            name: case.name, input_hex: pack(&input), output_hex: pack(&step::encode_actions(&expected)?),
        });
    }
    ensure!(shared.is_empty(), "a shared rule has no public expectation");
    Ok(cases)
}

/// The machine code in a model's answer, in the canonical source form: the
/// last fenced block, or the whole answer when it has no fence.
pub fn candidate_source(answer: &str) -> Option<String> {
    let block = match answer.rsplit("```").nth(1) {
        Some(block) => block.split_once('\n').map_or(block, |(_, body)| body),
        None => answer,
    };
    let digits: String = block.split_whitespace().collect();
    let bytes = unhex(&digits.to_ascii_lowercase()).ok()?;
    if bytes.is_empty() || bytes.len() > step::MAX_STEP_SOURCE_BYTES {
        return None;
    }
    let lines: Vec<String> = bytes
        .chunks(16)
        .map(|line| {
            line.iter()
                .map(|b| format!("{b:02x}"))
                .collect::<Vec<_>>()
                .join(" ")
        })
        .collect();
    Some(lines.join("\n") + "\n")
}

/// True when an error says the step itself misbehaved. A missing tool or a
/// full disk is not the step's fault and must not undo a good version.
pub fn is_step_fault(error: &str) -> bool {
    [
        "guest step timed out",
        "guest step failed or timed out",
        "guest step failed or returned an oversized receipt",
        "guest step output has the wrong length",
        "step source digest differs",
        "step record source differs from its digest",
        "step record lacks its source",
        "step digest has no passed gate record",
        "admitted step digest",
        "step bytes differ",
        "step source bytes",
        "guest step returned",
        "step reported",
        "step returned",
    ]
    .iter()
    .any(|sign| error.contains(sign))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn results(steps: u64, reviews: u64) -> MeasuredResults {
        MeasuredResults {
            steps_recorded: steps,
            reviews_asked: reviews,
            ..Default::default()
        }
    }

    #[test]
    fn an_agent_that_keeps_failing_gets_one_trial_at_a_time() {
        let mut progress = StepProgress::default();
        for at in 1..=5 {
            assert!(progress.takes_requests(at));
            progress.record("d", Turn::Failed, at);
        }
        assert!(!progress.takes_requests(6));
        let later = 5 + PAUSE_MS;
        assert!(progress.takes_requests(later));
        progress.last_trial_unix_ms = later;
        assert!(!progress.takes_requests(later + PAUSE_MS));
        progress.record("d", Turn::Finished, later + 1);
        assert!(progress.takes_requests(later + 2));
    }

    #[test]
    fn packed_buffers_round_trip_and_fit_a_record() {
        for (_, input) in standard_inputs(true).unwrap() {
            let packed = pack(&input);
            assert!(packed.len() < 4096, "{}", packed.len());
            assert_eq!(unpack(&packed, input.len()).unwrap(), input);
        }
        assert_eq!(unpack(&pack(&[0; 9]), 9).unwrap(), [0; 9]);
        assert_eq!(unpack("00ff", 2).unwrap(), [0, 255]);
        assert!(unpack("z4;3:ffff", 4).is_err());
    }

    #[test]
    fn a_candidate_must_be_better_and_never_worse() {
        let now = ReplayScore {
            steps: 10,
            reviews: 4,
            advanced: 6,
            work: 20,
            ..Default::default()
        };
        assert!(compare(&now, &now).is_err(), "equal is not better");
        let better = ReplayScore {
            reviews: 3,
            advanced: 7,
            ..now
        };
        assert!(compare(&better, &now).is_ok());
        assert!(compare(
            &ReplayScore {
                refused: 1,
                ..better
            },
            &now
        )
        .is_err());
        assert!(compare(&ReplayScore { idle: 1, ..better }, &now).is_err());
        assert!(compare(&ReplayScore::default(), &ReplayScore::default()).is_err());
        let stuck = ReplayScore { advanced: 0, ..now };
        assert!(compare(&stuck, &stuck).is_err());
        assert!(compare(&now, &stuck).is_ok());
    }

    #[test]
    fn a_worse_version_goes_back_after_its_watch() {
        let mut progress = StepProgress::default();
        for _ in 0..40 {
            assert_eq!(progress.record("old", Turn::Finished, 1), None);
        }
        for step in 1..=WATCH_STEPS {
            let turn = if step % 5 == 0 {
                Turn::Review
            } else {
                Turn::Finished
            };
            let back = progress.record("new", turn, 1);
            assert_eq!(back.is_some(), step == WATCH_STEPS, "step {step}");
        }
    }

    #[test]
    fn an_attempt_is_due_after_a_refusal_a_decline_or_500_steps() {
        let mut progress = StepProgress::default();
        progress.record("a", Turn::Refused, 1);
        assert!(progress.due.is_some());
        progress.attempted();
        for step in 0..REVIEW_STEPS {
            assert!(progress.due.is_none(), "step {step}");
            progress.record("a", Turn::Finished, 1);
        }
        assert!(progress.due.is_some());
        assert_eq!(
            worse(&results(100, 8), &results(100, 4)),
            Some("reviews asked")
        );
        assert_eq!(worse(&results(100, 4), &results(100, 4)), None);
        assert_eq!(
            worse(&results(100, 1), &results(100, 0)),
            Some("reviews asked")
        );
    }

    #[test]
    fn source_comes_out_of_a_model_answer_in_canonical_form() {
        let answer = "Shorter loop:\n```hex\nB8 02 00 00 00\nc3\n```\nDone.";
        assert_eq!(
            candidate_source(answer).as_deref(),
            Some("b8 02 00 00 00 c3\n")
        );
        assert_eq!(candidate_source("I cannot do that."), None);
    }
}
