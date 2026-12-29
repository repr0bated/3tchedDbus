//! Numeric lead-choice ABI. A handle is one-based and local to one table.
//! No ID, description, permission, byte of a request or credential crosses it.
use super::{RunBudget, TieBreakPolicy, UtilityPolicy};
use crate::{improvement, judgment};
use anyhow::{Context, Result, ensure};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const FACTS: usize = 256;
pub const CANDIDATES: usize = 4096;
pub const ANSWER: usize = 64;
const ROW: usize = 64;
const NORMALIZED: usize = 256;
const SCALE: u32 = 1_000_000;

#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LeadChoiceRecording {
    pub judgments: Vec<FitEvidence>,
    pub policy_digest: Option<String>,
    /// Row i describes offered[i]; the same recording is used on rollback.
    pub offered: Vec<(String, String)>,
    pub table: Option<String>,
    pub attempts: Vec<ChoiceAttempt>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ChoiceAttempt {
    pub digest: String,
    pub status: Option<u64>,
    pub output: Option<String>,
    pub outcome: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FitEvidence {
    pub model: String,
    pub any_fit: f64,
    pub probabilities: BTreeMap<String, f64>,
    pub coverage: BTreeMap<String, f64>,
    pub usage: Option<judgment::Usage>,
}

impl FitEvidence {
    pub fn from_reply(request: &judgment::SystemOneInput, reply: &judgment::SystemOneOutput) -> Result<Self> {
        use judgment::Answer;
        reply.validate_for(request)?;
        let Some(Answer::Noul { noul }) = reply.answers.get("any_fit") else {
            anyhow::bail!("missing fit assessment")
        };
        let Some(Answer::Choice { probabilities, .. }) = reply.answers.get("candidate") else {
            anyhow::bail!("missing candidate probabilities")
        };
        let mut coverage = BTreeMap::new();
        for (key, answer) in &reply.answers {
            if let (Some(id), Answer::Noul { noul }) = (key.strip_prefix("coverage:"), answer) {
                coverage.insert(id.to_owned(), *noul);
            }
        }
        Ok(Self {
            model: reply.model.clone(), any_fit: *noul, probabilities: probabilities.clone(),
            coverage, usage: reply.usage.clone(),
        })
    }
}

#[derive(Default, Debug, Clone, Copy)]
pub struct Counts {
    pub finished: u8,
    pub failed: u8,
    pub sent_back: u8,
    pub reviews: u8,
    pub overdue: u8,
}

impl Counts {
    fn bytes(self) -> [u8; 5] {
        [self.finished, self.failed, self.sent_back, self.reviews, self.overdue]
    }
}

pub struct Candidate {
    pub probability: f64,
    pub coverage: f64,
    pub last: Counts,
    pub similar: Counts,
    pub open: u32,
    pub oldest_ms: u64,
    pub average_cost: Option<u64>,
    pub estimate: u64,
    pub flags: u32,
}

// Feature codes remain stable across policy revisions. Zero is padding.
const FEATURES: &[&str] = &[
    "choice_probability", "coverage", "finished_requests", "failed_requests",
    "replies_sent_back", "reviews_asked", "open_past_deadline", "open_requests",
    "oldest_wait_ms", "average_cost_microunits", "estimated_cost_microunits",
    "similar_finished_requests", "similar_failed_requests", "similar_replies_sent_back",
    "similar_reviews_asked", "similar_open_past_deadline",
];

impl Candidate {
    pub fn inputs(&self, policy: &UtilityPolicy) -> Result<BTreeMap<String, i64>> {
        ensure!(self.coverage > judgment::YES_ABOVE && self.coverage <= 1.0
            && (0.0..=1.0).contains(&self.probability), "unresolved fit");
        let raw = [
            Some(millionths(self.probability).into()), Some(millionths(self.coverage).into()),
            Some(self.last.finished.into()), Some(self.last.failed.into()),
            Some(self.last.sent_back.into()), Some(self.last.reviews.into()), Some(self.last.overdue.into()),
            Some(self.open.into()), Some(self.oldest_ms), self.average_cost, Some(self.estimate),
            Some(self.similar.finished.into()), Some(self.similar.failed.into()),
            Some(self.similar.sent_back.into()), Some(self.similar.reviews.into()), Some(self.similar.overdue.into()),
        ];
        policy.features.iter().map(|f| {
            let index = feature_index(&f.name)?;
            Ok((f.name.clone(), i64::try_from(raw[index].context("measurement unavailable")?)?))
        }).collect()
    }
}

fn feature_index(name: &str) -> Result<usize> {
    FEATURES.iter().position(|&n| n == name).context("unknown utility feature")
}

fn millionths(probability: f64) -> u32 {
    (probability * f64::from(SCALE)).round() as u32
}

fn put(buf: &mut [u8], at: usize, n: u32) {
    buf[at..at + 4].copy_from_slice(&n.to_le_bytes());
}

fn word(buf: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(buf[at..at + 4].try_into().expect("fixed ABI word"))
}

pub struct Table(pub [u8; FACTS + CANDIDATES]);

impl Table {
    /// The two-stage fit policy shortlists at most three. Keep their 64-byte raw
    /// rows intact; the unused tail holds each row's 16 normalized features.
    /// The leaf accumulates 16 weighted products, then performs an exact
    /// 20-bit restoring division by the sum of owner-approved weights.
    pub fn new(policy: &UtilityPolicy, rows: &[Candidate], budget: &RunBudget, now: i64) -> Result<Self> {
        policy.validate()?;
        budget.validate(now)?;
        ensure!((2..=3).contains(&rows.len()), "invalid lead shortlist");
        let mut table = Self([0; FACTS + CANDIDATES]);
        let (facts, candidates) = table.0.split_at_mut(FACTS);
        put(facts, 0, 1);
        put(facts, 4, u32::try_from(rows.len())?);
        put(facts, 8, u32::try_from(policy.minimum_score)?);
        put(facts, 12, u32::try_from(policy.minimum_margin)?);
        put(facts, 20, u32::from(policy.tie_break == TieBreakPolicy::MeasuredResults));
        facts[24..32].copy_from_slice(&now.to_le_bytes());
        facts[32..40].copy_from_slice(&budget.deadline_unix_ms.to_le_bytes());
        facts[40..48].copy_from_slice(&budget.max_cost_microunits.to_le_bytes());
        let mut weights = 0u32;
        for (i, f) in policy.features.iter().enumerate() {
            weights = weights.checked_add(f.weight).context("weight overflow")?;
            put(facts, 64 + i * 4, f.weight);
            facts[128 + i] = u8::try_from(feature_index(&f.name)? + 1)?;
        }
        put(facts, 16, weights);
        for (i, candidate) in rows.iter().enumerate() {
            ensure!(candidate.estimate > 0 && candidate.estimate <= budget.max_cost_microunits, "cost outside budget");
            let handle = u8::try_from(i + 1)?;
            let row = &mut candidates[i * ROW..(i + 1) * ROW];
            put(row, 0, handle.into());
            put(row, 4, millionths(candidate.probability));
            put(row, 8, millionths(candidate.coverage));
            put(row, 12, candidate.flags);
            row[16..21].copy_from_slice(&candidate.last.bytes());
            row[21..26].copy_from_slice(&candidate.similar.bytes());
            put(row, 28, candidate.open);
            row[32..40].copy_from_slice(&candidate.oldest_ms.to_le_bytes());
            row[40..48].copy_from_slice(&candidate.average_cost.unwrap_or(u64::MAX).to_le_bytes());
            row[48..56].copy_from_slice(&candidate.estimate.to_le_bytes());
            row[56..59].copy_from_slice(&[handle, candidate.last.failed, candidate.last.finished]);
            let (_, normalized) = policy.score(&candidate.inputs(policy)?)?;
            for (j, f) in policy.features.iter().enumerate() {
                put(candidates, NORMALIZED + i * ROW + j * 4, u32::try_from(normalized[&f.name])?);
            }
        }
        Ok(table)
    }

    pub fn unpack(packed: &str) -> Result<Self> {
        let bytes = improvement::unpack(packed, FACTS + CANDIDATES)?;
        Ok(Self(bytes.try_into().map_err(|_| anyhow::anyhow!("bad choice table length"))?))
    }

    pub fn row(&self, index: usize) -> &[u8] {
        &self.0[FACTS + index * ROW..FACTS + (index + 1) * ROW]
    }

    pub fn quote(&self, index: usize) -> u64 {
        u64::from_le_bytes(self.row(index)[48..56].try_into().expect("fixed cost field"))
    }

    /// Check the response against hard limits, not against an ID selected by
    /// Rust. New gated versions may rank differently within those limits.
    pub fn admit(&self, status: u64, out: &[u8], base: bool) -> Result<Option<usize>> {
        let count = word(&self.0, 4) as usize;
        let weights = u64::from(word(&self.0, 16));
        ensure!(word(&self.0, 0) == 1 && (2..=3).contains(&count) && (1..=1_000_000).contains(&weights), "bad choice form");
        ensure!(out.len() == ANSWER && out[16..].iter().all(|&b| b == 0), "bad output form");
        let handle = word(out, 0) as usize;
        let reason = word(out, 4);
        if status == 1 {
            ensure!(handle == 0 && matches!(reason, 3 | 4) && out[8..].iter().all(|&b| b == 0), "invalid refusal");
            return Ok(None);
        }
        ensure!(status == 0 && (1..=count).contains(&handle), "unoffered handle");
        let selected = handle - 1;
        let mut scores = [0; 3];
        let mut best = 0;
        let mut next = 0;
        for (i, score) in scores.iter_mut().take(count).enumerate() {
            ensure!(word(self.row(i), 0) as usize == i + 1, "invalid table handle");
            let mut total = 0u64;
            for j in 0..16 {
                let n = word(&self.0, FACTS + NORMALIZED + i * ROW + j * 4);
                let weight = word(&self.0, 64 + j * 4);
                ensure!(n <= SCALE && weight <= SCALE, "invalid feature");
                total = total.checked_add(u64::from(n) * u64::from(weight)).context("utility overflow")?;
            }
            *score = u32::try_from(total / weights)?;
            next = next.max(best.min(*score));
            best = best.max(*score);
        }
        let score = scores[selected];
        let floor = word(&self.0, 8);
        let margin = word(&self.0, 12);
        let near = next >= floor && best - next <= margin;
        ensure!(score >= floor && word(out, 8) == score && word(out, 12) == best - next, "invalid score or distance");
        if near {
            ensure!(reason == 2 && word(&self.0, 20) == 1 && best - score <= margin, "tie requires review");
            if base {
                let measure = |i| (self.row(i)[16], std::cmp::Reverse(self.row(i)[17]));
                ensure!((0..count).all(|i| i == selected || scores[i] < floor || best - scores[i] > margin || measure(selected) > measure(i)), "unresolved measured tie");
            }
        } else {
            ensure!(reason == 1 && (!base || score == best), "invalid weighted answer");
        }
        Ok(Some(selected))
    }
}
