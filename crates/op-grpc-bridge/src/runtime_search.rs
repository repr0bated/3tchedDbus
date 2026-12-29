//! `cognitive.search`: one question, asked where the search step chooses.
//!
//! The host turns the question into numbers, one row per source the caller may
//! read. The Zerolang step (`op-agents/steps/search/intent.md`) chooses among
//! them; the host never chooses instead. Everything is read inside the one
//! admitted call, with the asking caller's own rights.

use std::time::{Duration, Instant};

use anyhow::anyhow;
use op_agents::step::{
    self, FACT_FLAG_ALLOWED, FACT_FLAG_READ_ONLY, FACT_FLAG_REQUESTED, FACT_OPERATION, FactEntry,
    MSG_FLAG_EVIDENCE_SATISFIED, STEP_FORM_VERSION, StepFacts, StepMessage, StepState,
};
use op_cognitive::{
    corpus_search::{Corpus, CorpusHit, CorpusSearch},
    voyage::VoyageClient,
};
use op_plugins::state_plugins::cognitive::{
    SearchEvidence, SearchHit, SearchInput, SearchLink, SearchOffer as Offer, SearchOutput,
    SearchReading, SearchSource, SearchSourceState, SearchStepAction, SearchedSource,
};
use tokio::sync::OnceCell;

use crate::{
    runtime::{BackendContext, RuntimeError},
    runtime_agents::search::Session,
    runtime_step::{self, StepInputs, StepLauncher},
};

const MAX_SOURCES: usize = 3;
const SOURCE_TIMEOUT: Duration = Duration::from_secs(3);
const STEP_TIMEOUT_MS: u64 = 1_000;
const DEFAULT_LIMIT: u8 = 10;
/// The model of every collection that is not a corpus of its own model.
const QUESTION_MODEL: &str = "voyage-4-large";
const REQUEST: u16 = 1;
const JOIN: u16 = 2;
const ACTION_CALL: u16 = 5;
const ACTION_REVIEW: u16 = 12;
const ACTION_FINISH: u16 = 13;

/// What each source holds. A question is compared with these.
fn description(source: SearchSource) -> &'static str {
    match source {
        SearchSource::Compliance => {
            "Security and privacy standards, regulations and controls: NIST SP 800-53, ISO 27001, \
             SOC 2, PCI DSS, HIPAA, GDPR, FedRAMP, CMMC, OWASP, SLSA, OSCAL catalogs, control \
             requirements, audits, assessments and mappings between frameworks."
        }
        SearchSource::Code => {
            "Program source code: Rust, TypeScript, Go and Python functions, structs, traits, \
             modules and scripts of our own repositories and of the libraries they use. How \
             something is implemented and where it is defined."
        }
        SearchSource::Knowledge => {
            "Documentation, design notes, specifications, runbooks, README files and operating \
             instructions of our repositories and of the software they use. How something is \
             meant to work and how to set it up."
        }
        SearchSource::Conversations => {
            "What was said and decided in earlier conversations with the owner and between \
             agents: decisions, preferences, problems reported, what was agreed, what was put on \
             hold, and why."
        }
        SearchSource::Plugins => {
            "Plugins and their callable methods, fields, arguments and capabilities in the sealed \
             plugin catalog: which plugin or method does something and what it takes."
        }
    }
}

pub(crate) const SOURCES: [SearchSource; 5] = [
    SearchSource::Compliance,
    SearchSource::Code,
    SearchSource::Knowledge,
    SearchSource::Conversations,
    SearchSource::Plugins,
];

/// The sealed method whose right covers reading the source.
pub(crate) fn authority(source: SearchSource) -> &'static str {
    match source {
        SearchSource::Conversations => "memory_semantic_query",
        SearchSource::Plugins => "search_blob_vectors",
        SearchSource::Code | SearchSource::Compliance | SearchSource::Knowledge => "code_search",
    }
}

fn corpus(source: SearchSource) -> Option<Corpus> {
    match source {
        SearchSource::Compliance => Some(Corpus::Compliance),
        SearchSource::Code => Some(Corpus::Coding),
        SearchSource::Knowledge => Some(Corpus::Knowledge),
        SearchSource::Conversations | SearchSource::Plugins => None,
    }
}

/// Reads the two sources that the cognitive runtime itself holds.
pub(crate) trait NativeSources: Sync {
    fn validate(&self, ctx: &BackendContext<'_>) -> impl Future<Output = Result<(), RuntimeError>> + Send;
    fn read(
        &self,
        source: SearchSource,
        query: &str,
        vector: Option<Vec<f32>>,
        limit: u8,
    ) -> impl Future<Output = anyhow::Result<Vec<SearchHit>>> + Send;
}

/// The question names something that only this source knows.
fn names_source(source: SearchSource, query: &str, plugin_ids: &[String]) -> bool {
    let mut words = query
        .split(|c: char| c.is_whitespace() || matches!(c, ',' | '?' | '"' | '\'' | '`' | '(' | ')'))
        .map(|word| word.trim_end_matches(['.', ':', ';', '!']))
        .filter(|word| !word.is_empty());
    match source {
        SearchSource::Compliance => words.any(is_control_id),
        SearchSource::Code => words.any(|word| {
            word.contains("::")
                || [".rs", ".ts", ".svelte", ".go", ".py", ".sh", ".mjs"]
                    .iter()
                    .any(|end| word.len() > end.len() && word.ends_with(end))
        }),
        // A bare word such as "memory" is a plugin and also plain English.
        SearchSource::Plugins => words.any(|word| {
            let (plugin, method) = word.split_once('.').unwrap_or((word, ""));
            plugin_ids.iter().any(|id| id == plugin)
                && (plugin.contains('_') || (!method.is_empty() && !method.contains('.')))
        }),
        SearchSource::Knowledge | SearchSource::Conversations => false,
    }
}

/// `AC-2` or `IA-5(1)`; the parenthesis is already split off.
fn is_control_id(word: &str) -> bool {
    word.split_once('-').is_some_and(|(family, number)| {
        family.len() == 2
            && family.bytes().all(|b| b.is_ascii_uppercase())
            && (1..=2).contains(&number.len())
            && number.bytes().all(|b| b.is_ascii_digit())
    })
}

fn fit(question: &[f32], source: &[f32]) -> i64 {
    let dot = |a: &[f32], b: &[f32]| -> f64 {
        a.iter()
            .zip(b)
            .map(|(a, b)| f64::from(*a) * f64::from(*b))
            .sum()
    };
    let length = (dot(question, question) * dot(source, source)).sqrt();
    if length == 0.0 {
        return 0;
    }
    ((dot(question, source) / length).clamp(0.0, 1.0) * 1_000_000.0) as i64
}

async fn source_vectors() -> Result<&'static Vec<Vec<f32>>, RuntimeError> {
    static VECTORS: OnceCell<Vec<Vec<f32>>> = OnceCell::const_new();
    VECTORS
        .get_or_try_init(|| async {
            VoyageClient::for_model(QUESTION_MODEL)?
                .embed_documents(&SOURCES.map(description))
                .await
        })
        .await
        .map_err(RuntimeError::before_effect)
}

pub(crate) type TrackRecord = [(i64, u64); SOURCES.len()];

fn facts(offers: &[Offer], track: &TrackRecord) -> StepFacts {
    StepFacts {
        entries: offers
            .iter()
            .zip(1u32..)
            .map(|(offer, id)| FactEntry {
                kind: FACT_OPERATION,
                flags: FACT_FLAG_ALLOWED
                    | FACT_FLAG_READ_ONLY
                    | if offer.asked { FACT_FLAG_REQUESTED } else { 0 },
                id,
                value1: offer.fit,
                value2: i64::from(offer.exact),
                // Success minus returns/failures (per mille) and mean latency.
                value3: track[offer.source as usize].0,
                count: u32::from(offer.asked),
                depth: offer.source as u32,
                reference: track[offer.source as usize].1,
            })
            .collect(),
        ..StepFacts::default()
    }
}

/// What the step answered: the sources to ask, or none when it is done.
pub(crate) async fn choose(
    ctx: &BackendContext<'_>,
    offers: &[Offer],
    found: bool,
    digest: &str,
    track: Option<&TrackRecord>,
) -> Result<(Vec<SearchSource>, StepInputs), RuntimeError> {
    let refused = |error: String| RuntimeError::before_effect(anyhow!("search step: {error}"));
    if offers.is_empty() || offers.len() > SOURCES.len() || offers.iter().enumerate().any(|(i, o)| {
        !(0..=1_000_000).contains(&o.fit) || offers[..i].iter().any(|old| old.source == o.source)
    }) {
        return Err(refused("invalid numerical source set".into()));
    }
    let admitted = runtime_step::load_admitted_step(ctx.runtime, digest)?;
    let first = offers.iter().all(|offer| !offer.asked);
    let message = StepMessage {
        form_version: STEP_FORM_VERSION,
        kind_code: if first { REQUEST } else { JOIN },
        flags: if found {
            MSG_FLAG_EVIDENCE_SATISFIED
        } else {
            0
        },
        ..StepMessage::default()
    };
    let facts = facts(offers, track.unwrap_or(&[(0, 0); SOURCES.len()]));
    let inputs = StepInputs {
        state: StepState::default()
            .encode()
            .map_err(|error| refused(error.to_string()))?,
        message: message
            .encode()
            .map_err(|error| refused(error.to_string()))?,
        facts: facts
            .encode()
            .map_err(|error| refused(error.to_string()))?,
    };
    let (status, output) = StepLauncher::default()
        .run(&admitted.bytes, &inputs, Some(STEP_TIMEOUT_MS))
        .await?;
    // Only the candidate's own answer can end its watch, not a transient
    // launcher or storage failure. Never retry under an unconfirmed pin.
    let rejected = || {
        if track.is_some() && let Err(error) = crate::runtime_agents::search::reject_candidate(ctx, digest) {
            return error;
        }
        RuntimeError::review("search step did not return an admitted choice")
    };
    if status != step::STATUS_DONE {
        return Err(rejected());
    }
    let (_, actions) = StepInputs::decode_outputs(&output).map_err(|_| rejected())?;
    let actions = step::decode_actions(&actions).map_err(|_| rejected())?;
    let selected = replay_choices(&actions, &facts).map_err(|_| rejected())?;
    Ok((selected.into_iter().map(|index| offers[index].source).collect(), inputs))
}

pub(crate) fn replay_choices(actions: &[step::StepAction], facts: &StepFacts) -> Result<Vec<usize>, String> {
    let mut picked = Vec::new();
    for action in actions {
        match action.kind.code() {
            ACTION_FINISH | ACTION_REVIEW => break,
            ACTION_CALL => {
                let index = (action.target as usize)
                    .checked_sub(1)
                    .filter(|index| facts.entries.get(*index).is_some_and(|fact| {
                        fact.kind == FACT_OPERATION && fact.id == action.target
                            && fact.flags & (FACT_FLAG_REQUESTED | FACT_FLAG_ALLOWED | FACT_FLAG_READ_ONLY)
                                == (FACT_FLAG_ALLOWED | FACT_FLAG_READ_ONLY)
                    }))
                    .filter(|index| !picked.contains(index))
                    .ok_or("named a source it was not offered")?;
                picked.push(index);
            }
            other => return Err(format!("answered with action {other}")),
        }
    }
    if picked.len() > MAX_SOURCES {
        return Err("named too many sources".into());
    }
    Ok(picked)
}

fn corpus_hit(source: SearchSource, hit: CorpusHit) -> SearchHit {
    SearchHit {
        source,
        place: hit.place,
        text: hit.text,
        score: hit.score,
        links: hit
            .links
            .into_iter()
            .map(|link| SearchLink {
                relation: link.relation,
                target: link.target,
            })
            .collect(),
        evidence: hit.evidence.map(|evidence| SearchEvidence {
            source_uri: evidence.source_uri,
            source_sha256: evidence.source_sha256,
            framework: evidence.framework,
            control_id: evidence.control_id,
        }),
    }
}

/// All three general Voyage-4 sources use this question vector. A source
/// in a different family never receives it, even at matching dimensions.
async fn question_vector<'a>(vector: &'a OnceCell<Vec<f32>>, query: &str) -> anyhow::Result<&'a Vec<f32>> {
    vector.get_or_try_init(|| async {
        VoyageClient::for_model(QUESTION_MODEL)?.embed(query, Some("query")).await
    }).await
}

/// Scores of different models say nothing about each other, so the best hit of
/// each source comes first, then the second ones. Sources keep the step's order.
fn merge(answers: Vec<Vec<SearchHit>>, limit: usize) -> Vec<SearchHit> {
    let mut answers: Vec<_> = answers.into_iter().map(Vec::into_iter).collect();
    let mut merged = Vec::new();
    loop {
        let before = merged.len();
        merged.extend(answers.iter_mut().filter_map(Iterator::next));
        if merged.len() == before || merged.len() >= limit {
            merged.truncate(limit);
            return merged;
        }
    }
}

pub(crate) struct Request<'a> {
    pub session: &'a Session,
    pub readable: Vec<SearchSource>,
    pub plugin_ids: Vec<String>,
    pub personal: bool,
    pub repeated: Option<String>,
    pub probe: bool,
}

/// Selection crosses the builder mount. Every retrieval stays in the admitted
/// caller operation and uses its original, revalidated partition and grants.
pub(crate) async fn search(
    ctx: &BackendContext<'_>,
    input: &SearchInput,
    request: Request<'_>,
    native: &impl NativeSources,
) -> Result<(SearchOutput, Option<SearchSource>), RuntimeError> {
    let started = Instant::now();
    let Request { session, readable, plugin_ids, personal, repeated, probe } = request;
    let query = input.query.trim();
    if query.is_empty() || query.len() > 4_000 {
        return Err(RuntimeError::before_effect(anyhow!(
            "search needs a question of 1 to 4000 bytes"
        )));
    }
    let limit = input.limit.unwrap_or(DEFAULT_LIMIT);
    if !(1..=25).contains(&limit) {
        return Err(RuntimeError::before_effect(anyhow!(
            "search limit must be between 1 and 25"
        )));
    }
    if let Some(source) = input.source
        && !readable.contains(&source)
    {
        return Err(RuntimeError::denied("this source is not readable here"));
    }
    // What the session is on helps to find the source, not the passage.
    let in_context = match input.context.as_deref().map(str::trim) {
        Some(context) if !context.is_empty() => format!("{query}\n\nWorking on: {context}"),
        _ => query.to_owned(),
    };
    if in_context.len() > 8_000 {
        return Err(RuntimeError::before_effect(anyhow!(
            "search context is too long"
        )));
    }

    if readable.is_empty() {
        return Err(RuntimeError::denied("no search source is readable here"));
    }
    let corpora = OnceCell::new();
    let general = OnceCell::new();
    let ask = async |source: SearchSource| -> (SearchReading, Vec<SearchHit>) {
        let start = Instant::now();
        let read = async {
            match corpus(source) {
                Some(corpus) => {
                    let corpora = corpora.get_or_try_init(|| async { CorpusSearch::from_env() }).await?;
                    let hits = if corpus.model() == QUESTION_MODEL {
                        let vector = question_vector(&general, query).await?;
                        corpora.search_vector(corpus, vector.clone(), u64::from(limit)).await?
                    } else {
                        corpora.search(corpus, query, u64::from(limit)).await?
                    };
                    Ok(hits.into_iter().map(|hit| corpus_hit(source, hit)).collect())
                }
                None => {
                    let vector = if personal { None } else {
                        Some(question_vector(&general, query).await?.clone())
                    };
                    native.read(source, query, vector, limit).await
                }
            }
        };
        let timeout = crate::chat_stream::planned_search_wait(ctx.caller.parent_operation_id())
            .map_or(SOURCE_TIMEOUT, |left| left.min(SOURCE_TIMEOUT));
        let (state, hits) = match tokio::time::timeout(timeout, read).await {
            Err(_) => (SearchSourceState::TooSlow, Vec::new()),
            Ok(Err(_)) => (SearchSourceState::Failed, Vec::new()),
            Ok(Ok(hits)) if hits.is_empty() => (SearchSourceState::Empty, hits),
            Ok(Ok(hits)) => (SearchSourceState::Answered, hits),
        };
        (SearchReading { source, state, elapsed_ms: start.elapsed().as_millis() as u64 }, hits)
    };

    let search_id = ctx.operation_id.to_string();
    if probe {
        let source = input.source.ok_or_else(|| RuntimeError::denied("observation needs one source"))?;
        native.validate(ctx).await?;
        let (reading, _) = ask(source).await;
        native.validate(ctx).await?;
        session.call(ctx, SearchStepAction::Probe { reading }).await?;
        return Ok((SearchOutput { search_id, hits: Vec::new(), looked_in: Vec::new() }, None));
    }
    let mut offers = if let Some(source) = input.source {
        vec![Offer { source, fit: 1_000_000, exact: true, asked: false }]
    } else if personal {
        readable.iter().map(|&source| Offer {
            source, fit: 0, exact: names_source(source, query, &plugin_ids), asked: false,
        }).collect()
    } else {
        let routing = OnceCell::new();
        let vector = if in_context == query { &general } else { &routing };
        let (question, sources) = tokio::try_join!(
            async { question_vector(vector, &in_context).await.map_err(RuntimeError::before_effect) },
            source_vectors()
        )?;
        SOURCES
            .into_iter()
            .zip(sources)
            .filter(|(source, _)| readable.contains(source))
            .map(|(source, vector)| Offer {
                source,
                fit: fit(question, vector),
                exact: names_source(source, query, &plugin_ids),
                asked: false,
            })
            .collect()
    };
    let mut readings = Vec::new();
    let mut answers = Vec::new();
    loop {
        native.validate(ctx).await?;
        let found = answers.iter().any(|hits: &Vec<_>| !hits.is_empty());
        let reply = session.call(ctx, SearchStepAction::Choose { offers: offers.clone(), found }).await?;
        native.validate(ctx).await?;
        if reply.choices.is_empty() {
            if input.source.is_some() && readings.is_empty() {
                return Err(RuntimeError::review("search step did not choose the named source"));
            }
            break;
        }
        if readings.len() + reply.choices.len() > MAX_SOURCES {
            return Err(RuntimeError::review("search exceeded its source budget"));
        }
        for source in &reply.choices {
            let offer = offers.iter_mut().find(|offer| offer.source == *source && !offer.asked)
                .ok_or_else(|| RuntimeError::denied("unoffered source in search response"))?;
            offer.asked = true;
        }
        let batch = futures::future::join_all(reply.choices.into_iter().map(&ask)).await;
        for (reading, hits) in batch {
            readings.push(reading);
            answers.push(hits);
        }
        if input.source.is_some() || readings.len() == MAX_SOURCES || readings.len() == offers.len() {
            break;
        }
    }
    native.validate(ctx).await?;
    let hits = merge(answers, usize::from(limit));
    let looked_in = readings.iter().map(|r| SearchedSource { source: r.source, state: r.state }).collect();
    let observe = if personal {
        None
    } else {
        session.call(ctx, SearchStepAction::Complete {
            hits: hits.iter().map(|hit| hit.source).collect(),
            readings, elapsed_ms: started.elapsed().as_millis() as u64, repeated,
        }).await?.probe
    };
    native.validate(ctx).await?;
    Ok((SearchOutput { search_id, hits, looked_in }, observe))
}

#[cfg(test)]
#[path = "runtime_search_tests.rs"]
mod tests;
