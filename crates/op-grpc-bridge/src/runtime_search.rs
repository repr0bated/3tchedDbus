//! `cognitive.search`: one question, asked where the search step chooses.
//!
//! The host turns the question into numbers, one row per source the caller may
//! read. The Zerolang step (`op-agents/steps/search/intent.md`) chooses among
//! them; the host never chooses instead. Everything is read inside the one
//! admitted call, with the asking caller's own rights.

use std::time::Duration;

use anyhow::{Context, anyhow};
use op_agents::step::{
    self, FACT_FLAG_ALLOWED, FACT_FLAG_READ_ONLY, FACT_FLAG_REQUESTED, FACT_OPERATION, FactEntry,
    MSG_FLAG_EVIDENCE_SATISFIED, STEP_FORM_VERSION, StepFacts, StepMessage, StepState,
};
use op_cognitive::{
    corpus_search::{Corpus, CorpusHit, CorpusSearch},
    voyage::VoyageClient,
};
use op_plugins::state_plugins::cognitive::{
    SearchEvidence, SearchHit, SearchInput, SearchLink, SearchOutput, SearchSource,
    SearchSourceState, SearchedSource,
};
use serde_json::Value;
use tokio::sync::OnceCell;

use crate::{
    runtime::RuntimeError,
    runtime_step::{SEARCH_STEP_DIGEST, SEARCH_STEP_HEX, StepInputs, StepLauncher},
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
    fn read(
        &self,
        source: SearchSource,
        query: &str,
        limit: u8,
    ) -> impl Future<Output = anyhow::Result<Value>> + Send;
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

struct Offer {
    source: SearchSource,
    fit: i64,
    exact: bool,
    asked: bool,
}

fn facts(offers: &[Offer]) -> StepFacts {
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
                value3: 0,
                count: u32::from(offer.asked),
                depth: 0,
                reference: 0,
            })
            .collect(),
        ..StepFacts::default()
    }
}

/// What the step answered: the sources to ask, or none when it is done.
async fn choose(offers: &[Offer], found: bool) -> Result<Vec<usize>, RuntimeError> {
    let refused = |error: String| RuntimeError::before_effect(anyhow!("search step: {error}"));
    let (bytes, digest) =
        step::step_source_digest(SEARCH_STEP_HEX).map_err(|error| refused(error.to_string()))?;
    if digest != SEARCH_STEP_DIGEST {
        return Err(refused("source differs from its pinned digest".into()));
    }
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
    let inputs = StepInputs {
        state: StepState::default()
            .encode()
            .map_err(|error| refused(error.to_string()))?,
        message: message
            .encode()
            .map_err(|error| refused(error.to_string()))?,
        facts: facts(offers)
            .encode()
            .map_err(|error| refused(error.to_string()))?,
    };
    let (status, output) = StepLauncher::default()
        .run(&bytes, &inputs, Some(STEP_TIMEOUT_MS))
        .await?;
    if status != step::STATUS_DONE {
        return Err(refused(format!("status {status}")));
    }
    let (_, actions) = StepInputs::decode_outputs(&output)?;
    let actions = step::decode_actions(&actions).map_err(|error| refused(error.to_string()))?;
    chosen(&actions, offers).map_err(refused)
}

fn chosen(actions: &[step::StepAction], offers: &[Offer]) -> Result<Vec<usize>, String> {
    let mut picked = Vec::new();
    for action in actions {
        match action.kind.code() {
            ACTION_FINISH | ACTION_REVIEW => return Ok(picked),
            ACTION_CALL => {
                let index = (action.target as usize)
                    .checked_sub(1)
                    .filter(|index| offers.get(*index).is_some_and(|offer| !offer.asked))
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

fn native_hits(source: SearchSource, result: &Value) -> anyhow::Result<Vec<SearchHit>> {
    let rows = result["results"]
        .as_array()
        .context("source returned no result list")?;
    Ok(rows
        .iter()
        .filter_map(|row| {
            let (place, text, links) = match source {
                SearchSource::Plugins => {
                    (row["plugin_id"].as_str()?.to_owned(), &row["text"], vec![])
                }
                _ => {
                    let payload = &row["payload"];
                    let key = payload["entry_key"].as_str()?;
                    (
                        key.to_owned(),
                        &payload["content"],
                        vec![SearchLink {
                            relation: "namespace".into(),
                            target: payload["container_id"].as_str()?.to_owned(),
                        }],
                    )
                }
            };
            Some(SearchHit {
                source,
                place,
                text: text.as_str()?.to_owned(),
                score: row["score"].as_f64()? as f32,
                links,
                evidence: None,
            })
        })
        .collect())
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

/// `readable` are the sources the caller has the right to read.
pub(crate) async fn search(
    search_id: String,
    input: SearchInput,
    readable: Vec<SearchSource>,
    plugin_ids: Vec<String>,
    native: &impl NativeSources,
) -> Result<SearchOutput, RuntimeError> {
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

    let corpora = CorpusSearch::from_env().map_err(RuntimeError::before_effect)?;
    let ask = async |source: SearchSource| -> (SearchedSource, Vec<SearchHit>) {
        let read = async {
            match corpus(source) {
                Some(corpus) => Ok(corpora
                    .search(corpus, query, u64::from(limit))
                    .await?
                    .into_iter()
                    .map(|hit| corpus_hit(source, hit))
                    .collect()),
                None => native_hits(source, &native.read(source, query, limit).await?),
            }
        };
        let (state, hits) = match tokio::time::timeout(SOURCE_TIMEOUT, read).await {
            Err(_) => (SearchSourceState::TooSlow, Vec::new()),
            Ok(Err(error)) => {
                let error: anyhow::Error = error;
                tracing::warn!(
                    ?source,
                    error = format!("{error:#}"),
                    "search source failed"
                );
                (SearchSourceState::Failed, Vec::new())
            }
            Ok(Ok(hits)) if hits.is_empty() => (SearchSourceState::Empty, hits),
            Ok(Ok(hits)) => (SearchSourceState::Answered, hits),
        };
        (SearchedSource { source, state }, hits)
    };

    let mut looked_in = Vec::new();
    let mut answers = Vec::new();
    if let Some(source) = input.source {
        let (searched, hits) = ask(source).await;
        looked_in.push(searched);
        answers.push(hits);
    } else {
        let embedder =
            VoyageClient::for_model(QUESTION_MODEL).map_err(RuntimeError::before_effect)?;
        let (question, sources) = tokio::try_join!(
            async {
                embedder
                    .embed(&in_context, Some("query"))
                    .await
                    .map_err(RuntimeError::before_effect)
            },
            source_vectors()
        )?;
        let mut offers: Vec<Offer> = SOURCES
            .into_iter()
            .zip(sources)
            .filter(|(source, _)| readable.contains(source))
            .map(|(source, vector)| Offer {
                source,
                fit: fit(&question, vector),
                exact: names_source(source, query, &plugin_ids),
                asked: false,
            })
            .collect();
        while looked_in.len() < MAX_SOURCES {
            let found = answers.iter().any(|hits: &Vec<_>| !hits.is_empty());
            let mut picked = choose(&offers, found).await?;
            picked.truncate(MAX_SOURCES - looked_in.len());
            if picked.is_empty() {
                break;
            }
            let asked =
                futures::future::join_all(picked.iter().map(|index| ask(offers[*index].source)))
                    .await;
            for index in picked {
                offers[index].asked = true;
            }
            for (searched, hits) in asked {
                looked_in.push(searched);
                answers.push(hits);
            }
        }
    }
    Ok(SearchOutput {
        search_id,
        hits: merge(answers, usize::from(limit)),
        looked_in,
    })
}

#[cfg(test)]
#[path = "runtime_search_tests.rs"]
mod tests;
