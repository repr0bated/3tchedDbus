//! Search over the corpora the compliance pipeline fills.
//!
//! The pipeline manages sources and writes vectors; it is not asked to search.
//! This module searches Qdrant itself and follows each hit's `chunk_id` into
//! the pipeline's Cozo, which holds the text, the source evidence and the
//! links. Nothing is copied: a chunk that is no longer current is left out.
use crate::voyage::VoyageClient;
use anyhow::{Context, Result, ensure};
use qdrant_client::Qdrant;
use qdrant_client::qdrant::{Condition, Filter, QueryPointsBuilder};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::time::Duration;

const DEFAULT_PIPELINE: &str = "http://127.0.0.1:8787";
const MAX_LOOKUP_BYTES: usize = 4 * 1024 * 1024;
/// A replaced chunk can keep its vector until the next pipeline run.
const OVERFETCH: u64 = 2;
/// The lookup takes at most this many ids.
pub const MAX_HITS: u64 = 25;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Corpus {
    Compliance,
    Coding,
    Knowledge,
}

impl Corpus {
    pub const ALL: [Self; 3] = [Self::Compliance, Self::Coding, Self::Knowledge];

    pub fn name(self) -> &'static str {
        match self {
            Self::Compliance => "compliance",
            Self::Coding => "coding",
            Self::Knowledge => "knowledge",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|corpus| corpus.name() == name)
    }

    pub fn collection(self) -> &'static str {
        match self {
            Self::Compliance => "cc_chunks_compliance",
            Self::Coding => "cc_chunks_coding",
            Self::Knowledge => "cc_chunks_knowledge",
        }
    }

    /// The model the collection's vectors were made with. A question has to be
    /// embedded with the same one.
    pub fn model(self) -> &'static str {
        match self {
            Self::Compliance => "voyage-context-4",
            Self::Coding => "voyage-code-4",
            Self::Knowledge => "voyage-4-large",
        }
    }

    fn lookup_path(self) -> &'static str {
        match self {
            Self::Compliance => "/api/functions/cc-chunk-lookup",
            Self::Coding => "/api/corpora/coding/functions/cc-chunk-lookup",
            Self::Knowledge => "/api/corpora/knowledge/functions/cc-chunk-lookup",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorpusLink {
    pub relation: String,
    pub target: String,
}

/// Where a passage comes from. A value the source does not have is absent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorpusEvidence {
    pub source_uri: String,
    pub source_sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub framework: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub control_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CorpusHit {
    pub source: &'static str,
    /// The chunk's key in the pipeline's Cozo.
    pub place: String,
    pub heading: Option<String>,
    pub text: String,
    pub score: f32,
    pub links: Vec<CorpusLink>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence: Option<CorpusEvidence>,
}

#[derive(Deserialize)]
struct Lookup {
    matches: Vec<LookupMatch>,
}

#[derive(Deserialize)]
struct LookupMatch {
    id: String,
    text: String,
    heading: Option<String>,
    control_refs: Option<Vec<String>>,
    framework_refs: Option<Vec<String>>,
    evidence: Option<LookupEvidence>,
    links: Vec<CorpusLink>,
}

#[derive(Deserialize)]
struct LookupEvidence {
    source_uri: String,
    source_sha256: String,
}

pub struct CorpusSearch {
    qdrant: Qdrant,
    http: reqwest::Client,
    pipeline: String,
}

impl CorpusSearch {
    pub fn from_env() -> Result<Self> {
        let pipeline = std::env::var("CC_COZO_UPSTREAM")
            .ok()
            .map(|value| value.trim().trim_end_matches('/').to_owned())
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| DEFAULT_PIPELINE.to_owned());
        Ok(Self {
            qdrant: Qdrant::from_url(&crate::chain_vectors::qdrant_url()).build()?,
            http: reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .no_proxy()
                .connect_timeout(Duration::from_secs(1))
                .build()?,
            pipeline,
        })
    }

    pub async fn search(&self, corpus: Corpus, query: &str, limit: u64) -> Result<Vec<CorpusHit>> {
        let query = query.trim();
        ensure!(!query.is_empty(), "search query is empty");
        let vector = VoyageClient::for_model(corpus.model())?
            .embed(query, Some("query"))
            .await?;
        self.search_vector(corpus, vector, limit).await
    }

    /// Search with a question vector the caller already has. It must come from
    /// the corpus's own model.
    pub async fn search_vector(
        &self,
        corpus: Corpus,
        vector: Vec<f32>,
        limit: u64,
    ) -> Result<Vec<CorpusHit>> {
        ensure!(
            (1..=MAX_HITS).contains(&limit),
            "search limit must be between 1 and {MAX_HITS}"
        );
        let found = self
            .qdrant
            .query(
                QueryPointsBuilder::new(corpus.collection())
                    .query(vector)
                    .filter(Filter::must([Condition::matches(
                        "model",
                        corpus.model().to_owned(),
                    )]))
                    .limit(limit * OVERFETCH)
                    .with_payload(true),
            )
            .await
            .with_context(|| format!("search of {} failed", corpus.collection()))?;
        let ranked: Vec<(String, f32)> = found
            .result
            .into_iter()
            .filter_map(|point| {
                let id = point.payload.get("chunk_id")?.as_str()?.to_owned();
                Some((id, point.score))
            })
            .collect();
        if ranked.is_empty() {
            return Ok(Vec::new());
        }
        let matches = self.look_up(corpus, &ranked).await?;
        Ok(join(corpus, &ranked, matches, limit as usize))
    }

    async fn look_up(&self, corpus: Corpus, ranked: &[(String, f32)]) -> Result<Vec<LookupMatch>> {
        let ids: Vec<&str> = ranked.iter().map(|(id, _)| id.as_str()).collect();
        let mut response = self
            .http
            .post(format!("{}{}", self.pipeline, corpus.lookup_path()))
            .json(&serde_json::json!({ "ids": ids }))
            .send()
            .await
            .context("corpus Cozo is unreachable")?
            .error_for_status()
            .context("corpus Cozo refused the lookup")?;
        let mut body = Vec::new();
        while let Some(part) = response.chunk().await? {
            ensure!(
                body.len() + part.len() <= MAX_LOOKUP_BYTES,
                "corpus lookup is too large"
            );
            body.extend_from_slice(&part);
        }
        let lookup: Lookup = serde_json::from_slice(&body).context("invalid corpus lookup")?;
        Ok(lookup.matches)
    }
}

/// Put what Cozo holds back in Qdrant's order.
fn join(
    corpus: Corpus,
    ranked: &[(String, f32)],
    matches: Vec<LookupMatch>,
    limit: usize,
) -> Vec<CorpusHit> {
    let mut by_id: HashMap<String, LookupMatch> = matches
        .into_iter()
        .map(|found| (found.id.clone(), found))
        .collect();
    ranked
        .iter()
        .filter_map(|(id, score)| Some((by_id.remove(id)?, *score)))
        .take(limit)
        .map(|(found, score)| CorpusHit {
            source: corpus.name(),
            place: found.id,
            heading: found.heading.filter(|heading| !heading.is_empty()),
            text: found.text,
            score,
            links: found.links,
            evidence: found.evidence.map(|evidence| CorpusEvidence {
                source_uri: evidence.source_uri,
                source_sha256: evidence.source_sha256,
                framework: only(found.framework_refs),
                control_id: only(found.control_refs),
            }),
        })
        .collect()
}

/// A passage that names several controls does not say which one it is about.
fn only(values: Option<Vec<String>>) -> Option<String> {
    let mut values = values?.into_iter().filter(|value| !value.is_empty());
    let first = values.next()?;
    values.next().is_none().then_some(first)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hits_keep_their_rank_and_lose_replaced_chunks() {
        let lookup: Lookup = serde_json::from_value(serde_json::json!({"matches": [
            {"id": "b", "text": "B", "heading": "", "control_refs": ["ia-2", "ia-5"],
             "framework_refs": ["nist"], "links": [{"relation": "MAPS_TO", "target": "x"}],
             "evidence": {"source_uri": "https://example.test/b", "source_sha256": "00", "chunk_id": "b"}},
            {"id": "a", "text": "A", "heading": "H", "control_refs": ["ac-1"],
             "framework_refs": null, "links": [], "evidence": null}
        ]}))
        .unwrap();
        let ranked = [("gone".into(), 0.9), ("a".into(), 0.8), ("b".into(), 0.7)];
        let hits = join(Corpus::Compliance, &ranked, lookup.matches, 5);
        assert_eq!(
            hits.iter().map(|h| h.place.as_str()).collect::<Vec<_>>(),
            ["a", "b"]
        );
        assert_eq!(hits[0].evidence, None);
        let evidence = hits[1].evidence.as_ref().unwrap();
        assert_eq!(evidence.framework.as_deref(), Some("nist"));
        assert_eq!(evidence.control_id, None, "two controls are not one");
        assert_eq!(hits[1].heading, None);
        assert_eq!(hits[1].links[0].target, "x");
    }

    #[test]
    fn every_corpus_is_found_by_its_name() {
        for corpus in Corpus::ALL {
            assert_eq!(Corpus::from_name(corpus.name()), Some(corpus));
        }
        assert_eq!(Corpus::from_name("other"), None);
    }
}
