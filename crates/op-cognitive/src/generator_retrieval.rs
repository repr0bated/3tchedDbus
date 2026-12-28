//! Canvas references are data, not routes. The offline indexer and this reader
//! share one manifest. The chat runtime supplies its admitted, receipted
//! `cognitive.code_search` call; this module owns no service clients or grants.

use std::{future::Future, sync::LazyLock};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub const GENERATOR_REFERENCE_COLLECTION: &str = "generator_reference_voyage_4_lite";
pub const GENERATOR_EMBEDDING_MODEL: &str = "voyage-4-lite";
pub const GENERATOR_EMBEDDING_DIMS: u32 = 1024;

const MANIFEST: &str = include_str!(
    "../../../schemas/json-render/generator-reference-corpus.manifest.json"
);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeneratorChunk {
    pub id: String,
    pub source_path: String,
    pub kind: String,
    pub text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeneratorHit {
    pub id: String,
    pub source_path: String,
    pub kind: String,
    pub score: f32,
    pub text: String,
}

#[derive(Deserialize)]
struct ReferenceCorpus {
    repo: String,
    chunks: Vec<GeneratorChunk>,
}

static CORPUS: LazyLock<ReferenceCorpus> = LazyLock::new(|| {
    serde_json::from_str(MANIFEST).expect("generated canvas reference manifest")
});

/// The same curated local candidates, for relevance judgment without network I/O.
pub fn static_reference_corpus() -> Vec<GeneratorChunk> {
    CORPUS.chunks.clone()
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GenerationRetrieval {
    pub semantic_search: bool,
}

/// Search only on consent. An empty index or a failed call is not a license to
/// ingest, select by keyword, or supply an unrelated top-k. The caller owns its
/// local relevance pass and can distinguish an unavailable search from no hits.
pub async fn retrieve_generator_context<E, F, Fut>(
    query: &str,
    top_k: usize,
    generation: GenerationRetrieval,
    search: F,
) -> Result<Vec<GeneratorHit>, E>
where
    F: FnOnce(Value) -> Fut,
    Fut: Future<Output = Result<Value, E>>,
{
    if !generation.semantic_search || query.trim().is_empty() || top_k == 0 {
        return Ok(Vec::new());
    }
    let corpus = &*CORPUS;
    let limit = top_k.min(16);
    // `repo` scopes the existing RAG filter to this exact design and corpus.
    // Non-fused search preserves semantic ranking and distinct component chunks.
    let response = search(json!({
        "query": query,
        "collection": GENERATOR_REFERENCE_COLLECTION,
        "repo": corpus.repo,
        "fused": false,
        "limit": limit,
    }))
    .await?;
    let mut hits = Vec::new();
    for result in response["results"].as_array().into_iter().flatten().take(limit) {
        let (Some(path), Some(content), Some(score)) = (
            result["file_path"].as_str(),
            result["content"].as_str(),
            result["score"].as_f64(),
        ) else {
            continue;
        };
        // Never inject foreign payloads, stale versions or text supplied by a
        // different writer to the shared collection. Return the local copy.
        if result["repo"].as_str() != Some(corpus.repo.as_str()) {
            continue;
        }
        let Some(chunk) = corpus.chunks.iter().find(|c| c.source_path == path && c.text == content)
        else {
            continue;
        };
        hits.push(GeneratorHit {
            id: chunk.id.clone(),
            source_path: chunk.source_path.clone(),
            kind: chunk.kind.clone(),
            score: score as f32,
            text: chunk.text.clone(),
        });
    }
    Ok(hits)
}

/// Exact seal input, without vectors, credentials or per-turn content.
pub fn corpus_manifest() -> Value {
    serde_json::from_str(MANIFEST).expect("generated canvas reference manifest")
}
