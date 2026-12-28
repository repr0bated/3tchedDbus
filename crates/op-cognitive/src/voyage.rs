use anyhow::{Context, Result, ensure};
use futures::StreamExt;
use op_plugins::state_plugins::embedding_model::methods::validate_voyage_credential_endpoint;
use op_plugins::state_plugins::embedding_model::{VoyageModel, voyage_embed_params};
use reqwest::Client;
use serde::{Deserialize, Serialize};

/// Voyage AI client for text embeddings
pub struct VoyageClient {
    client: Client,
    api_key: String,
    model: String,
    base_url: String,
}

impl VoyageClient {
    /// The active model id, for logging/tracing only.
    pub fn model(&self) -> &str {
        &self.model
    }
}

const CONTEXT_MODEL: &str = "voyage-context-4";

#[derive(Deserialize)]
struct ContextualResponse {
    data: Vec<EmbeddingResponse>,
}

fn contextual_embedding(bytes: &[u8]) -> Result<Vec<f32>> {
    let mut response: ContextualResponse =
        serde_json::from_slice(bytes).context("Failed to parse Voyage contextual response")?;
    let mut document = response
        .data
        .pop()
        .filter(|_| response.data.is_empty())
        .context("Voyage returned an invalid contextual embedding count")?;
    let embedding = document
        .data
        .pop()
        .filter(|_| document.data.is_empty())
        .context("Voyage returned an invalid contextual embedding count")?
        .embedding;
    ensure!(
        embedding.len() == VoyageModel::SHARED_EMBEDDING_DIMS as usize
            && embedding.iter().all(|number| number.is_finite()),
        "Voyage returned incompatible embedding dimensions or numeric values"
    );
    Ok(embedding)
}

#[derive(Serialize)]
struct EmbeddingRequest<'a> {
    input: &'a [&'a str],
    model: &'a str,
    input_type: Option<&'a str>,
    /// Pinned to the shared-space dimension so callers always land in the same
    /// Qdrant collection regardless of which model in the trio is active —
    /// without this, Voyage returns each model's native (differing) dimension.
    truncation: bool,
    output_dimension: u32,
}

#[derive(Deserialize)]
struct EmbeddingData {
    index: usize,
    embedding: Vec<f32>,
}

#[derive(Deserialize)]
struct EmbeddingResponse {
    data: Vec<EmbeddingData>,
}

impl VoyageClient {
    /// Construct directly from resolved call-time parameters (endpoint,
    /// model, key) — the primary path, used when the `embedding_model`
    /// plugin's config is available.
    pub fn from_params(endpoint: String, api_key: String, model: String) -> Result<Self> {
        validate_voyage_credential_endpoint(&endpoint, &api_key)?;
        Ok(Self {
            client: Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(std::time::Duration::from_secs(30))
                .connect_timeout(std::time::Duration::from_secs(5))
                .no_proxy()
                .build()?,
            api_key,
            model,
            base_url: endpoint,
        })
    }

    /// Create a new Voyage client by resolving config through the
    /// `embedding_model` plugin (projection, falling back to its own env-var
    /// reads — see [`op_plugins::state_plugins::embedding_model::voyage_embed_params`]).
    pub fn new() -> Result<Self> {
        let params = voyage_embed_params().context(
            "Voyage credentials are missing or embedding_model's current \
             provider, endpoint, dimensions, or vector space is incompatible",
        )?;
        Self::from_params(params.endpoint, params.api_key, params.model_id)
    }

    /// The configured account and endpoint with another of its models, for
    /// collections whose vectors were made with that model.
    pub fn for_model(model: &str) -> Result<Self> {
        let mut client = Self::new()?;
        client.model = model.to_owned();
        Ok(client)
    }

    /// Embed text using Voyage API
    pub async fn embed(&self, text: &str, input_type: Option<&str>) -> Result<Vec<f32>> {
        if self.model == CONTEXT_MODEL {
            return self.embed_in_context(text, input_type).await;
        }
        self.embed_batch(&[text], input_type)
            .await?
            .pop()
            .context("Voyage API returned no embeddings")
    }

    /// Embed several short texts that will be compared with questions.
    pub async fn embed_documents(&self, texts: &[&str]) -> Result<Vec<Vec<f32>>> {
        self.embed_batch(texts, Some("document")).await
    }

    /// The contextual model has its own endpoint and takes documents made of
    /// chunks. A question is one document with one chunk.
    async fn embed_in_context(&self, text: &str, input_type: Option<&str>) -> Result<Vec<f32>> {
        validate_voyage_credential_endpoint(&self.base_url, &self.api_key)?;
        let base = self
            .base_url
            .strip_suffix("/embeddings")
            .context("Voyage endpoint has no contextual counterpart")?;
        let bytes = self
            .post(
                &format!("{base}/contextualizedembeddings"),
                &serde_json::json!({
                    "inputs": [[text]],
                    "model": self.model,
                    "input_type": input_type,
                    "output_dimension": VoyageModel::SHARED_EMBEDDING_DIMS,
                }),
            )
            .await?;
        contextual_embedding(&bytes)
    }

    async fn post(&self, url: &str, request: &impl Serialize) -> Result<Vec<u8>> {
        let response = self
            .client
            .post(url)
            .bearer_auth(&self.api_key)
            .json(request)
            .send()
            .await
            .context("Failed to send Voyage API request")?
            .error_for_status()
            .context("Voyage API returned error status")?;
        ensure!(
            response.status().is_success(),
            "Voyage API returned a redirect"
        );
        const MAX_BYTES: usize = 1024 * 1024;
        ensure!(
            response
                .content_length()
                .is_none_or(|size| size <= MAX_BYTES as u64),
            "Voyage response is too large"
        );
        let mut bytes = Vec::new();
        let mut chunks = response.bytes_stream();
        while let Some(chunk) = chunks.next().await {
            let chunk = chunk.context("Voyage response body failed")?;
            ensure!(
                bytes.len().saturating_add(chunk.len()) <= MAX_BYTES,
                "Voyage response is too large"
            );
            bytes.extend_from_slice(&chunk);
        }
        Ok(bytes)
    }

    pub(crate) async fn embed_batch(
        &self,
        input: &[&str],
        input_type: Option<&str>,
    ) -> Result<Vec<Vec<f32>>> {
        validate_voyage_credential_endpoint(&self.base_url, &self.api_key)?;
        let req = EmbeddingRequest {
            input,
            model: &self.model,
            input_type,
            truncation: true,
            output_dimension: VoyageModel::SHARED_EMBEDDING_DIMS,
        };

        let bytes = self.post(&self.base_url, &req).await?;
        let mut resp: EmbeddingResponse =
            serde_json::from_slice(&bytes).context("Failed to parse Voyage API response")?;
        resp.data.sort_unstable_by_key(|item| item.index);
        ensure!(
            resp.data.len() == input.len()
                && resp
                    .data
                    .iter()
                    .enumerate()
                    .all(|(index, item)| item.index == index),
            "Voyage returned an invalid embedding cardinality or index"
        );
        ensure!(
            resp.data.iter().all(|item| {
                item.embedding.len() == VoyageModel::SHARED_EMBEDDING_DIMS as usize
                    && item.embedding.iter().all(|number| number.is_finite())
            }),
            "Voyage returned incompatible embedding dimensions or numeric values"
        );
        Ok(resp.data.into_iter().map(|item| item.embedding).collect())
    }
}

#[cfg(test)]
mod context_tests {
    use super::*;

    #[test]
    fn a_contextual_answer_is_one_vector() {
        let vector = vec![0.5f32; VoyageModel::SHARED_EMBEDDING_DIMS as usize];
        let chunk = serde_json::json!({"index": 0, "embedding": vector});
        let answer = |documents: serde_json::Value| {
            serde_json::to_vec(&serde_json::json!({ "data": documents })).unwrap()
        };
        let one = serde_json::json!([{"index": 0, "data": [chunk]}]);
        assert_eq!(contextual_embedding(&answer(one)).unwrap(), vector);
        let two = serde_json::json!([{"index": 0, "data": [chunk, chunk]}]);
        assert!(contextual_embedding(&answer(two)).is_err());
        assert!(contextual_embedding(&answer(serde_json::json!([]))).is_err());
    }
}
