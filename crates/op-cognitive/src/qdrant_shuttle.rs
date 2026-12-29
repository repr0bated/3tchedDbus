use crate::voyage::VoyageClient;
use anyhow::{Context, Result};
use op_cozo_store::{CozoGraphShuttle, VectorRecord};
use op_state_store::{FieldType, PluginSchema};
use qdrant_client::qdrant::{
    Condition, CreateCollectionBuilder, CreateFieldIndexCollectionBuilder, DeletePointsBuilder,
    Distance, FieldType as IndexField, Filter, KeywordIndexParamsBuilder, PointStruct,
    QueryPointsBuilder, RetrievedPoint, ScoredPoint, ScrollPointsBuilder, UpsertPointsBuilder,
    VectorParamsBuilder,
};
use qdrant_client::{Payload, Qdrant, QdrantError};
use serde::Serialize;
use sha2::{Digest, Sha256};

const DEFAULT_QDRANT_URL: &str = "http://127.0.0.1:6334";
const DEFAULT_COLLECTION_NAME: &str = "ctl_plane_reasoning_episodes";
const DEFAULT_USER_MEMORY_COLLECTION: &str = "user_memory";
const DEFAULT_BLOB_VECTORS_COLLECTION: &str = "blob_vectors";
/// Other knowledge (notes, docs, operator text) shares the Voyage space with
/// the sealed blobs. Empty until something writes it.
const DEFAULT_KNOWLEDGE_COLLECTION: &str = "knowledge_vectors";
/// Voyage-4 shared space. Every collection this shuttle creates uses it.
const VECTOR_DIMS: u64 = 1024;
const DEFAULT_TRACE_LIMIT: u32 = 5;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionTraceContext {
    pub wireguard_pubkey: String,
    pub mutation_index: u64,
    pub genesis: String,
    pub trace_id: String,
}

pub struct QdrantSemanticShuttle {
    client: Qdrant,
    collection_name: String,
    user_memory_collection: String,
    blob_vectors_collection: String,
    knowledge_collection: String,
    voyage_client: VoyageClient,
}

impl QdrantSemanticShuttle {
    /// Initializes the Qdrant gRPC client used by the Accountability Loop.
    pub async fn new() -> Result<Self> {
        let qdrant_url =
            std::env::var("COGNITIVE_QDRANT_URL").unwrap_or_else(|_| DEFAULT_QDRANT_URL.into());
        let collection_name = std::env::var("COGNITIVE_QDRANT_COLLECTION")
            .unwrap_or_else(|_| DEFAULT_COLLECTION_NAME.into());
        let user_memory_collection = std::env::var("COGNITIVE_USER_MEMORY_COLLECTION")
            .unwrap_or_else(|_| DEFAULT_USER_MEMORY_COLLECTION.into());
        let blob_vectors_collection = std::env::var("COGNITIVE_BLOB_VECTORS_COLLECTION")
            .unwrap_or_else(|_| DEFAULT_BLOB_VECTORS_COLLECTION.into());
        let knowledge_collection = std::env::var("COGNITIVE_KNOWLEDGE_COLLECTION")
            .unwrap_or_else(|_| DEFAULT_KNOWLEDGE_COLLECTION.into());
        let voyage_client = VoyageClient::new()?;

        Self::new_with_clients(
            &qdrant_url,
            collection_name,
            user_memory_collection,
            blob_vectors_collection,
            knowledge_collection,
            voyage_client,
        )
        .await
    }

    async fn new_with_clients(
        qdrant_url: &str,
        collection_name: impl Into<String>,
        user_memory_collection: impl Into<String>,
        blob_vectors_collection: impl Into<String>,
        knowledge_collection: impl Into<String>,
        voyage_client: VoyageClient,
    ) -> Result<Self> {
        let collection_name = collection_name.into();
        let user_memory_collection = user_memory_collection.into();
        let blob_vectors_collection = blob_vectors_collection.into();
        let knowledge_collection = knowledge_collection.into();
        let client = Qdrant::from_url(qdrant_url)
            .build()
            .with_context(|| format!("failed to build Qdrant client for {qdrant_url}"))?;

        tokio::time::timeout(std::time::Duration::from_secs(5), client.health_check())
            .await
            .with_context(|| format!("Qdrant health check timed out after 5s at {qdrant_url}"))?
            .with_context(|| {
                format!("failed to reach Qdrant gRPC health endpoint at {qdrant_url}")
            })?;

        // memory_store and memory_delete clear prior mirrors in user_memory
        // before touching Cozo, and semantic_query searches it. With the
        // collection absent every one of them failed (outcome unknown), so
        // create it in the same Voyage space as the other collections.
        ensure_vector_collection(&client, &user_memory_collection).await?;
        {
            for field in ["identity_id", "container_id"] {
                client
                    .create_field_index(
                        CreateFieldIndexCollectionBuilder::new(
                            &user_memory_collection,
                            field,
                            IndexField::Keyword,
                        )
                        .field_index_params(KeywordIndexParamsBuilder::default().is_tenant(true))
                        .wait(true),
                    )
                    .await
                    .with_context(|| format!("configure tenant field {field} in user memory"))?;
            }
        }

        // The live Qdrant has no collections yet. Create the two this shuttle
        // writes so a later vectorize is an upsert into a collection that
        // already has the Voyage space, not a missing-collection error.
        ensure_vector_collection(&client, &blob_vectors_collection).await?;
        ensure_vector_collection(&client, &knowledge_collection).await?;

        tracing::info!(
            qdrant_url,
            collection = %collection_name,
            user_memory_collection = %user_memory_collection,
            blob_vectors_collection = %blob_vectors_collection,
            knowledge_collection = %knowledge_collection,
            "Qdrant Semantic Shuttle linked to the gRPC interface"
        );

        Ok(Self {
            client,
            collection_name,
            user_memory_collection,
            blob_vectors_collection,
            knowledge_collection,
            voyage_client,
        })
    }

    /// Reads the explicitly selected identity session.
    pub fn current_trace_context(&self) -> Result<SessionTraceContext> {
        let identity = op_identity::configured_identity_session()
            .context("no unambiguous identity session is configured for semantic tracing")?;
        let genesis = identity
            .genesis
            .clone()
            .filter(|value| !value.is_empty())
            .context("configured identity session has no genesis")?;

        Ok(SessionTraceContext {
            wireguard_pubkey: identity.wireguard_pubkey,
            mutation_index: identity.mutation_index,
            genesis,
            trace_id: identity.trace_id,
        })
    }

    /// Renders the active appended PluginSchema into deterministic retrieval text.
    pub fn current_schema_embedding_text(&self) -> Result<String> {
        let schema = read_plugin_schema()?;
        Ok(render_schema_embedding_text(&schema))
    }

    /// Fetches the exact session episodes currently associated with the active trace.
    pub async fn stream_semantic_trace(&self) -> Result<Vec<RetrievedPoint>> {
        self.fetch_trace_episodes(DEFAULT_TRACE_LIMIT).await
    }

    pub async fn fetch_trace_episodes(&self, limit: u32) -> Result<Vec<RetrievedPoint>> {
        let trace = self.current_trace_context()?;
        let response = self
            .client
            .scroll(
                ScrollPointsBuilder::new(self.collection_name.clone())
                    .filter(Filter::must([Condition::matches(
                        "trace_id",
                        trace.trace_id.clone(),
                    )]))
                    .limit(limit)
                    .with_payload(true)
                    .with_vectors(true),
            )
            .await
            .with_context(|| {
                format!(
                    "failed to query Qdrant collection {} for trace {}",
                    self.collection_name, trace.trace_id
                )
            })?;

        tracing::info!(
            trace_id = %trace.trace_id,
            mutation_index = trace.mutation_index,
            matches = response.result.len(),
            "Accountability Loop fetched semantic trace episodes"
        );

        Ok(response.result)
    }

    /// Performs semantic retrieval within the active trace using a schema-derived Voyage query.
    pub async fn search_semantic_trace(&self, limit: u64) -> Result<Vec<ScoredPoint>> {
        let (trace, schema_query_text) = self.active_schema_query_text()?;
        let limit = if limit == 0 {
            u64::from(DEFAULT_TRACE_LIMIT)
        } else {
            limit
        };

        let embedding = self
            .voyage_client
            .embed(&schema_query_text, Some("query"))
            .await
            .context("failed to embed active shared-memory schema with Voyage")?;

        let response = self
            .client
            .query(
                QueryPointsBuilder::new(self.collection_name.clone())
                    .query(embedding)
                    .filter(Filter::must([Condition::matches(
                        "trace_id",
                        trace.trace_id.clone(),
                    )]))
                    .limit(limit)
                    .with_payload(true),
            )
            .await
            .with_context(|| {
                format!(
                    "failed semantic query against Qdrant collection {} for trace {}",
                    self.collection_name, trace.trace_id
                )
            })?;

        tracing::info!(
            trace_id = %trace.trace_id,
            mutation_index = trace.mutation_index,
            schema_name = %extract_schema_title(&schema_query_text),
            matches = response.result.len(),
            model = %self.voyage_client.model(),
            "Accountability Loop fetched semantic matches from the shared-memory schema projection"
        );

        Ok(response.result)
    }

    // ── User Memory Methods ──────────────────────────────────────────────

    /// Embed text as a query vector (for semantic search)
    pub async fn embed_query_text(&self, text: &str) -> Result<Vec<f32>> {
        self.voyage_client.embed(text, Some("query")).await
    }

    /// Embed text as a document vector (for storage in Qdrant)
    pub async fn embed_document(&self, text: &str) -> Result<Vec<f32>> {
        self.voyage_client.embed(text, Some("document")).await
    }

    /// Upsert a memory entry into the user_memory collection
    ///
    /// Payload includes `container_id` and `entry_key` for scoped retrieval.
    pub async fn upsert_user_memory(
        &self,
        registry: &CozoGraphShuttle,
        point_id: impl Into<String>,
        vector: Vec<f32>,
        container_id: &str,
        entry_key: &str,
        content: &str,
    ) -> Result<()> {
        anyhow::ensure!(
            !container_id.trim().is_empty(),
            "verified memory container scope is required"
        );
        anyhow::ensure!(
            vector.len() == op_cozo_store::VOYAGE_POINT_DIM
                && vector.iter().all(|value| value.is_finite())
                && vector.iter().any(|value| *value != 0.0),
            "invalid Voyage-4 memory embedding"
        );
        let payload: Payload = serde_json::json!({
            "container_id": container_id,
            "model_family": op_cozo_store::VOYAGE_POINT_FAMILY,
            "dim": vector.len(),
            "entry_key": entry_key,
            "content": content,
        })
        .try_into()
        .context("failed to build user_memory payload")?;

        let point_id = point_id.into();
        registry.register_vector(&VectorRecord {
            entity: memory_entity(container_id, entry_key),
            point_id: &point_id,
            collection: &self.user_memory_collection,
            embedding_model: self.voyage_client.model(),
            source: "memory",
            content_hash: &content_hash(content),
            chunker_ver: "memory-v1",
            links: vec![
                ("container_id".into(), container_id.to_owned()),
                ("entry_key".into(), entry_key.to_owned()),
            ],
        })?;
        let point = PointStruct::new(point_id, vector, payload);

        self.client
            .upsert_points(
                UpsertPointsBuilder::new(self.user_memory_collection.clone(), vec![point])
                    .wait(true),
            )
            .await
            .with_context(|| {
                format!(
                    "failed to upsert user_memory point into collection {}",
                    self.user_memory_collection
                )
            })?;

        tracing::info!(
            collection = %self.user_memory_collection,
            container_id = %container_id,
            entry_key = %entry_key,
            "User memory upserted to Qdrant"
        );

        Ok(())
    }

    /// Remove one memory's vectors, and then their records in Cozo.
    pub async fn delete_user_memory(
        &self,
        registry: &CozoGraphShuttle,
        container_id: &str,
        entry_key: &str,
    ) -> Result<()> {
        anyhow::ensure!(
            !container_id.trim().is_empty(),
            "verified memory container scope is required"
        );
        self.client
            .delete_points(
                DeletePointsBuilder::new(self.user_memory_collection.clone())
                    .points(Filter::must([
                        Condition::matches("container_id", container_id.to_string()),
                        Condition::matches("entry_key", entry_key.to_string()),
                    ]))
                    .wait(true),
            )
            .await
            .context("failed to remove scoped semantic memory; Cozo entry retained")?;
        registry.forget_vectors(
            &self.user_memory_collection,
            &memory_entity(container_id, entry_key),
        )
    }

    /// Semantic search over user_memory scoped to a container_id
    pub async fn search_user_memory(
        &self,
        query_embedding: Vec<f32>,
        container_id: &str,
        limit: u64,
    ) -> Result<Vec<ScoredPoint>> {
        anyhow::ensure!(
            !container_id.trim().is_empty(),
            "verified memory container scope is required"
        );
        let response = self
            .client
            .query(
                QueryPointsBuilder::new(self.user_memory_collection.clone())
                    .query(query_embedding)
                    .filter(Filter::must([Condition::matches(
                        "container_id",
                        container_id.to_string(),
                    )]))
                    .limit(limit)
                    .with_payload(true),
            )
            .await
            .with_context(|| {
                format!(
                    "failed semantic query against user_memory collection {} for container {}",
                    self.user_memory_collection, container_id
                )
            })?;

        tracing::info!(
            collection = %self.user_memory_collection,
            container_id = %container_id,
            matches = response.result.len(),
            "User memory semantic search completed"
        );

        Ok(response.result)
    }

    // ── Blob Vectors ──────────────────────────────────────────────────────

    /// Rebuilds the `blob_vectors` collection wholesale: embeds every active
    /// plugin's current schema text via Voyage and upserts all points. No
    /// staleness check — the corpus is small enough (<2MB total) that a
    /// wholesale replace-on-refresh is simpler and cheaper than tracking
    /// per-plugin schema hashes.
    pub async fn refresh_blob_vectors(
        &self,
        registry: &CozoGraphShuttle,
    ) -> Result<RefreshBlobVectorsSummary> {
        let texts = all_blob_embedding_texts()?;
        let mut points = Vec::with_capacity(texts.len());

        for batch in embedding_batches(&texts) {
            let inputs: Vec<&str> = batch.iter().map(|(_, text)| text.as_str()).collect();
            let vectors = self
                .voyage_client
                .embed_batch(&inputs, Some("document"))
                .await
                .inspect_err(|error| {
                    // The runtime reports only that the outcome is unknown, so
                    // the reason has to be logged here.
                    let plugins: Vec<&str> = batch.iter().map(|(id, _)| id.as_str()).collect();
                    tracing::warn!(?plugins, error = %format!("{error:#}"), "blob_vectors embedding failed");
                })
                .context("failed to embed plugin schema text")?;
            anyhow::ensure!(
                vectors.len() == batch.len(),
                "Voyage returned {} vectors for {} plugins",
                vectors.len(),
                batch.len()
            );
            for ((plugin_id, text), vector) in batch.iter().zip(vectors) {
                let payload: Payload = serde_json::json!({
                    "plugin_id": plugin_id,
                    "text": text,
                })
                .try_into()
                .context("failed to build blob_vectors payload")?;
                let point_id = plugin_id_to_uuid(plugin_id).to_string();
                registry.register_vector(&VectorRecord {
                    entity: format!("plugin:{plugin_id}"),
                    point_id: &point_id,
                    collection: &self.blob_vectors_collection,
                    embedding_model: self.voyage_client.model(),
                    source: "plugin_schema",
                    content_hash: &content_hash(text),
                    chunker_ver: "plugin-schema-v1",
                    links: vec![("plugin_id".into(), plugin_id.clone())],
                })?;
                points.push(PointStruct::new(point_id, vector, payload));
            }
        }

        ensure_vector_collection(&self.client, &self.blob_vectors_collection).await?;
        let embedded = points.len();
        if embedded == 0 {
            return Ok(RefreshBlobVectorsSummary {
                embedded: 0,
                collection: self.blob_vectors_collection.clone(),
            });
        }
        self.client
            .upsert_points(UpsertPointsBuilder::new(
                self.blob_vectors_collection.clone(),
                points,
            ))
            .await
            .with_context(|| {
                format!(
                    "failed to upsert {embedded} points into collection '{}'",
                    self.blob_vectors_collection
                )
            })?;

        tracing::info!(
            collection = %self.blob_vectors_collection,
            embedded,
            "blob_vectors collection refreshed"
        );

        Ok(RefreshBlobVectorsSummary {
            embedded,
            collection: self.blob_vectors_collection.clone(),
        })
    }

    /// Semantic search over the `blob_vectors` collection. No scoping filter —
    /// unlike user_memory, this is public catalog data, not per-container.
    pub async fn search_blob_vectors(&self, query: &str, limit: u64) -> Result<Vec<ScoredPoint>> {
        let embedding = self
            .embed_query_text(query)
            .await
            .context("failed to embed query for blob_vectors search")?;
        self.plugin_points(embedding, limit).await
    }

    async fn plugin_points(&self, embedding: Vec<f32>, limit: u64) -> Result<Vec<ScoredPoint>> {
        ensure_vector_collection(&self.client, &self.blob_vectors_collection).await?;

        let response = self
            .client
            .query(
                QueryPointsBuilder::new(self.blob_vectors_collection.clone())
                    .query(embedding)
                    .limit(limit)
                    .with_payload(true),
            )
            .await
            .with_context(|| {
                format!(
                    "failed semantic query against collection '{}'",
                    self.blob_vectors_collection
                )
            })?;

        tracing::info!(
            collection = %self.blob_vectors_collection,
            matches = response.result.len(),
            "blob_vectors search completed"
        );

        Ok(response.result)
    }

    pub(crate) async fn search_plugins(
        &self, graph: &CozoGraphShuttle, embedding: Vec<f32>, limit: u64,
    ) -> Result<Vec<op_plugins::state_plugins::cognitive::SearchHit>> {
        let mut points = Vec::new();
        for point in self.plugin_points(embedding, limit).await? {
            let payload = serde_json::to_value(&point.payload)?;
            let Some(name) = payload["plugin_id"].as_str() else { continue };
            let Some(schema) = op_blob::catalog::read_plugin_schema_shm(name) else { continue };
            if payload["text"].as_str() != Some(render_schema_embedding_text(&schema).as_str()) {
                continue;
            }
            points.push((point, payload));
        }
        self.link_hits(graph, None, points)
    }

    /// `chain_vector_link` is keyed by point id, not collection. Join once for
    /// the authorized hit list and check the entity and each endpoint too.
    pub(crate) fn link_hits(
        &self,
        graph: &CozoGraphShuttle,
        namespace: Option<&str>,
        points: Vec<(ScoredPoint, serde_json::Value)>,
    ) -> Result<Vec<op_plugins::state_plugins::cognitive::SearchHit>> {
        use cozo::DataValue::Str;
        use op_plugins::state_plugins::cognitive::{SearchHit, SearchLink, SearchSource};
        use qdrant_client::qdrant::point_id::PointIdOptions;
        let (source, collection, origin, place_key, text_key) = match namespace {
            Some(_) => (SearchSource::Conversations, &self.user_memory_collection, "memory", "entry_key", "content"),
            None => (SearchSource::Plugins, &self.blob_vectors_collection, "plugin_schema", "plugin_id", "text"),
        };
        let mut hits = Vec::with_capacity(points.len());
        let mut ids = Vec::with_capacity(points.len());
        for (point, payload) in points {
            let Some(place) = payload[place_key].as_str() else { continue };
            let Some(text) = payload[text_key].as_str() else { continue };
            if text.trim().is_empty() || place.is_empty() { continue; }
            let Some(PointIdOptions::Uuid(id)) = point.id.and_then(|id| id.point_id_options)
                else { continue };
            if namespace.is_none() && id != plugin_id_to_uuid(place).to_string() { continue; }
            ids.push(id);
            hits.push(SearchHit {
                source, place: place.into(), text: text.into(), score: point.score,
                links: Vec::new(), evidence: None,
            });
        }
        if ids.is_empty() { return Ok(hits); }
        let rows = graph.vector_point_links(collection, &ids)?;
        for (index, hit) in hits.iter_mut().enumerate() {
            let expected = match namespace {
                Some(scope) => memory_entity(scope, &hit.place),
                None => format!("plugin:{}", hit.place),
            };
            for row in &rows.rows {
                let [Str(id), Str(entity), Str(kind), Str(value)] = row.as_slice() else { continue };
                if id.as_str() != ids[index] || entity.as_str() != expected { continue; }
                let target = value.as_str();
                let allowed = match kind.as_str() {
                    "source" => target == origin,
                    "collection" => target == collection,
                    "embedding_model" => op_cozo_store::voyage_model_family(target)
                        == Some(op_cozo_store::VOYAGE_POINT_FAMILY),
                    "content_hash" => target == content_hash(&hit.text),
                    "container_id" => namespace == Some(target),
                    field if field == place_key => target == hit.place,
                    _ => false,
                };
                if allowed {
                    hit.links.push(SearchLink {
                        relation: kind.to_string(), target: target.into(),
                    });
                    if hit.links.len() == 32 { break; }
                }
            }
        }
        Ok(hits)
    }

    /// Collection for knowledge that is not a sealed plugin blob. Created
    /// empty, same Voyage space as `blob_vectors`.
    pub fn knowledge_collection(&self) -> &str {
        &self.knowledge_collection
    }

    fn active_schema_query_text(&self) -> Result<(SessionTraceContext, String)> {
        let trace = self.current_trace_context()?;
        let schema = read_plugin_schema()?;
        Ok((trace, render_schema_embedding_text(&schema)))
    }
}

/// Create `name` as a 1024-d cosine collection when it is absent. A race
/// that creates it first is success.
async fn ensure_vector_collection(client: &Qdrant, name: &str) -> Result<()> {
    if client
        .collection_exists(name)
        .await
        .with_context(|| format!("probe Qdrant collection '{name}'"))?
    {
        return Ok(());
    }
    match client
        .create_collection(
            CreateCollectionBuilder::new(name)
                .vectors_config(VectorParamsBuilder::new(VECTOR_DIMS, Distance::Cosine)),
        )
        .await
    {
        Ok(_) => {
            tracing::info!(
                collection = name,
                dims = VECTOR_DIMS,
                "created Qdrant collection"
            );
            Ok(())
        }
        Err(error) if collection_already_exists(&error) => Ok(()),
        Err(error) => {
            Err(anyhow::Error::from(error).context(format!("create Qdrant collection '{name}'")))
        }
    }
}

fn collection_already_exists(error: &QdrantError) -> bool {
    error.to_string().to_lowercase().contains("already exists")
}

fn read_plugin_schema() -> Result<PluginSchema> {
    // The sealed blob IS the plugin: the active session schema is read from
    // the plugin's own blob in the SHM catalog. `OP_ACTIVE_SCHEMA_PLUGIN`
    // selects which plugin anchors the session's retrieval text.
    let plugin_id = std::env::var("OP_ACTIVE_SCHEMA_PLUGIN")
        .unwrap_or_else(|_| "ctl_plane_chatbot".to_string());
    if let Some(schema) = op_blob::catalog::read_plugin_schema_shm(&plugin_id) {
        return Ok(schema);
    }
    anyhow::bail!("sealed plugin blob '{plugin_id}' is unavailable")
}

/// Returns (plugin_id, embedding_text) for every active plugin in the SHM
/// blob catalog. The multi-plugin counterpart to `current_schema_embedding_text`,
/// which covers the explicitly selected active plugin.
fn all_blob_embedding_texts() -> Result<Vec<(String, String)>> {
    let ids = op_blob::catalog::read_manifest_plugin_ids_shm()
        .context("SHM blob manifest is unavailable")?;
    Ok(ids
        .into_iter()
        .filter_map(|id| {
            op_blob::catalog::read_plugin_schema_shm(&id)
                .map(|schema| (id, render_schema_embedding_text(&schema)))
        })
        .collect())
}

fn memory_entity(container_id: &str, entry_key: &str) -> String {
    format!("memory:{container_id}:{entry_key}")
}

fn content_hash(text: &str) -> String {
    hex::encode(Sha256::digest(text.as_bytes()))
}

/// Consecutive groups small enough for one Voyage request. A text larger than
/// the byte limit is sent alone, where Voyage truncates it.
fn embedding_batches(texts: &[(String, String)]) -> Vec<&[(String, String)]> {
    const MAX_TEXTS: usize = 16;
    const MAX_BYTES: usize = 200_000;
    let mut batches = Vec::new();
    let (mut start, mut bytes) = (0, 0);
    for (index, (_, text)) in texts.iter().enumerate() {
        if index > start && (index - start == MAX_TEXTS || bytes + text.len() > MAX_BYTES) {
            batches.push(&texts[start..index]);
            (start, bytes) = (index, 0);
        }
        bytes += text.len();
    }
    if start < texts.len() {
        batches.push(&texts[start..]);
    }
    batches
}

/// Deterministic UUID v5 from a plugin id, so `refresh_blob_vectors` upserts
/// idempotently in place instead of accumulating duplicate points.
fn plugin_id_to_uuid(plugin_id: &str) -> uuid::Uuid {
    // Project-local namespace for blob_vectors point ids. Fixed and arbitrary
    // (generated once) — must never change, or a refresh would orphan every
    // existing point instead of overwriting it.
    const BLOB_VECTORS_NAMESPACE: uuid::Uuid =
        uuid::Uuid::from_u128(0x8f2b_6c4a_0d1e_4a3f_9b7c_2e5d_1a6f_8c3b);
    uuid::Uuid::new_v5(&BLOB_VECTORS_NAMESPACE, plugin_id.as_bytes())
}

#[derive(Debug, Serialize)]
pub struct RefreshBlobVectorsSummary {
    pub embedded: usize,
    pub collection: String,
}

fn render_schema_embedding_text(schema: &PluginSchema) -> String {
    let mut lines = vec![
        format!("schema_name: {}", schema.name),
        format!("schema_category: {}", schema.category),
        format!("schema_version: {}", schema.version),
        format!("schema_description: {}", schema.description.trim()),
    ];

    let mut tags = schema.tags.clone();
    tags.sort();
    if !tags.is_empty() {
        lines.push(format!("schema_tags: {}", tags.join(", ")));
    }

    let mut immutable_paths = schema.immutable_paths.clone();
    immutable_paths.sort();
    if !immutable_paths.is_empty() {
        lines.push(format!("immutable_paths: {}", immutable_paths.join(", ")));
    }

    let mut dependencies = schema.dependencies.clone();
    dependencies.sort();
    if !dependencies.is_empty() {
        lines.push(format!("dependencies: {}", dependencies.join(", ")));
    }

    let mut field_names = schema.fields.keys().cloned().collect::<Vec<_>>();
    field_names.sort();

    for field_name in field_names {
        let Some(field_schema) = schema.fields.get(&field_name) else {
            continue;
        };

        lines.push(format!(
            "field {}: type={}, required={}, read_only={}, description={}",
            field_name,
            render_field_type(&field_schema.field_type),
            field_schema.required,
            field_schema.read_only,
            field_schema.description.trim()
        ));

        if let Some(condition) = &field_schema.read_only_when {
            lines.push(format!(
                "field {} read_only_when: {}={}",
                field_name, condition.property, condition.value
            ));
        }

        if !field_schema.constraints.is_empty() {
            let constraints = field_schema
                .constraints
                .iter()
                .map(render_constraint)
                .collect::<Vec<_>>()
                .join(", ");
            lines.push(format!("field {} constraints: {}", field_name, constraints));
        }
    }

    lines.join("\n")
}

fn render_field_type(field_type: &FieldType) -> String {
    match field_type {
        FieldType::String => "string".to_string(),
        FieldType::Integer => "integer".to_string(),
        FieldType::Float => "float".to_string(),
        FieldType::Boolean => "boolean".to_string(),
        FieldType::Array(inner) => format!("array<{}>", render_field_type(inner)),
        FieldType::Object(fields) => {
            let mut names = fields.keys().cloned().collect::<Vec<_>>();
            names.sort();
            format!("object<{}>", names.join("|"))
        }
        FieldType::Enum(values) => format!("enum<{}>", values.join("|")),
        FieldType::OneOf(branches) => format!(
            "one_of<{}>",
            branches
                .iter()
                .map(render_field_type)
                .collect::<Vec<_>>()
                .join("|")
        ),
        FieldType::Map(value) => format!("map<string,{}>", render_field_type(value)),
        FieldType::JsonSchema(_) => "json_schema".to_string(),
        FieldType::Any => "any".to_string(),
    }
}

fn render_constraint(constraint: &op_state_store::Constraint) -> String {
    match constraint {
        op_state_store::Constraint::Min { value } => format!("min={value}"),
        op_state_store::Constraint::Max { value } => format!("max={value}"),
        op_state_store::Constraint::Pattern { regex } => format!("pattern={regex}"),
        op_state_store::Constraint::OneOf { values } => {
            format!(
                "one_of={}",
                serde_json::to_string(values).unwrap_or_default()
            )
        }
        op_state_store::Constraint::RequiresField { field } => format!("requires_field={field}"),
        op_state_store::Constraint::Custom { validator } => format!("custom={validator}"),
    }
}

fn extract_schema_title(schema_query_text: &str) -> &str {
    schema_query_text
        .lines()
        .find_map(|line| line.strip_prefix("schema_name: "))
        .unwrap_or("unknown")
}

#[cfg(test)]
mod tests {
    use super::*;
    use op_state_store::{Constraint, FieldSchema, ReadOnlyCondition};
    use std::collections::HashMap;

    #[test]
    fn embedding_batches_keep_order_and_isolate_large_texts() {
        let mut texts: Vec<(String, String)> =
            (0..20).map(|n| (n.to_string(), "x".to_owned())).collect();
        texts.push(("large".into(), "x".repeat(300_000)));
        texts.push(("last".into(), "x".into()));
        let batches = embedding_batches(&texts);
        let sizes: Vec<usize> = batches.iter().map(|batch| batch.len()).collect();
        assert_eq!(sizes, [16, 4, 1, 1]);
        assert_eq!(batches.concat(), texts);
        assert!(embedding_batches(&[]).is_empty());
    }

    #[test]
    fn plugin_id_to_uuid_is_stable() {
        assert_eq!(
            plugin_id_to_uuid("threetched"),
            plugin_id_to_uuid("threetched"),
            "same plugin id must produce the same UUID every time"
        );
        assert_ne!(
            plugin_id_to_uuid("threetched"),
            plugin_id_to_uuid("antigravity"),
            "different plugin ids must not collide"
        );
    }

    #[test]
    fn should_render_schema_embedding_text_deterministically() {
        let mut nested_fields = HashMap::new();
        nested_fields.insert(
            "beta".to_string(),
            FieldSchema {
                field_type: FieldType::Boolean,
                required: false,
                description: String::new(),
                default: None,
                example: None,
                constraints: vec![],
                read_only: false,
                read_only_when: None,
            },
        );
        nested_fields.insert(
            "alpha".to_string(),
            FieldSchema {
                field_type: FieldType::String,
                required: false,
                description: String::new(),
                default: None,
                example: None,
                constraints: vec![],
                read_only: false,
                read_only_when: None,
            },
        );

        let mut fields = HashMap::new();
        fields.insert(
            "outcome_class".to_string(),
            FieldSchema {
                field_type: FieldType::Enum(vec!["deny".into(), "allow".into()]),
                required: true,
                description: "Outcome bucket".into(),
                default: None,
                example: None,
                constraints: vec![Constraint::OneOf {
                    values: vec![simd_json::json!("allow"), simd_json::json!("deny")],
                }],
                read_only: false,
                read_only_when: Some(ReadOnlyCondition {
                    property: "sealed".into(),
                    value: "true".into(),
                }),
            },
        );
        fields.insert(
            "tools_consulted".to_string(),
            FieldSchema {
                field_type: FieldType::Array(Box::new(FieldType::Object(nested_fields))),
                required: false,
                description: "Tools touched by the episode".into(),
                default: None,
                example: None,
                constraints: vec![Constraint::Min { value: 1.0 }],
                read_only: true,
                read_only_when: None,
            },
        );

        let schema = PluginSchema {
            name: "ctl-plane-chatbot".into(),
            category: "accountability".into(),
            version: "1.0.0".into(),
            description: "Human reviewable reasoning episodes".into(),
            display_name: None,
            fields,
            field_classifications: Default::default(),
            semantic_subtype_taxonomy: None,
            field_labels: None,
            public_state: Default::default(),
            field_writes: std::collections::HashMap::new(),
            duplex_streams: std::collections::HashMap::new(),
            dependencies: vec!["op-grpc-bridge".into(), "op-state-store".into()],
            example: None,
            immutable_paths: vec!["/episode_id".into()],
            tags: vec!["audit".into(), "pii".into()],
            dialect: op_state_store::DEFAULT_SCHEMA_DIALECT.into(),
            mutation_index: Some(7),
            subids: std::collections::HashMap::new(),
            org: None,
            methods: std::collections::HashMap::new(),
            capabilities: std::collections::HashMap::new(),
            purpose: Default::default(),
            capability_grants: std::collections::HashMap::new(),
            signals: vec![],
            guarantees: op_state_store::PluginCapabilities::default(),
        };

        let rendered = render_schema_embedding_text(&schema);

        assert!(rendered.contains("schema_name: ctl-plane-chatbot"));
        assert!(rendered.contains("schema_category: accountability"));
        assert!(rendered.contains("schema_tags: audit, pii"));
        assert!(rendered.contains("immutable_paths: /episode_id"));
        assert!(rendered.contains("dependencies: op-grpc-bridge, op-state-store"));
        assert!(rendered.contains(
            "field outcome_class: type=enum<deny|allow>, required=true, read_only=false, description=Outcome bucket"
        ));
        assert!(rendered.contains("field outcome_class read_only_when: sealed=true"));
        assert!(rendered.contains("field tools_consulted: type=array<object<alpha|beta>>"));
    }
}
