//! Qdrant vector search engine plugin — GB.Qdrant.
//!
//! Schema derived from Qdrant's official OpenAPI spec
//! (qdrant/qdrant/docs/redoc/master/openapi.json). Fields mirror the
//! `CollectionInfo`, `CollectionConfig`, `VectorParams`, `HnswConfig`,
//! `OptimizersConfig`, and `CollectionStatus` schemas defined there.

use super::plugin_scaffold_helpers::method_decl_from_schemars_with_output;
use anyhow::{Context, Result};
use async_trait::async_trait;
use op_state::{
    ApplyResult, Checkpoint, DiffMetadata, PluginCapabilities, StateAction, StateDiff, StatePlugin,
};
use op_state_store::{PluginSchema, SideEffect};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use simd_json::OwnedValue as Value;
use std::time::Duration;

// =============================================================================
// PLUGIN ENTRY: identity and typed schema seed
// =============================================================================

const PLUGIN_NAME: &str = "qdrant";
const PLUGIN_VERSION: &str = "2.0.0";
const PLUGIN_CATEGORY: &str = "data";
const PLUGIN_DESCRIPTION: &str =
    "Qdrant vector search engine — collections, vector config, HNSW, optimizers";
const PLUGIN_DISPLAY_NAME: &str = "GB.Qdrant";

const DEFAULT_QDRANT_HTTP_ENDPOINT: &str = "http://127.0.0.1:6333";
const DEFAULT_QDRANT_GRPC_ENDPOINT: &str = "http://127.0.0.1:6334";

// ── State structs with schemars::JsonSchema ──────────────────────────────────

/// Qdrant collection info — mirrors `CollectionInfo` from the OpenAPI spec.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct QdrantCollectionInfo {
    pub name: String,
    pub status: String,
    pub optimizer_status: String,
    #[serde(default)]
    pub points_count: Option<u64>,
    #[serde(default)]
    pub indexed_vectors_count: Option<u64>,
    pub segments_count: u64,
    pub config: QdrantCollectionConfig,
    pub payload_schema: serde_json::Value,
}

/// Mirrors `CollectionConfig` from the OpenAPI spec.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct QdrantCollectionConfig {
    pub params: QdrantCollectionParams,
    pub hnsw_config: QdrantHnswConfig,
    pub optimizer_config: QdrantOptimizersConfig,
    #[serde(default)]
    pub quantization_config: Option<String>,
    #[serde(default)]
    pub wal_config: Option<serde_json::Value>,
    #[serde(default)]
    pub strict_mode_config: Option<serde_json::Value>,
    #[serde(default)]
    pub metadata: Option<serde_json::Value>,
}

/// Mirrors `CollectionParams` + `VectorsConfig` from the OpenAPI spec.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct QdrantCollectionParams {
    pub vectors: QdrantVectorParams,
    #[serde(default)]
    pub shard_number: Option<u32>,
    #[serde(default)]
    pub replication_factor: Option<u32>,
    #[serde(default)]
    pub write_consistency_factor: Option<u32>,
    #[serde(default)]
    pub read_fan_out_factor: Option<u32>,
    #[serde(default)]
    pub on_disk_payload: Option<bool>,
    #[serde(default)]
    pub sparse_vectors: Option<serde_json::Value>,
}

/// Mirrors `VectorParams` from the OpenAPI spec.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct QdrantVectorParams {
    pub size: u64,
    pub distance: String,
    #[serde(default)]
    pub hnsw_config: Option<serde_json::Value>,
    #[serde(default)]
    pub quantization_config: Option<String>,
    #[serde(default)]
    pub on_disk: Option<bool>,
    #[serde(default)]
    pub datatype: Option<String>,
    #[serde(default)]
    pub multivector_config: Option<serde_json::Value>,
}

/// Mirrors `HnswConfig` from the OpenAPI spec.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct QdrantHnswConfig {
    pub m: u32,
    pub ef_construct: u32,
    pub full_scan_threshold: u32,
    pub max_indexing_threads: u32,
    #[serde(default)]
    pub on_disk: Option<bool>,
    #[serde(default)]
    pub payload_m: Option<u32>,
    #[serde(default)]
    pub m0: Option<u32>,
}

/// Mirrors `OptimizersConfig` from the OpenAPI spec.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct QdrantOptimizersConfig {
    pub deleted_threshold: f64,
    pub vacuum_min_vector_number: u64,
    pub default_segment_number: u32,
    pub max_segment_size: u64,
    pub flush_interval_sec: u64,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub indexing_threshold: Option<u64>,
}

/// Top-level Qdrant plugin state.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[schemars(extend("x-oscal-category" = "data"))]
pub struct QdrantState {
    pub version: String,
    pub title: String,
    pub commit: String,
    pub http_endpoint: String,
    pub grpc_endpoint: String,
    pub collections: Vec<QdrantCollectionInfo>,
    #[serde(default)]
    pub cluster_status: Option<serde_json::Value>,
    #[serde(default)]
    pub telemetry: Option<serde_json::Value>,
}

// ── Method input types ───────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct CreateCollectionInput {
    pub name: String,
    pub vectors_config: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct DeleteCollectionInput {
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ListCollectionsInput {}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct UpsertPointsInput {
    pub collection_name: String,
    pub points: Vec<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SearchPointsInput {
    pub collection_name: String,
    pub vector: Vec<f32>,
    pub limit: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct DeletePointsInput {
    pub collection_name: String,
    pub points: Vec<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ScrollPointsInput {
    pub collection_name: String,
    pub limit: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct CreateSnapshotInput {
    pub collection_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ListSnapshotsInput {
    pub collection_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct CreatePayloadIndexInput {
    pub collection_name: String,
    pub field_name: String,
    pub field_schema: serde_json::Value,
}

// ── Method output types ──────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ListCollectionsOutput {
    pub collections: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SearchPointsOutput {
    pub results: Vec<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ScrollPointsOutput {
    pub points: Vec<serde_json::Value>,
    pub next_page_offset: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ListSnapshotsOutput {
    pub snapshots: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct CollectionMutationOutput {
    pub status: String,
    pub result: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct OperationMutationOutput {
    pub status: String,
    pub operation_id: u64,
    pub operation_status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SnapshotDescription {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ebcae2d22c2d88217ebb75fd450927b2af498001f7c03fcaa01e9384ddfb4866","unstructured":"yes"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"f6cf83ae85e440079f73b46d62aca13c05199a5cb4d94b166452b91f17ed0b23","unstructured":"no"} */ pub size: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"85e23e921c0b76c9bbb1e55b6a4302df571d9b3c977cfbd5693f7e792d6dd3fa","unstructured":"yes"} */ /// Preserve provider absence; do not synthesize a timestamp.
    #[serde(default)]
    pub creation_time: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"bd330abc25cc42e1160d171483fa743fb21688e2a94dbaf26bb2554d668b89e3","unstructured":"yes"} */ #[serde(default)]
    pub checksum: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct CreateSnapshotOutput {
    pub status: String,
    pub snapshot: SnapshotDescription,
}

struct QdrantHttpClient {
    client: reqwest::Client,
    base: String,
    api_key: Option<String>,
}

impl QdrantHttpClient {
    fn new() -> Result<Self> {
        Self::with_base(QdrantPlugin::http_endpoint())
    }

    fn with_base(endpoint: String) -> Result<Self> {
        let base = endpoint.trim_end_matches('/').to_string();
        let parsed = reqwest::Url::parse(&base).context("invalid QDRANT_HTTP_URL")?;
        anyhow::ensure!(
            matches!(parsed.scheme(), "http" | "https"),
            "QDRANT_HTTP_URL must use http or https"
        );
        anyhow::ensure!(
            parsed.username().is_empty() && parsed.password().is_none(),
            "QDRANT_HTTP_URL must not contain userinfo"
        );
        anyhow::ensure!(
            parsed.query().is_none() && parsed.fragment().is_none(),
            "QDRANT_HTTP_URL must not contain query or fragment"
        );
        Ok(Self {
            client: reqwest::Client::builder()
                .timeout(Duration::from_secs(30))
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .context("build Qdrant HTTP client")?,
            base,
            api_key: std::env::var("QDRANT_API_KEY")
                .ok()
                .filter(|v| !v.is_empty()),
        })
    }

    fn collection_segment(name: &str) -> Result<&str> {
        anyhow::ensure!(
            !name.is_empty() && name != "." && name != "..",
            "collection name must be a concrete segment"
        );
        anyhow::ensure!(name.len() <= 255, "collection name is too long");
        anyhow::ensure!(
            name.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b)),
            "collection name contains unsafe path characters"
        );
        Ok(name)
    }

    async fn request(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<serde_json::Value>,
        wait: bool,
    ) -> Result<serde_json::Value> {
        let mut url = format!("{}{}", self.base, path);
        if wait {
            url.push_str(if path.contains('?') {
                "&wait=true"
            } else {
                "?wait=true"
            });
        }
        let mut request = self
            .client
            .request(method, url)
            .header(reqwest::header::ACCEPT, "application/json");
        if let Some(key) = &self.api_key {
            request = request.header("api-key", key);
        }
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request.send().await.context("Qdrant HTTP request")?;
        let status = response.status();
        let payload: serde_json::Value = response.json().await.context("decode Qdrant response")?;
        anyhow::ensure!(
            status.is_success(),
            "Qdrant returned HTTP {}: {}",
            status,
            payload
        );
        anyhow::ensure!(
            payload.get("status").and_then(|v| v.as_str()) == Some("ok"),
            "Qdrant returned unsuccessful response: {}",
            payload
        );
        Ok(payload)
    }

    fn collection_mutation(payload: serde_json::Value) -> Result<serde_json::Value> {
        let result = payload
            .get("result")
            .context("Qdrant collection mutation omitted result")?
            .as_bool()
            .context("Qdrant collection mutation result is not boolean")?;
        Ok(serde_json::to_value(CollectionMutationOutput {
            status: payload["status"]
                .as_str()
                .context("Qdrant response omitted status")?
                .to_string(),
            result,
        })?)
    }

    fn operation_mutation(payload: serde_json::Value) -> Result<serde_json::Value> {
        let result = payload
            .get("result")
            .context("Qdrant operation omitted result")?;
        Ok(serde_json::to_value(OperationMutationOutput {
            status: payload["status"]
                .as_str()
                .context("Qdrant response omitted status")?
                .to_string(),
            operation_id: result["operation_id"]
                .as_u64()
                .context("Qdrant operation omitted operation_id")?,
            operation_status: result["status"]
                .as_str()
                .context("Qdrant operation omitted status")?
                .to_string(),
        })?)
    }

    fn snapshot_mutation(payload: serde_json::Value) -> Result<serde_json::Value> {
        let snapshot: SnapshotDescription = serde_json::from_value(
            payload
                .get("result")
                .cloned()
                .context("Qdrant snapshot omitted result")?,
        )
        .context("invalid Qdrant snapshot description")?;
        Ok(serde_json::to_value(CreateSnapshotOutput {
            status: payload["status"]
                .as_str()
                .context("Qdrant response omitted status")?
                .to_string(),
            snapshot,
        })?)
    }
}

pub async fn dispatch_qdrant_method(
    method: &str,
    args: &serde_json::Value,
) -> Result<serde_json::Value> {
    let client = QdrantHttpClient::new()?;
    dispatch_qdrant_method_with_client(&client, method, args).await
}

/// Upsert points through the existing Qdrant HTTP client (`QDRANT_HTTP_URL` /
/// `QDRANT_API_KEY`). Creates a Cosine collection of `vector_dim` when missing.
pub async fn upsert_points_http(
    collection_name: &str,
    vector_dim: u64,
    points: Vec<serde_json::Value>,
) -> Result<()> {
    let client = QdrantHttpClient::new()?;
    let name = QdrantHttpClient::collection_segment(collection_name)?;
    let listed = client
        .request(reqwest::Method::GET, "/collections", None, false)
        .await?;
    let exists = listed["result"]["collections"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|item| item["name"].as_str() == Some(name));
    if !exists {
        let created = client
            .request(
                reqwest::Method::PUT,
                &format!("/collections/{name}"),
                Some(serde_json::json!({
                    "vectors": {"size": vector_dim, "distance": "Cosine"}
                })),
                true,
            )
            .await;
        if let Err(error) = created {
            let message = error.to_string();
            anyhow::ensure!(
                message.contains("already exists")
                    || message.contains("AlreadyExists")
                    || message.contains("409"),
                "create Qdrant collection {name}: {error}"
            );
        }
    }
    client
        .request(
            reqwest::Method::PUT,
            &format!("/collections/{name}/points"),
            Some(serde_json::json!({"points": points})),
            true,
        )
        .await?;
    Ok(())
}

/// Read the real, current Qdrant state (root info + every collection's full
/// detail) for publication into the SHM projection. Used by the bridge's
/// typed dispatch, which has no other way to observe this plugin's live
/// state — the per-method responses above are each a narrow slice, not the
/// plugin's full state.
pub async fn current_state(collection_prefix: Option<&str>) -> Result<QdrantState> {
    let client = QdrantHttpClient::new()?;
    let root = client
        .request(reqwest::Method::GET, "", None, false)
        .await?;
    let list = client
        .request(reqwest::Method::GET, "/collections", None, false)
        .await?;
    let names = list["result"]["collections"]
        .as_array()
        .context("Qdrant collections result is not an array")?
        .iter()
        .map(|v| {
            v["name"]
                .as_str()
                .map(str::to_string)
                .context("Qdrant collection item omitted name")
        })
        .collect::<Result<Vec<_>>>()?;

    let mut collections = Vec::with_capacity(names.len());
    for name in &names {
        if collection_prefix.is_some_and(|prefix| !name.starts_with(prefix)) {
            continue;
        }
        let segment = QdrantHttpClient::collection_segment(name)?;
        let detail = client
            .request(
                reqwest::Method::GET,
                &format!("/collections/{segment}"),
                None,
                false,
            )
            .await?;
        let mut info: QdrantCollectionInfo = serde_json::from_value(detail["result"].clone())
            .with_context(|| format!("decode collection info for '{name}'"))?;
        info.name = name.clone();
        collections.push(info);
    }

    Ok(QdrantState {
        version: root["version"]
            .as_str()
            .context("Qdrant root info omitted version")?
            .to_owned(),
        title: root["title"]
            .as_str()
            .context("Qdrant root info omitted title")?
            .to_owned(),
        commit: root["commit"]
            .as_str()
            .context("Qdrant root info omitted commit")?
            .to_owned(),
        http_endpoint: QdrantPlugin::http_endpoint(),
        grpc_endpoint: QdrantPlugin::grpc_endpoint(),
        collections,
        cluster_status: None,
        telemetry: None,
    })
}

async fn dispatch_qdrant_method_with_client(
    client: &QdrantHttpClient,
    method: &str,
    args: &serde_json::Value,
) -> Result<serde_json::Value> {
    match method {
        "create_collection" => {
            let i: CreateCollectionInput = serde_json::from_value(args.clone())
                .context("invalid create_collection arguments")?;
            let name = QdrantHttpClient::collection_segment(&i.name)?;
            QdrantHttpClient::collection_mutation(
                client
                    .request(
                        reqwest::Method::PUT,
                        &format!("/collections/{name}"),
                        Some(serde_json::json!({"vectors": i.vectors_config})),
                        true,
                    )
                    .await?,
            )
        }
        "delete_collection" => {
            let i: DeleteCollectionInput = serde_json::from_value(args.clone())
                .context("invalid delete_collection arguments")?;
            let name = QdrantHttpClient::collection_segment(&i.name)?;
            QdrantHttpClient::collection_mutation(
                client
                    .request(
                        reqwest::Method::DELETE,
                        &format!("/collections/{name}"),
                        None,
                        true,
                    )
                    .await?,
            )
        }
        "list_collections" => {
            let p = client
                .request(reqwest::Method::GET, "/collections", None, false)
                .await?;
            let collections = p["result"]["collections"]
                .as_array()
                .context("Qdrant collections result is not an array")?
                .iter()
                .map(|v| {
                    v["name"]
                        .as_str()
                        .map(str::to_string)
                        .context("Qdrant collection item omitted name")
                })
                .collect::<Result<Vec<_>>>()?;
            Ok(serde_json::to_value(ListCollectionsOutput { collections })?)
        }
        "upsert_points" => {
            let i: UpsertPointsInput =
                serde_json::from_value(args.clone()).context("invalid upsert_points arguments")?;
            let name = QdrantHttpClient::collection_segment(&i.collection_name)?;
            QdrantHttpClient::operation_mutation(
                client
                    .request(
                        reqwest::Method::PUT,
                        &format!("/collections/{name}/points"),
                        Some(serde_json::json!({"points": i.points})),
                        true,
                    )
                    .await?,
            )
        }
        "search_points" => {
            let i: SearchPointsInput =
                serde_json::from_value(args.clone()).context("invalid search_points arguments")?;
            let name = QdrantHttpClient::collection_segment(&i.collection_name)?;
            let p = client
                .request(
                    reqwest::Method::POST,
                    &format!("/collections/{name}/points/search"),
                    Some(serde_json::json!({"vector": i.vector, "limit": i.limit})),
                    false,
                )
                .await?;
            Ok(serde_json::to_value(SearchPointsOutput {
                results: p["result"]
                    .as_array()
                    .context("Qdrant search result is not an array")?
                    .clone(),
            })?)
        }
        "delete_points" => {
            let i: DeletePointsInput =
                serde_json::from_value(args.clone()).context("invalid delete_points arguments")?;
            let name = QdrantHttpClient::collection_segment(&i.collection_name)?;
            QdrantHttpClient::operation_mutation(
                client
                    .request(
                        reqwest::Method::POST,
                        &format!("/collections/{name}/points/delete"),
                        Some(serde_json::json!({"points": i.points})),
                        true,
                    )
                    .await?,
            )
        }
        "scroll_points" => {
            let i: ScrollPointsInput =
                serde_json::from_value(args.clone()).context("invalid scroll_points arguments")?;
            let name = QdrantHttpClient::collection_segment(&i.collection_name)?;
            let p = client
                .request(
                    reqwest::Method::POST,
                    &format!("/collections/{name}/points/scroll"),
                    Some(serde_json::json!({"limit": i.limit})),
                    false,
                )
                .await?;
            let r = &p["result"];
            Ok(serde_json::to_value(ScrollPointsOutput {
                points: r["points"]
                    .as_array()
                    .cloned()
                    .context("Qdrant scroll points result is not an array")?,
                next_page_offset: r.get("next_page_offset").cloned().filter(|v| !v.is_null()),
            })?)
        }
        "create_snapshot" => {
            let i: CreateSnapshotInput = serde_json::from_value(args.clone())
                .context("invalid create_snapshot arguments")?;
            let name = QdrantHttpClient::collection_segment(&i.collection_name)?;
            QdrantHttpClient::snapshot_mutation(
                client
                    .request(
                        reqwest::Method::POST,
                        &format!("/collections/{name}/snapshots"),
                        None,
                        true,
                    )
                    .await?,
            )
        }
        "list_snapshots" => {
            let i: ListSnapshotsInput =
                serde_json::from_value(args.clone()).context("invalid list_snapshots arguments")?;
            let name = QdrantHttpClient::collection_segment(&i.collection_name)?;
            let p = client
                .request(
                    reqwest::Method::GET,
                    &format!("/collections/{name}/snapshots"),
                    None,
                    false,
                )
                .await?;
            let snapshots = p["result"]
                .as_array()
                .context("Qdrant snapshots result is not an array")?
                .iter()
                .map(|v| {
                    v["name"]
                        .as_str()
                        .map(str::to_string)
                        .context("Qdrant collection item omitted name")
                })
                .collect::<Result<Vec<_>>>()?;
            Ok(serde_json::to_value(ListSnapshotsOutput { snapshots })?)
        }
        "create_payload_index" => {
            let i: CreatePayloadIndexInput = serde_json::from_value(args.clone())
                .context("invalid create_payload_index arguments")?;
            let name = QdrantHttpClient::collection_segment(&i.collection_name)?;
            QdrantHttpClient::operation_mutation(client.request(reqwest::Method::PUT, &format!("/collections/{name}/index"), Some(serde_json::json!({"field_name": i.field_name, "field_schema": i.field_schema})), true).await?)
        }
        _ => anyhow::bail!(
            "unknown Qdrant method '{}'; no canonical backend dispatch",
            method
        ),
    }
}

// =============================================================================
// PLUGIN BODY: D-Bus-backed behavior only
// =============================================================================

pub struct QdrantPlugin;

impl Default for QdrantPlugin {
    fn default() -> Self {
        Self
    }
}

impl QdrantPlugin {
    pub fn new() -> Self {
        Self
    }

    fn http_endpoint() -> String {
        std::env::var("QDRANT_HTTP_URL")
            .unwrap_or_else(|_| DEFAULT_QDRANT_HTTP_ENDPOINT.to_string())
    }

    fn grpc_endpoint() -> String {
        std::env::var("QDRANT_GRPC_URL")
            .unwrap_or_else(|_| DEFAULT_QDRANT_GRPC_ENDPOINT.to_string())
    }

    pub(crate) fn exemplar_state() -> QdrantState {
        QdrantState {
            version: "1.18.2".to_string(),
            title: "qdrant - vector search engine".to_string(),
            commit: String::new(),
            http_endpoint: Self::http_endpoint(),
            grpc_endpoint: Self::grpc_endpoint(),
            collections: vec![QdrantCollectionInfo {
                name: "example_collection".to_string(),
                status: "green".to_string(),
                optimizer_status: "ok".to_string(),
                points_count: Some(0),
                indexed_vectors_count: Some(0),
                segments_count: 0,
                config: QdrantCollectionConfig {
                    params: QdrantCollectionParams {
                        vectors: QdrantVectorParams {
                            size: 1024,
                            distance: "Cosine".to_string(),
                            hnsw_config: None,
                            quantization_config: None,
                            on_disk: Some(false),
                            datatype: Some("float32".to_string()),
                            multivector_config: None,
                        },
                        shard_number: Some(1),
                        replication_factor: Some(1),
                        write_consistency_factor: Some(1),
                        read_fan_out_factor: None,
                        on_disk_payload: Some(false),
                        sparse_vectors: None,
                    },
                    hnsw_config: QdrantHnswConfig {
                        m: 16,
                        ef_construct: 100,
                        full_scan_threshold: 10000,
                        max_indexing_threads: 0,
                        on_disk: Some(false),
                        payload_m: None,
                        m0: None,
                    },
                    optimizer_config: QdrantOptimizersConfig {
                        deleted_threshold: 0.2,
                        vacuum_min_vector_number: 1000,
                        default_segment_number: 0,
                        max_segment_size: 200_000,
                        flush_interval_sec: 10,
                        indexing_threshold: Some(20000),
                    },
                    quantization_config: None,
                    wal_config: None,
                    strict_mode_config: None,
                    metadata: None,
                },
                payload_schema: serde_json::json!({}),
            }],
            cluster_status: None,
            telemetry: None,
        }
    }
}

#[async_trait]
impl StatePlugin for QdrantPlugin {
    fn name(&self) -> &str {
        PLUGIN_NAME
    }

    fn version(&self) -> &str {
        PLUGIN_VERSION
    }

    fn schema(&self) -> Option<PluginSchema> {
        let mut schema = qdrant_schema();
        super::common::oscal::ensure_category_metadata_fields(&mut schema);
        Some(schema.subsidiary(|capability| {
            matches!(
                capability,
                "cap.data.qdrant.collection.create@v1"
                    | "cap.data.qdrant.collection.delete@v1"
                    | "cap.data.qdrant.collection.list@v1"
                    | "cap.data.qdrant.payload-index.create@v1"
                    | "cap.data.qdrant.point.delete@v1"
                    | "cap.data.qdrant.point.scroll@v1"
                    | "cap.data.qdrant.point.search@v1"
                    | "cap.data.qdrant.point.upsert@v1"
                    | "cap.data.qdrant.snapshot.create@v1"
                    | "cap.data.qdrant.snapshot.list@v1"
            )
        }))
    }

    async fn calculate_diff(&self, _current: &Value, _desired: &Value) -> Result<StateDiff> {
        Ok(StateDiff {
            plugin: PLUGIN_NAME.to_string(),
            actions: vec![],
            metadata: DiffMetadata {
                timestamp: chrono::Utc::now().timestamp(),
                current_hash: String::new(),
                desired_hash: String::new(),
            },
        })
    }

    async fn apply_state(&self, _diff: &StateDiff) -> Result<ApplyResult> {
        Ok(ApplyResult {
            success: true,
            changes_applied: vec![],
            errors: vec![],
            checkpoint: None,
        })
    }

    async fn verify_state(&self, _desired: &Value) -> Result<bool> {
        Ok(true)
    }

    async fn create_checkpoint(&self) -> Result<Checkpoint> {
        Ok(Checkpoint {
            id: uuid::Uuid::new_v4().to_string(),
            plugin: PLUGIN_NAME.to_string(),
            timestamp: chrono::Utc::now().timestamp(),
            state_snapshot: simd_json::json!(null),
            backend_checkpoint: None,
        })
    }

    async fn rollback(&self, _checkpoint: &Checkpoint) -> Result<()> {
        Ok(())
    }

    fn capabilities(&self) -> PluginCapabilities {
        PluginCapabilities {
            supports_rollback: false,
            supports_checkpoints: true,
            supports_verification: true,
            atomic_operations: false,
        }
    }
}

// =============================================================================
// PLUGIN EXIT: publish the single PluginSchema contract
// =============================================================================

pub(crate) fn qdrant_schema() -> PluginSchema {
    let root = serde_json::to_value(schemars::schema_for!(QdrantState))
        .expect("schemars schema serializes to JSON");
    let mut schema = super::schemars_adapter::plugin_schema_from_json(
        PLUGIN_NAME,
        PLUGIN_VERSION,
        PLUGIN_DESCRIPTION,
        &root,
    );
    schema.category = PLUGIN_CATEGORY.to_string();
    if let Ok(defaults) = simd_json::serde::to_owned_value(QdrantPlugin::exemplar_state()) {
        super::schemars_adapter::apply_state_defaults(&mut schema, &defaults);
    }
    schema.display_name = Some(PLUGIN_DISPLAY_NAME.to_string());
    schema.subids.insert(
        "__schema__".to_string(),
        "sch.software.plugin.qdrant.schema@v1".to_string(),
    );
    schema.subids.insert(
        "version".to_string(),
        "obs.software.plugin.qdrant.version@v1".to_string(),
    );
    schema.subids.insert(
        "title".to_string(),
        "obs.software.plugin.qdrant.title@v1".to_string(),
    );
    schema.subids.insert(
        "commit".to_string(),
        "obs.software.plugin.qdrant.commit@v1".to_string(),
    );
    schema.subids.insert(
        "http_endpoint".to_string(),
        "src.software.plugin.qdrant.http-endpoint@v1".to_string(),
    );
    schema.subids.insert(
        "grpc_endpoint".to_string(),
        "src.software.plugin.qdrant.grpc-endpoint@v1".to_string(),
    );
    schema.subids.insert(
        "collections".to_string(),
        "obs.software.plugin.qdrant.collections@v1".to_string(),
    );
    schema.subids.insert(
        "cluster_status".to_string(),
        "obs.software.plugin.qdrant.cluster-status@v1".to_string(),
    );
    schema.subids.insert(
        "telemetry".to_string(),
        "obs.software.plugin.qdrant.telemetry@v1".to_string(),
    );

    schema.methods.insert(
        "create_collection".to_string(),
        method_decl_from_schemars_with_output::<CreateCollectionInput, CollectionMutationOutput>(
            "create_collection",
            SideEffect::Mutation,
            false,
            "cap.data.qdrant.collection.create@v1",
            "mut.data.qdrant.collection.create@v1",
        ),
    );
    schema.methods.insert(
        "delete_collection".to_string(),
        method_decl_from_schemars_with_output::<DeleteCollectionInput, CollectionMutationOutput>(
            "delete_collection",
            SideEffect::Mutation,
            false,
            "cap.data.qdrant.collection.delete@v1",
            "mut.data.qdrant.collection.delete@v1",
        ),
    );
    schema.methods.insert(
        "list_collections".to_string(),
        method_decl_from_schemars_with_output::<ListCollectionsInput, ListCollectionsOutput>(
            "list_collections",
            SideEffect::Read,
            true,
            "cap.data.qdrant.collection.list@v1",
            "obs.data.qdrant.collection.list@v1",
        ),
    );
    schema.methods.insert(
        "upsert_points".to_string(),
        method_decl_from_schemars_with_output::<UpsertPointsInput, OperationMutationOutput>(
            "upsert_points",
            SideEffect::Mutation,
            false,
            "cap.data.qdrant.point.upsert@v1",
            "mut.data.qdrant.point.upsert@v1",
        ),
    );
    schema.methods.insert(
        "search_points".to_string(),
        method_decl_from_schemars_with_output::<SearchPointsInput, SearchPointsOutput>(
            "search_points",
            SideEffect::Read,
            true,
            "cap.data.qdrant.point.search@v1",
            "obs.data.qdrant.point.search@v1",
        ),
    );
    schema.methods.insert(
        "delete_points".to_string(),
        method_decl_from_schemars_with_output::<DeletePointsInput, OperationMutationOutput>(
            "delete_points",
            SideEffect::Mutation,
            false,
            "cap.data.qdrant.point.delete@v1",
            "mut.data.qdrant.point.delete@v1",
        ),
    );
    schema.methods.insert(
        "scroll_points".to_string(),
        method_decl_from_schemars_with_output::<ScrollPointsInput, ScrollPointsOutput>(
            "scroll_points",
            SideEffect::Read,
            true,
            "cap.data.qdrant.point.scroll@v1",
            "obs.data.qdrant.point.scroll@v1",
        ),
    );
    schema.methods.insert(
        "create_snapshot".to_string(),
        method_decl_from_schemars_with_output::<CreateSnapshotInput, CreateSnapshotOutput>(
            "create_snapshot",
            SideEffect::Mutation,
            false,
            "cap.data.qdrant.snapshot.create@v1",
            "mut.data.qdrant.snapshot.create@v1",
        ),
    );
    schema.methods.insert(
        "list_snapshots".to_string(),
        method_decl_from_schemars_with_output::<ListSnapshotsInput, ListSnapshotsOutput>(
            "list_snapshots",
            SideEffect::Read,
            true,
            "cap.data.qdrant.snapshot.list@v1",
            "obs.data.qdrant.snapshot.list@v1",
        ),
    );
    schema.methods.insert(
        "create_payload_index".to_string(),
        method_decl_from_schemars_with_output::<CreatePayloadIndexInput, OperationMutationOutput>(
            "create_payload_index",
            SideEffect::Mutation,
            false,
            "cap.data.qdrant.payload-index.create@v1",
            "mut.data.qdrant.payload-index.create@v1",
        ),
    );

    schema.capabilities.insert(
        "cap.data.qdrant.collection.create@v1".to_string(),
        op_state_store::CapabilityDecl {
            id: "cap.data.qdrant.collection.create@v1".to_string(),
            description: "Grants: create_collection.".to_string(),
        },
    );
    schema.capabilities.insert(
        "cap.data.qdrant.collection.delete@v1".to_string(),
        op_state_store::CapabilityDecl {
            id: "cap.data.qdrant.collection.delete@v1".to_string(),
            description: "Grants: delete_collection.".to_string(),
        },
    );
    schema.capabilities.insert(
        "cap.data.qdrant.collection.list@v1".to_string(),
        op_state_store::CapabilityDecl {
            id: "cap.data.qdrant.collection.list@v1".to_string(),
            description: "Grants: list_collections.".to_string(),
        },
    );
    schema.capabilities.insert(
        "cap.data.qdrant.point.upsert@v1".to_string(),
        op_state_store::CapabilityDecl {
            id: "cap.data.qdrant.point.upsert@v1".to_string(),
            description: "Grants: upsert_points.".to_string(),
        },
    );
    schema.capabilities.insert(
        "cap.data.qdrant.point.search@v1".to_string(),
        op_state_store::CapabilityDecl {
            id: "cap.data.qdrant.point.search@v1".to_string(),
            description: "Grants: search_points.".to_string(),
        },
    );
    schema.capabilities.insert(
        "cap.data.qdrant.point.delete@v1".to_string(),
        op_state_store::CapabilityDecl {
            id: "cap.data.qdrant.point.delete@v1".to_string(),
            description: "Grants: delete_points.".to_string(),
        },
    );
    schema.capabilities.insert(
        "cap.data.qdrant.point.scroll@v1".to_string(),
        op_state_store::CapabilityDecl {
            id: "cap.data.qdrant.point.scroll@v1".to_string(),
            description: "Grants: scroll_points.".to_string(),
        },
    );
    schema.capabilities.insert(
        "cap.data.qdrant.snapshot.create@v1".to_string(),
        op_state_store::CapabilityDecl {
            id: "cap.data.qdrant.snapshot.create@v1".to_string(),
            description: "Grants: create_snapshot.".to_string(),
        },
    );
    schema.capabilities.insert(
        "cap.data.qdrant.snapshot.list@v1".to_string(),
        op_state_store::CapabilityDecl {
            id: "cap.data.qdrant.snapshot.list@v1".to_string(),
            description: "Grants: list_snapshots.".to_string(),
        },
    );
    schema.capabilities.insert(
        "cap.data.qdrant.payload-index.create@v1".to_string(),
        op_state_store::CapabilityDecl {
            id: "cap.data.qdrant.payload-index.create@v1".to_string(),
            description: "Grants: create_payload_index.".to_string(),
        },
    );

    schema
}

inventory::submit! {
    crate::default_registry::PluginReg::new(PLUGIN_NAME, |_ctx| std::sync::Arc::new(QdrantPlugin::new()))
}

#[cfg(test)]
#[path = "qdrant_native_tests.rs"]
mod native_qdrant_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn snapshot_creation_time_preserves_null_missing_and_strings() {
        for creation_time in [
            None,
            Some(serde_json::Value::Null),
            Some(serde_json::json!("2026-09-15T00:00:00Z")),
            Some(serde_json::json!("")),
        ] {
            let mut provider = serde_json::json!({"name": "fixture", "size": 8});
            if let Some(value) = &creation_time {
                provider["creation_time"] = value.clone();
            }
            let snapshot: SnapshotDescription = serde_json::from_value(provider).unwrap();
            let output = serde_json::to_value(snapshot).unwrap();
            assert_eq!(
                output.get("creation_time"),
                Some(&creation_time.unwrap_or(serde_json::Value::Null))
            );
            assert_eq!(output["name"], "fixture");
            assert_eq!(output["size"], 8);
        }
    }

    #[test]
    fn snapshot_creation_time_matches_the_plugin_method_schema() {
        let schema = qdrant_schema();
        assert_eq!(schema.version, PLUGIN_VERSION);
        let returns =
            serde_json::to_value(schema.methods["create_snapshot"].returns.as_ref().unwrap())
                .unwrap();
        let validator = jsonschema::validator_for(&returns).unwrap();
        for creation_time in [serde_json::Value::Null, serde_json::json!("provider-time")] {
            let output = serde_json::json!({
                "status": "ok",
                "snapshot": {"name": "fixture", "size": 8, "creation_time": creation_time}
            });
            assert!(validator.is_valid(&output));
            serde_json::from_value::<CreateSnapshotOutput>(output).unwrap();
        }
        let malformed = serde_json::json!({
            "status": "ok",
            "snapshot": {"name": "fixture", "size": 8, "creation_time": 42}
        });
        assert!(!validator.is_valid(&malformed));
        assert!(serde_json::from_value::<CreateSnapshotOutput>(malformed).is_err());
    }

    #[test]
    fn snapshot_list_contract_remains_a_list_of_names() {
        let schema = qdrant_schema();
        let returns =
            serde_json::to_value(schema.methods["list_snapshots"].returns.as_ref().unwrap())
                .unwrap();
        let validator = jsonschema::validator_for(&returns).unwrap();
        let output = serde_json::to_value(ListSnapshotsOutput {
            snapshots: vec!["fixture".to_string()],
        })
        .unwrap();
        assert!(validator.is_valid(&output));
        assert_eq!(output, serde_json::json!({"snapshots": ["fixture"]}));
        assert!(!validator.is_valid(&serde_json::json!({
            "snapshots": [{"name": "fixture", "size": 8, "creation_time": null}]
        })));
    }

    async fn invoke(method: &str, args: serde_json::Value) -> Result<serde_json::Value> {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
        let address = listener.local_addr()?;
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await?;
            let mut request = [0u8; 8192];
            let n = stream.read(&mut request).await?;
            let request = String::from_utf8_lossy(&request[..n]);
            let body = if request.contains("/points/search") {
                serde_json::json!({"result": [], "status": "ok"})
            } else if request.contains("/points/scroll") {
                serde_json::json!({"result": {"points": [], "next_page_offset": null}, "status": "ok"})
            } else if request.contains("/snapshots") && request.starts_with("POST") {
                serde_json::json!({"result": {"name":"demo-2026-01-01T00:00:00Z", "size":0, "creation_time":"2026-01-01T00:00:00Z", "checksum":null}, "status": "ok"})
            } else if request.contains("/points") || request.contains("/index") {
                serde_json::json!({"result": {"operation_id": 7, "status": "completed"}, "status": "ok"})
            } else if request.contains("/snapshots") && request.starts_with("GET") {
                serde_json::json!({"result": [], "status": "ok"})
            } else if request.starts_with("GET /collections ") {
                serde_json::json!({"result": {"collections": [{"name": "demo"}]}, "status": "ok"})
            } else {
                serde_json::json!({"result": true, "status": "ok"})
            };
            let encoded = body.to_string();
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                encoded.len(),
                encoded
            );
            stream.write_all(response.as_bytes()).await?;
            anyhow::Ok(())
        });
        let client = QdrantHttpClient::with_base(format!("http://{}", address))?;
        let result = dispatch_qdrant_method_with_client(&client, method, &args).await;
        server.await??;
        result
    }

    #[tokio::test]
    async fn all_declared_methods_use_typed_http_contracts() -> Result<()> {
        let calls = [
            (
                "create_collection",
                serde_json::json!({"name":"demo","vectors_config":{"size":4,"distance":"Cosine"}}),
            ),
            ("delete_collection", serde_json::json!({"name":"demo"})),
            ("list_collections", serde_json::json!({})),
            (
                "upsert_points",
                serde_json::json!({"collection_name":"demo","points":[]}),
            ),
            (
                "search_points",
                serde_json::json!({"collection_name":"demo","vector":[0.1],"limit":2}),
            ),
            (
                "delete_points",
                serde_json::json!({"collection_name":"demo","points":[]}),
            ),
            (
                "scroll_points",
                serde_json::json!({"collection_name":"demo","limit":2}),
            ),
            (
                "create_snapshot",
                serde_json::json!({"collection_name":"demo"}),
            ),
            (
                "list_snapshots",
                serde_json::json!({"collection_name":"demo"}),
            ),
            (
                "create_payload_index",
                serde_json::json!({"collection_name":"demo","field_name":"tenant","field_schema":"keyword"}),
            ),
        ];
        for (method, args) in calls {
            let output = invoke(method, args).await?;
            assert!(
                output.get("success").is_none(),
                "{method} must not use AckOutput"
            );
        }
        Ok(())
    }

    #[test]
    fn collection_names_cannot_escape_http_paths() {
        assert!(QdrantHttpClient::collection_segment("demo").is_ok());
        assert!(QdrantHttpClient::collection_segment(".").is_err());
        assert!(QdrantHttpClient::collection_segment("..").is_err());
        assert!(QdrantHttpClient::collection_segment("../secrets").is_err());
        assert!(QdrantHttpClient::collection_segment("demo/name").is_err());
    }

    #[test]
    fn endpoint_rejects_credentials_and_redirect_targets() {
        assert!(QdrantHttpClient::with_base("http://user:pass@127.0.0.1:6333".into()).is_err());
        assert!(QdrantHttpClient::with_base("http://127.0.0.1:6333/?token=x".into()).is_err());
        assert!(QdrantHttpClient::with_base("http://127.0.0.1:6333/#fragment".into()).is_err());
    }
}

// Source-owned Jev field context. Candidate classifications require review.
inventory::submit! {
    op_blob::field_context::PluginFieldContexts {
        plugin_id: "qdrant",
        contract_sha256: "fb4f06c4c397fa5944f67b70434af892025532a5ab3f8f38af2c4d6691d5bc29",
        annotations_json: r####"{
"group#ebcae2d22c2d88217ebb75fd450927b2af498001f7c03fcaa01e9384ddfb4866":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ebcae2d22c2d88217ebb75fd450927b2af498001f7c03fcaa01e9384ddfb4866","unstructured":"yes","targets":["method_result:create_snapshot#/methods/create_snapshot/returns/$defs/SnapshotDescription/properties/name"]},
"group#f6cf83ae85e440079f73b46d62aca13c05199a5cb4d94b166452b91f17ed0b23":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"f6cf83ae85e440079f73b46d62aca13c05199a5cb4d94b166452b91f17ed0b23","unstructured":"no","targets":["method_result:create_snapshot#/methods/create_snapshot/returns/$defs/SnapshotDescription/properties/size"]},
"group#85e23e921c0b76c9bbb1e55b6a4302df571d9b3c977cfbd5693f7e792d6dd3fa":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"85e23e921c0b76c9bbb1e55b6a4302df571d9b3c977cfbd5693f7e792d6dd3fa","unstructured":"yes","targets":["method_result:create_snapshot#/methods/create_snapshot/returns/$defs/SnapshotDescription/properties/creation_time"]},
"group#bd330abc25cc42e1160d171483fa743fb21688e2a94dbaf26bb2554d668b89e3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"bd330abc25cc42e1160d171483fa743fb21688e2a94dbaf26bb2554d668b89e3","unstructured":"yes","targets":["method_result:create_snapshot#/methods/create_snapshot/returns/$defs/SnapshotDescription/properties/checksum"]},
"group#51104123cd634851b25b5b5769f21eee3d7759481282663e62e1c466849963ea":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"51104123cd634851b25b5b5769f21eee3d7759481282663e62e1c466849963ea","unstructured":"yes","targets":["state#/fields/cluster_status"]},
"group#d13896d03c70fdca6dd87b8df943ecacf97c6eef85dee8d22e9045b91ee16b37":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d13896d03c70fdca6dd87b8df943ecacf97c6eef85dee8d22e9045b91ee16b37","unstructured":"yes","targets":["state#/fields/collections"]},
"group#a6a4fcdfeb63e205b294d29bd0f27fcd277a7a76293b6ae78b5b3e7ff0c8a8a9":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a6a4fcdfeb63e205b294d29bd0f27fcd277a7a76293b6ae78b5b3e7ff0c8a8a9","unstructured":"yes","targets":["state#/fields/collections/field_type/array"]},
"group#cf208c86980ad23f13c92e3ee06d29009607cc03bcc013ad570a02865811bf52":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"cf208c86980ad23f13c92e3ee06d29009607cc03bcc013ad570a02865811bf52","unstructured":"yes","targets":["state#/fields/collections/field_type/array/object/config"]},
"group#c0bb03214e1fc5fb2cd772e943fe567eedf02adf8269b0229ad2f1edffa29712":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"c0bb03214e1fc5fb2cd772e943fe567eedf02adf8269b0229ad2f1edffa29712","unstructured":"yes","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/hnsw_config"]},
"group#ddd1fdefddfc69bf46b5ea9786b1485bca47d7f66894bf5513033de8428c4cdb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"ddd1fdefddfc69bf46b5ea9786b1485bca47d7f66894bf5513033de8428c4cdb","unstructured":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/hnsw_config/field_type/object/ef_construct"]},
"group#d14dced5c7d0f0b680782c6f7f28f000c38fcd8ea54b5ac55ef220eb85cd5965":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"d14dced5c7d0f0b680782c6f7f28f000c38fcd8ea54b5ac55ef220eb85cd5965","unstructured":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/hnsw_config/field_type/object/full_scan_threshold"]},
"group#2ebcad44c0bb43650854a120b158c803cebc244a59e12636d84861275b4af245":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"2ebcad44c0bb43650854a120b158c803cebc244a59e12636d84861275b4af245","unstructured":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/hnsw_config/field_type/object/m"]},
"group#a5a84db60769c7e5e4f5c1fb8dc90dcee89fa6b9eecf349e7ad9a37e021c9c85":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"a5a84db60769c7e5e4f5c1fb8dc90dcee89fa6b9eecf349e7ad9a37e021c9c85","unstructured":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/hnsw_config/field_type/object/m0"]},
"group#b68c3ae24e61da90ccb480cb75bee245e254b6b7f5927856759618eab845a653":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"b68c3ae24e61da90ccb480cb75bee245e254b6b7f5927856759618eab845a653","unstructured":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/hnsw_config/field_type/object/max_indexing_threads"]},
"group#cd634bfdb1989444f7789dd9f7503f406124d42c2fe59a52929d7af24594b5b0":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"cd634bfdb1989444f7789dd9f7503f406124d42c2fe59a52929d7af24594b5b0","unstructured":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/hnsw_config/field_type/object/on_disk"]},
"group#7230a20ef3ebd4cef79619a22162fd687b52c3cbcc7d43abe313aafb23c1e413":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"7230a20ef3ebd4cef79619a22162fd687b52c3cbcc7d43abe313aafb23c1e413","unstructured":"unresolved","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/hnsw_config/field_type/object/payload_m"]},
"group#ac9e69ba91cf9789627dfc0fc6ed07b37501fe05b0f2da4702bcb719f22d94da":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ac9e69ba91cf9789627dfc0fc6ed07b37501fe05b0f2da4702bcb719f22d94da","unstructured":"yes","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/metadata"]},
"group#396ad87824af49c4979502ef83ecd78804cce0251b6acb7e13ae71128070855e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"396ad87824af49c4979502ef83ecd78804cce0251b6acb7e13ae71128070855e","unstructured":"yes","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/optimizer_config"]},
"group#156a777aa7b647396f083822e8c93b0571cc9e03c5b33358ffbd036c3938ce86":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"156a777aa7b647396f083822e8c93b0571cc9e03c5b33358ffbd036c3938ce86","unstructured":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/optimizer_config/field_type/object/default_segment_number"]},
"group#7aa4db142b24dd1759a6137c5bc46bb0a1b3bc541425fb31563d8fc20fbe863f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"7aa4db142b24dd1759a6137c5bc46bb0a1b3bc541425fb31563d8fc20fbe863f","unstructured":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/optimizer_config/field_type/object/deleted_threshold"]},
"group#a9c411d2694b48578385ff13faeec7e49948a03136ea0120343a7d9398d3f959":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a9c411d2694b48578385ff13faeec7e49948a03136ea0120343a7d9398d3f959","unstructured":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/optimizer_config/field_type/object/flush_interval_sec"]},
"group#36e891ba540ee82961948f5ad0f5e8706281483f304b7193bc4dcb7842ae1f49":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"36e891ba540ee82961948f5ad0f5e8706281483f304b7193bc4dcb7842ae1f49","unstructured":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/optimizer_config/field_type/object/indexing_threshold"]},
"group#6d5580dca9c6ef3e1868a89ae489439265262684705625f35e161df9f950cb45":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"6d5580dca9c6ef3e1868a89ae489439265262684705625f35e161df9f950cb45","unstructured":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/optimizer_config/field_type/object/max_segment_size"]},
"group#2f3c188a0a51e215a6223aa7c58fd31866872597888941f604dcb03d243f378a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"2f3c188a0a51e215a6223aa7c58fd31866872597888941f604dcb03d243f378a","unstructured":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/optimizer_config/field_type/object/vacuum_min_vector_number"]},
"group#0a78a96d9ea631d87cff85a42106f732150a827d1acf8ed56f455d6cc7a3dea2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0a78a96d9ea631d87cff85a42106f732150a827d1acf8ed56f455d6cc7a3dea2","unstructured":"yes","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/params"]},
"group#0bcd33ac29a99e484d6a02f21c20e84a773dcb51553ffe535e14660e2b4bcc65":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"0bcd33ac29a99e484d6a02f21c20e84a773dcb51553ffe535e14660e2b4bcc65","unstructured":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/params/field_type/object/on_disk_payload"]},
"group#e71883119a3cfb645eb83a8e79d28fb0b51245897a4da9fa355afb12b23a3255":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"e71883119a3cfb645eb83a8e79d28fb0b51245897a4da9fa355afb12b23a3255","unstructured":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/params/field_type/object/read_fan_out_factor"]},
"group#adae7fd1e7fe41921102d541305ac5f831c5bbb5921038f428591d51a916cbe1":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"adae7fd1e7fe41921102d541305ac5f831c5bbb5921038f428591d51a916cbe1","unstructured":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/params/field_type/object/replication_factor"]},
"group#19bcdc400bf98955a932c82011ae7c3bcc108c5d82b1259ebdee4e641851090c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"19bcdc400bf98955a932c82011ae7c3bcc108c5d82b1259ebdee4e641851090c","unstructured":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/params/field_type/object/shard_number"]},
"group#febc78d9322cdc6470c0fe034525ade82856c3123df3ef8ee264cad3b016709e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"febc78d9322cdc6470c0fe034525ade82856c3123df3ef8ee264cad3b016709e","unstructured":"yes","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/params/field_type/object/sparse_vectors"]},
"group#dec4cf221d38cd9c88e4ee1b0128c8755cce7ff68aae15127ef17632813768e6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dec4cf221d38cd9c88e4ee1b0128c8755cce7ff68aae15127ef17632813768e6","unstructured":"yes","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/params/field_type/object/vectors"]},
"group#4840c36c56857471492bb3fd1775c19eb55b79f98f77a3d6c7aff6b82b54ccd8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"4840c36c56857471492bb3fd1775c19eb55b79f98f77a3d6c7aff6b82b54ccd8","unstructured":"yes","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/params/field_type/object/vectors/field_type/object/datatype"]},
"group#6b3ed3dec912fc368d08c88f80c71da6925cbbe256334b2745901d5102fe1e9f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"6b3ed3dec912fc368d08c88f80c71da6925cbbe256334b2745901d5102fe1e9f","unstructured":"unresolved","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/params/field_type/object/vectors/field_type/object/distance"]},
"group#46236143a53b5e529fdd9060da519aa73c7d855a9f57457130df2037ce4a95fc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"46236143a53b5e529fdd9060da519aa73c7d855a9f57457130df2037ce4a95fc","unstructured":"yes","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/params/field_type/object/vectors/field_type/object/hnsw_config"]},
"group#310f092cbec07aef38660d4d566fcee2a7599b710761c50eb10c07d6380b19af":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"310f092cbec07aef38660d4d566fcee2a7599b710761c50eb10c07d6380b19af","unstructured":"yes","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/params/field_type/object/vectors/field_type/object/multivector_config"]},
"group#5a6f057da4ba2ddf51410ad6e44ce76abad88df7c39a2aaeb63fb29e66d37527":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"5a6f057da4ba2ddf51410ad6e44ce76abad88df7c39a2aaeb63fb29e66d37527","unstructured":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/params/field_type/object/vectors/field_type/object/on_disk"]},
"group#d461f56f77f3902fd6a8007d95953ddad88f13455dd2923cd1acaffd246ce6c8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"d461f56f77f3902fd6a8007d95953ddad88f13455dd2923cd1acaffd246ce6c8","unstructured":"yes","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/params/field_type/object/vectors/field_type/object/quantization_config"]},
"group#7d5088e5fb0d4e5215ce16539c486e7f43dd8478640ffd86600296084cbdfe91":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7d5088e5fb0d4e5215ce16539c486e7f43dd8478640ffd86600296084cbdfe91","unstructured":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/params/field_type/object/vectors/field_type/object/size"]},
"group#a77c775eb6e03d4f877dbdf0f5589bdc20863b943f753aaf4994c9472823d9fb":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"a77c775eb6e03d4f877dbdf0f5589bdc20863b943f753aaf4994c9472823d9fb","unstructured":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/params/field_type/object/write_consistency_factor"]},
"group#7f4773864b7e7cd07682c1a729606d6b6eeb908ff961588de958a5c5105551a0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"7f4773864b7e7cd07682c1a729606d6b6eeb908ff961588de958a5c5105551a0","unstructured":"yes","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/quantization_config"]},
"group#246947ca32ffe75a6b41e44c3f16eefdd0bd94842b0681807a14fa189a0c6de8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"246947ca32ffe75a6b41e44c3f16eefdd0bd94842b0681807a14fa189a0c6de8","unstructured":"yes","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/strict_mode_config"]},
"group#18447f800ae2d85911fd23a44c24ab8930a4980b2545964e89b055c4253ebf75":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"18447f800ae2d85911fd23a44c24ab8930a4980b2545964e89b055c4253ebf75","unstructured":"yes","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/wal_config"]},
"group#7291d982e949f051552e7b2b09c81ba70d5ae4b8ceae805fba3fd6d489b1ed04":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7291d982e949f051552e7b2b09c81ba70d5ae4b8ceae805fba3fd6d489b1ed04","unstructured":"no","targets":["state#/fields/collections/field_type/array/object/indexed_vectors_count"]},
"group#134c495295e2cfb42d517fff905fa4fb9ced5698d272b41e30c749fd5a42db63":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"134c495295e2cfb42d517fff905fa4fb9ced5698d272b41e30c749fd5a42db63","unstructured":"yes","targets":["state#/fields/collections/field_type/array/object/name"]},
"group#74036284e45428d1c7018245e1ec9efb6bf013f90890c8bd7eed7049b1bd0c2c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"74036284e45428d1c7018245e1ec9efb6bf013f90890c8bd7eed7049b1bd0c2c","unstructured":"yes","targets":["state#/fields/collections/field_type/array/object/optimizer_status"]},
"group#70b4cde8b6a634738a74d4d2f8aa5e6cab0266e9e914001f4d73d39232819e0e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"70b4cde8b6a634738a74d4d2f8aa5e6cab0266e9e914001f4d73d39232819e0e","unstructured":"yes","targets":["state#/fields/collections/field_type/array/object/payload_schema"]},
"group#21067c1d4544d0419d5c583b78437f0115b7f37843196c8fbdee754f06c12f65":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"21067c1d4544d0419d5c583b78437f0115b7f37843196c8fbdee754f06c12f65","unstructured":"no","targets":["state#/fields/collections/field_type/array/object/points_count"]},
"group#24a394a3766509d621eefd14e744503136847a08d13bad3d6d5b03f355ba465a":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"24a394a3766509d621eefd14e744503136847a08d13bad3d6d5b03f355ba465a","unstructured":"no","targets":["state#/fields/collections/field_type/array/object/segments_count"]},
"group#c6ae3f55636778d1d203bd4198e3757a0a6f88b16e06ef171c826034622f7454":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"c6ae3f55636778d1d203bd4198e3757a0a6f88b16e06ef171c826034622f7454","unstructured":"yes","targets":["state#/fields/collections/field_type/array/object/status"]},
"group#39b57dbde7f98c9ec17723915c3d81dcb51dc6834e94d1225ddf4b1199b93d04":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"39b57dbde7f98c9ec17723915c3d81dcb51dc6834e94d1225ddf4b1199b93d04","unstructured":"yes","targets":["state#/fields/commit"]},
"group#2d5e081e0ecd5a302214eec18a35728791def828879e7ea7585ea4cd31d0059c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"2d5e081e0ecd5a302214eec18a35728791def828879e7ea7585ea4cd31d0059c","unstructured":"yes","targets":["state#/fields/grpc_endpoint"]},
"group#1e1c35937587e8dcf3e2dfd81a2031038ffd4be7b9424bd3ebf1288641da09e1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1e1c35937587e8dcf3e2dfd81a2031038ffd4be7b9424bd3ebf1288641da09e1","unstructured":"yes","targets":["state#/fields/http_endpoint"]},
"group#1d886c132811d9d8eb01a3f0303262b97c3b496abb93143c98fad4faf53d77eb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1d886c132811d9d8eb01a3f0303262b97c3b496abb93143c98fad4faf53d77eb","unstructured":"yes","targets":["state#/fields/source_locator"]},
"group#eaa80dd187427db046c4a08e1f0406d382fff05ce447786a9b22993941ebec1d":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"eaa80dd187427db046c4a08e1f0406d382fff05ce447786a9b22993941ebec1d","unstructured":"yes","targets":["state#/fields/source_system"]},
"group#9dd15cc96869cb1e0f25ad455b68d470505ef4201bfde26eec4c11fade4eaed6":{"direct_pii":"unresolved","domain":"observability","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9dd15cc96869cb1e0f25ad455b68d470505ef4201bfde26eec4c11fade4eaed6","unstructured":"yes","targets":["state#/fields/telemetry"]},
"group#dcd05af99520f9b5c8345dcbcedd5653709f4d766f80b5456c95cf8bf1b348fb":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_3b2f84aabf81f20bccaeac4f_structured-v3_0","chunk_sha256":"756aba7659b5736f333398cae79edf2038a51e5cba2a6c0b3db7c354c7a03e9b","source_sha256":"93f5974b432f7147df94dac9e326a523f2918eeabdc12805a3a6ee724c951cc9","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/tests/data/author/versions/1.1.0/good_instance.md","version_id":"ver_3b2f84aabf81f20bccaeac4f"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"dcd05af99520f9b5c8345dcbcedd5653709f4d766f80b5456c95cf8bf1b348fb","unstructured":"yes","targets":["state#/fields/title"]},
"group#3bc6ba0441eb3c4f70c473d189536b48675c8062424d393ac22f73608a762e91":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3bc6ba0441eb3c4f70c473d189536b48675c8062424d393ac22f73608a762e91","unstructured":"yes","targets":["state#/fields/version"]},
"group#dc7dbfcb28bb0ebcdeb8d611b7251258c6bda1eda2360a77dcf477b9a95f8edb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"dc7dbfcb28bb0ebcdeb8d611b7251258c6bda1eda2360a77dcf477b9a95f8edb","unstructured":"yes","targets":["method_input:create_collection#/methods/create_collection/args"]},
"group#73967babf61c9ec6ebe0635ad7814e12b5a780e0ac3fb96efbec10b4dcb3dca6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"73967babf61c9ec6ebe0635ad7814e12b5a780e0ac3fb96efbec10b4dcb3dca6","unstructured":"yes","targets":["method_input:create_collection#/methods/create_collection/args/properties/name"]},
"group#5879a1a4b301c210f2f3126cc6736c55c555f80d1b157167053e7d3ced9760f2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"5879a1a4b301c210f2f3126cc6736c55c555f80d1b157167053e7d3ced9760f2","unstructured":"yes","targets":["method_input:create_collection#/methods/create_collection/args/properties/vectors_config"]},
"group#72351d71373e7d76066e3abeed08c21d571cd8496419f828316ca7d140a03c7b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"72351d71373e7d76066e3abeed08c21d571cd8496419f828316ca7d140a03c7b","unstructured":"yes","targets":["method_result:create_collection#/methods/create_collection/returns"]},
"group#2941e1fb84487aa5b4e454982d065926d0a96adcf07d7539b85b0b724351e27e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"2941e1fb84487aa5b4e454982d065926d0a96adcf07d7539b85b0b724351e27e","unstructured":"no","targets":["method_result:create_collection#/methods/create_collection/returns/properties/result"]},
"group#603176af559eab4cb6b27a5ea0cc96342bac6fbd394a8a91c44f9d834ec45fe0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"603176af559eab4cb6b27a5ea0cc96342bac6fbd394a8a91c44f9d834ec45fe0","unstructured":"yes","targets":["method_result:create_collection#/methods/create_collection/returns/properties/status"]},
"group#7cd236274dd09b301a6f396db01aea05818f79f6629650b2568565b8452da42a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7cd236274dd09b301a6f396db01aea05818f79f6629650b2568565b8452da42a","unstructured":"yes","targets":["method_input:create_payload_index#/methods/create_payload_index/args"]},
"group#bc76e6dc2735348902c5305ee34cbf5935f6cda022c7479910028e3ff335ae76":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bc76e6dc2735348902c5305ee34cbf5935f6cda022c7479910028e3ff335ae76","unstructured":"yes","targets":["method_input:create_payload_index#/methods/create_payload_index/args/properties/collection_name"]},
"group#4f5620ba55289844b9f58053a991345abf27fe8352cb6f3095878bb2ce94fba8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4f5620ba55289844b9f58053a991345abf27fe8352cb6f3095878bb2ce94fba8","unstructured":"yes","targets":["method_input:create_payload_index#/methods/create_payload_index/args/properties/field_name"]},
"group#da12eba2fe8c6214026e4ec802c58085abec2e3c22483bbd8cb096ca4c4f3893":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"da12eba2fe8c6214026e4ec802c58085abec2e3c22483bbd8cb096ca4c4f3893","unstructured":"yes","targets":["method_input:create_payload_index#/methods/create_payload_index/args/properties/field_schema"]},
"group#c022e3a13deaf696e9b2f8fa344441f4a3141f97142a24f319ae42812777ee96":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c022e3a13deaf696e9b2f8fa344441f4a3141f97142a24f319ae42812777ee96","unstructured":"yes","targets":["method_result:create_payload_index#/methods/create_payload_index/returns"]},
"group#c8523c069309cdbafbedc04b0f6b7b0163fc53f7dfb6432892b82666f314d4b4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c8523c069309cdbafbedc04b0f6b7b0163fc53f7dfb6432892b82666f314d4b4","unstructured":"no","targets":["method_result:create_payload_index#/methods/create_payload_index/returns/properties/operation_id"]},
"group#83ee125d13c89a48f1d5b1a48a0e2af2c6273dd6b893ee9634c9f2f43dd75ee0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"83ee125d13c89a48f1d5b1a48a0e2af2c6273dd6b893ee9634c9f2f43dd75ee0","unstructured":"yes","targets":["method_result:create_payload_index#/methods/create_payload_index/returns/properties/operation_status"]},
"group#67e4ad540f670d8b676df9f9d13a07ae501001258342d94a770e18dc21cda370":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"67e4ad540f670d8b676df9f9d13a07ae501001258342d94a770e18dc21cda370","unstructured":"yes","targets":["method_result:create_payload_index#/methods/create_payload_index/returns/properties/status"]},
"group#fd2eceeeb7b3a309bb951c3358a6a654c9c588eae34979b6e54caa770ccb71d6":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"fd2eceeeb7b3a309bb951c3358a6a654c9c588eae34979b6e54caa770ccb71d6","unstructured":"yes","targets":["method_input:create_snapshot#/methods/create_snapshot/args"]},
"group#793596574bd956bd7705536b0480df3f562cfdddcc28befe32f254b7b887f241":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"793596574bd956bd7705536b0480df3f562cfdddcc28befe32f254b7b887f241","unstructured":"yes","targets":["method_input:create_snapshot#/methods/create_snapshot/args/properties/collection_name"]},
"group#278fac4994bdeea0b037a40399a919b913f3dd599134e5c563cd27596dede0e3":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"278fac4994bdeea0b037a40399a919b913f3dd599134e5c563cd27596dede0e3","unstructured":"yes","targets":["method_result:create_snapshot#/methods/create_snapshot/returns"]},
"group#e4d1154718604ebbc90e763831a562e3535e51fb3bc1142911e463fc2ac6023c":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e4d1154718604ebbc90e763831a562e3535e51fb3bc1142911e463fc2ac6023c","unstructured":"yes","targets":["method_result:create_snapshot#/methods/create_snapshot/returns/$defs/SnapshotDescription"]},
"group#4f68e9fbaa42441942d25eb5b662af08e9156372df0102db16083bf92b3904fa":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"4f68e9fbaa42441942d25eb5b662af08e9156372df0102db16083bf92b3904fa","unstructured":"yes","targets":["method_result:create_snapshot#/methods/create_snapshot/returns/properties/snapshot"]},
"group#e029e63d5e48328f6684221072c1eddcfede1cf484fae06484c99765a76f8159":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"e029e63d5e48328f6684221072c1eddcfede1cf484fae06484c99765a76f8159","unstructured":"yes","targets":["method_result:create_snapshot#/methods/create_snapshot/returns/properties/status"]},
"group#5738b7018ef6876cf459211938240efaacada92898b4cc61267490eb38cada49":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5738b7018ef6876cf459211938240efaacada92898b4cc61267490eb38cada49","unstructured":"yes","targets":["method_input:delete_collection#/methods/delete_collection/args"]},
"group#0b818b19f4f4febb92785a17929d8d3f230bfa79c74e19a60a2a0bb1112e8caf":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0b818b19f4f4febb92785a17929d8d3f230bfa79c74e19a60a2a0bb1112e8caf","unstructured":"yes","targets":["method_input:delete_collection#/methods/delete_collection/args/properties/name"]},
"group#f594f7930200664ad22c796d6ec534a2a56c48586e4704639138c577e32c1447":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f594f7930200664ad22c796d6ec534a2a56c48586e4704639138c577e32c1447","unstructured":"yes","targets":["method_result:delete_collection#/methods/delete_collection/returns"]},
"group#0105cedaaf76d97dd57291c8bf23a2d9dce6fa1bce68720ac2b857b97fa4bba1":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"0105cedaaf76d97dd57291c8bf23a2d9dce6fa1bce68720ac2b857b97fa4bba1","unstructured":"no","targets":["method_result:delete_collection#/methods/delete_collection/returns/properties/result"]},
"group#a865983b1b7f9622d039dc815d32d12e64517417443dab779902ed355145244a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a865983b1b7f9622d039dc815d32d12e64517417443dab779902ed355145244a","unstructured":"yes","targets":["method_result:delete_collection#/methods/delete_collection/returns/properties/status"]},
"group#cf516ccc309f6a26bfa8708f6fb38954de2b01fbcda48a36388ac5bd2d1ea8a6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"cf516ccc309f6a26bfa8708f6fb38954de2b01fbcda48a36388ac5bd2d1ea8a6","unstructured":"yes","targets":["method_input:delete_points#/methods/delete_points/args"]},
"group#cb8884455511713a72bcb170586dc9bda14394176ab19cc2658f562434ec69ea":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cb8884455511713a72bcb170586dc9bda14394176ab19cc2658f562434ec69ea","unstructured":"yes","targets":["method_input:delete_points#/methods/delete_points/args/properties/collection_name"]},
"group#8eb178fcf7771a73b779e1ef2a7f7c80e2c6e091f6317206c6b342b6cf6b656a":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8eb178fcf7771a73b779e1ef2a7f7c80e2c6e091f6317206c6b342b6cf6b656a","unstructured":"yes","targets":["method_input:delete_points#/methods/delete_points/args/properties/points"]},
"group#7020adb862a045d5c61c457bbbf608448fe73f64b24719bfa00e1627c7f0775d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7020adb862a045d5c61c457bbbf608448fe73f64b24719bfa00e1627c7f0775d","unstructured":"yes","targets":["method_input:delete_points#/methods/delete_points/args/properties/points/items"]},
"group#b0a74ec5951d97f7fc877cd946bfda5ff8c9610f0a2a5f4b225a8e7fa281ce5a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b0a74ec5951d97f7fc877cd946bfda5ff8c9610f0a2a5f4b225a8e7fa281ce5a","unstructured":"yes","targets":["method_result:delete_points#/methods/delete_points/returns"]},
"group#bd6ba39409c19c6b07aaecc74020dd60663da57eab9c7b902ab477180e5da5e7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"bd6ba39409c19c6b07aaecc74020dd60663da57eab9c7b902ab477180e5da5e7","unstructured":"no","targets":["method_result:delete_points#/methods/delete_points/returns/properties/operation_id"]},
"group#6d884f040be10848fd3a57207a6e7023dd9c52f51e580e065e903a18a2edf9fd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6d884f040be10848fd3a57207a6e7023dd9c52f51e580e065e903a18a2edf9fd","unstructured":"yes","targets":["method_result:delete_points#/methods/delete_points/returns/properties/operation_status"]},
"group#0c612e990f462320f5b21210093befdf823103ea52281b5eb86df39461d22d1c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0c612e990f462320f5b21210093befdf823103ea52281b5eb86df39461d22d1c","unstructured":"yes","targets":["method_result:delete_points#/methods/delete_points/returns/properties/status"]},
"group#430329efd814e4412b0aab4b62f4b98e120f4e7da97876540ac6a54027e7d7c5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"430329efd814e4412b0aab4b62f4b98e120f4e7da97876540ac6a54027e7d7c5","unstructured":"yes","targets":["method_input:list_collections#/methods/list_collections/args"]},
"group#709ea5828dbf90790110be210d68eaa978183bb3211ef127ef350d1903abb9da":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"709ea5828dbf90790110be210d68eaa978183bb3211ef127ef350d1903abb9da","unstructured":"yes","targets":["method_result:list_collections#/methods/list_collections/returns"]},
"group#e4e24d63c9c7f5c3adc9a15e9f761aa69aa14cde4f0518397c408ed5b172573a":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e4e24d63c9c7f5c3adc9a15e9f761aa69aa14cde4f0518397c408ed5b172573a","unstructured":"yes","targets":["method_result:list_collections#/methods/list_collections/returns/properties/collections"]},
"group#1a39041a65894f47d4cd923c9d03f79097a57c918870abf601cf602637ffc43b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1a39041a65894f47d4cd923c9d03f79097a57c918870abf601cf602637ffc43b","unstructured":"yes","targets":["method_result:list_collections#/methods/list_collections/returns/properties/collections/items"]},
"group#cfa363b103e96bf82b5c18ede54f94b37eaab2c76cf2577f98aa608f3a122cb8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"cfa363b103e96bf82b5c18ede54f94b37eaab2c76cf2577f98aa608f3a122cb8","unstructured":"yes","targets":["method_input:list_snapshots#/methods/list_snapshots/args"]},
"group#0f6a1048a021ecc5a2a1de34ca0484ce0ed987376a87e007200232788519b29d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0f6a1048a021ecc5a2a1de34ca0484ce0ed987376a87e007200232788519b29d","unstructured":"yes","targets":["method_input:list_snapshots#/methods/list_snapshots/args/properties/collection_name"]},
"group#e28b0b244a4711de3ae4208d7cd9821fb11b83089077b884d0fe4f61044da541":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e28b0b244a4711de3ae4208d7cd9821fb11b83089077b884d0fe4f61044da541","unstructured":"yes","targets":["method_result:list_snapshots#/methods/list_snapshots/returns"]},
"group#af8975823db31fa749824f52539d147c4a88319b80a7dd26ed0a18da8339e6fe":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"af8975823db31fa749824f52539d147c4a88319b80a7dd26ed0a18da8339e6fe","unstructured":"yes","targets":["method_result:list_snapshots#/methods/list_snapshots/returns/properties/snapshots"]},
"group#27d71427b1fc84bf90fa6dce3a416c9c035c9c5f34d01211892ce699b3a95ed9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"27d71427b1fc84bf90fa6dce3a416c9c035c9c5f34d01211892ce699b3a95ed9","unstructured":"yes","targets":["method_result:list_snapshots#/methods/list_snapshots/returns/properties/snapshots/items"]},
"group#3397b038260a74d34375cd69527ff01fd9b2ae17e320dc907a3d853f038e1232":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3397b038260a74d34375cd69527ff01fd9b2ae17e320dc907a3d853f038e1232","unstructured":"yes","targets":["method_input:scroll_points#/methods/scroll_points/args"]},
"group#3f23361198538501ee56f71bb5eefa3d75a6a70c9d04253548d189a34f90715a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3f23361198538501ee56f71bb5eefa3d75a6a70c9d04253548d189a34f90715a","unstructured":"yes","targets":["method_input:scroll_points#/methods/scroll_points/args/properties/collection_name"]},
"group#abe2abda2086a9eb4df06c6d634d1eecaf6c1cc107536cb6c37358c3c2281b65":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"abe2abda2086a9eb4df06c6d634d1eecaf6c1cc107536cb6c37358c3c2281b65","unstructured":"no","targets":["method_input:scroll_points#/methods/scroll_points/args/properties/limit"]},
"group#5f66dbbc737eafc08ff36c4f11ef832360432b0051574627bf71ee0ce551bbea":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5f66dbbc737eafc08ff36c4f11ef832360432b0051574627bf71ee0ce551bbea","unstructured":"yes","targets":["method_result:scroll_points#/methods/scroll_points/returns"]},
"group#aa3d3146a0f81ab7a89fd799eaaeec84a566580f10d03399a1b31c6079bbb146":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"aa3d3146a0f81ab7a89fd799eaaeec84a566580f10d03399a1b31c6079bbb146","unstructured":"yes","targets":["method_result:scroll_points#/methods/scroll_points/returns/properties/next_page_offset"]},
"group#567fba1a60368dc994358b65416830442d53c7d84b4d7910387f819846310368":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"567fba1a60368dc994358b65416830442d53c7d84b4d7910387f819846310368","unstructured":"yes","targets":["method_result:scroll_points#/methods/scroll_points/returns/properties/points"]},
"group#cc43d51dd711ed11b0742c276833d2099f44c57ddf70d2dd16f2aac439e392d4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"cc43d51dd711ed11b0742c276833d2099f44c57ddf70d2dd16f2aac439e392d4","unstructured":"yes","targets":["method_result:scroll_points#/methods/scroll_points/returns/properties/points/items"]},
"group#e35278be96c0455d36c77ed72dfc008dd315f02e99bffd981f8c1628023ef71a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e35278be96c0455d36c77ed72dfc008dd315f02e99bffd981f8c1628023ef71a","unstructured":"yes","targets":["method_input:search_points#/methods/search_points/args"]},
"group#ba89a7db2c42e73bc46a0439cc65964e547155cf07775797ed104f085465bb8c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ba89a7db2c42e73bc46a0439cc65964e547155cf07775797ed104f085465bb8c","unstructured":"yes","targets":["method_input:search_points#/methods/search_points/args/properties/collection_name"]},
"group#7cb20ddfeb2a5bd53e5c433a13452e87a8ed2955d55fbc93d272ee3898f88145":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7cb20ddfeb2a5bd53e5c433a13452e87a8ed2955d55fbc93d272ee3898f88145","unstructured":"no","targets":["method_input:search_points#/methods/search_points/args/properties/limit"]},
"group#a362e26434f9ff99fe9f041a9b5d9460a11ea07dffc33fa307983c2cc2fc5c83":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a362e26434f9ff99fe9f041a9b5d9460a11ea07dffc33fa307983c2cc2fc5c83","unstructured":"yes","targets":["method_input:search_points#/methods/search_points/args/properties/vector"]},
"group#56ecf67c8846e0134ecc983f6037c2de765102e4bd2ce9320024102f92191e51":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"56ecf67c8846e0134ecc983f6037c2de765102e4bd2ce9320024102f92191e51","unstructured":"unresolved","targets":["method_input:search_points#/methods/search_points/args/properties/vector/items"]},
"group#a4cef68b2466fbe3fdd0a10d41316264fb7fc1074e852adb85b74762f553b08a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a4cef68b2466fbe3fdd0a10d41316264fb7fc1074e852adb85b74762f553b08a","unstructured":"yes","targets":["method_result:search_points#/methods/search_points/returns"]},
"group#58dc7ef1431132adb2a59d62a29a7b4c6bc273f30173c13bff0f72f0918b61a5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"58dc7ef1431132adb2a59d62a29a7b4c6bc273f30173c13bff0f72f0918b61a5","unstructured":"yes","targets":["method_result:search_points#/methods/search_points/returns/properties/results"]},
"group#adae831fd50b0735276b6b3d568c6fac0da31140c11525d51772c1185fae6426":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"adae831fd50b0735276b6b3d568c6fac0da31140c11525d51772c1185fae6426","unstructured":"yes","targets":["method_result:search_points#/methods/search_points/returns/properties/results/items"]},
"group#a016d45c792983f518163a5048233248b17349487e925f8c65af20daeed0ef28":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a016d45c792983f518163a5048233248b17349487e925f8c65af20daeed0ef28","unstructured":"yes","targets":["method_input:upsert_points#/methods/upsert_points/args"]},
"group#4d3c548ab9affd16f75dcc33ad127ebab55e736cf3028e77c01a0a84d3231ff0":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4d3c548ab9affd16f75dcc33ad127ebab55e736cf3028e77c01a0a84d3231ff0","unstructured":"yes","targets":["method_input:upsert_points#/methods/upsert_points/args/properties/collection_name"]},
"group#5bb2ae6c1969f5b20088c5f3ddbd5193d61f6ff7290c8f55a0d147bc3d332217":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5bb2ae6c1969f5b20088c5f3ddbd5193d61f6ff7290c8f55a0d147bc3d332217","unstructured":"yes","targets":["method_input:upsert_points#/methods/upsert_points/args/properties/points"]},
"group#23b027a2429c44f5dbf8eceb6dffed7c45f8a8f89c0a03c134ecd8b5e92fd8ab":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"23b027a2429c44f5dbf8eceb6dffed7c45f8a8f89c0a03c134ecd8b5e92fd8ab","unstructured":"yes","targets":["method_input:upsert_points#/methods/upsert_points/args/properties/points/items"]},
"group#0f10d37dc8373beb72a7370e00397fe4f2edd6132974925b85dcf77e1a1d54a2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0f10d37dc8373beb72a7370e00397fe4f2edd6132974925b85dcf77e1a1d54a2","unstructured":"yes","targets":["method_result:upsert_points#/methods/upsert_points/returns"]},
"group#3ce29c1dfac2dcd9c3fabeb4a90d792b34bffed2cc76ef8f8132321c9956910f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"3ce29c1dfac2dcd9c3fabeb4a90d792b34bffed2cc76ef8f8132321c9956910f","unstructured":"no","targets":["method_result:upsert_points#/methods/upsert_points/returns/properties/operation_id"]},
"group#97efbca85bd229e4ceba73a8f7326686b8f10eee603fc26bfa2402fcdcb8016a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"97efbca85bd229e4ceba73a8f7326686b8f10eee603fc26bfa2402fcdcb8016a","unstructured":"yes","targets":["method_result:upsert_points#/methods/upsert_points/returns/properties/operation_status"]},
"group#085d482b67c756b40fb68f823b17b776bafe6a6d5e3ced93901e5f9f041cdb27":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"085d482b67c756b40fb68f823b17b776bafe6a6d5e3ced93901e5f9f041cdb27","unstructured":"yes","targets":["method_result:upsert_points#/methods/upsert_points/returns/properties/status"]}
}"####,
    }
}
// End source-owned Jev field context.
