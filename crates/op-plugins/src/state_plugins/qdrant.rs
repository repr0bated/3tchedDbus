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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"infrastructure","ip":[20,980],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ea72083dd95ac9d8f10e13e18e74c7e104e11d53f746d51b24b15c7670e69008","unstructured":"yes"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"48e831b0aa32a0b445861423c7197b4940d68f7e68a4faef48250da019f40ad3","unstructured":"no"} */ pub size: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"infrastructure","ip":[0,1000],"pii":[40,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"20b2fe671beded7f6ce7d66dee9b80b3682399099206f6ea775757793d9fde0e","unstructured":"yes"} */ /// Preserve provider absence; do not synthesize a timestamp.
    #[serde(default)]
    pub creation_time: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"9cabe088458a9d0f63d830fc62c757f7365f7c4c5752f931e3118e112c54e841","unstructured":"yes"} */ #[serde(default)]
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
"group#ea72083dd95ac9d8f10e13e18e74c7e104e11d53f746d51b24b15c7670e69008":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"infrastructure","ip":[20,980],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ea72083dd95ac9d8f10e13e18e74c7e104e11d53f746d51b24b15c7670e69008","unstructured":"yes","targets":["method_result:create_snapshot#/methods/create_snapshot/returns/$defs/SnapshotDescription/properties/name"]},
"group#48e831b0aa32a0b445861423c7197b4940d68f7e68a4faef48250da019f40ad3":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"48e831b0aa32a0b445861423c7197b4940d68f7e68a4faef48250da019f40ad3","unstructured":"no","targets":["method_result:create_snapshot#/methods/create_snapshot/returns/$defs/SnapshotDescription/properties/size"]},
"group#20b2fe671beded7f6ce7d66dee9b80b3682399099206f6ea775757793d9fde0e":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"infrastructure","ip":[0,1000],"pii":[40,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"20b2fe671beded7f6ce7d66dee9b80b3682399099206f6ea775757793d9fde0e","unstructured":"yes","targets":["method_result:create_snapshot#/methods/create_snapshot/returns/$defs/SnapshotDescription/properties/creation_time"]},
"group#9cabe088458a9d0f63d830fc62c757f7365f7c4c5752f931e3118e112c54e841":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"9cabe088458a9d0f63d830fc62c757f7365f7c4c5752f931e3118e112c54e841","unstructured":"yes","targets":["method_result:create_snapshot#/methods/create_snapshot/returns/$defs/SnapshotDescription/properties/checksum"]},
"group#6ba35b99788b1843a53ecd1c06bf53e674bd22db298b349a932f02ea37610b64":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"6ba35b99788b1843a53ecd1c06bf53e674bd22db298b349a932f02ea37610b64","unstructured":"yes","targets":["state#/fields/cluster_status"]},
"group#2a7b6665d97cd107688d64d3514fdd947c9b1793c0cb1e488a86b14837364b99":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"application_component","ip":[30,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2a7b6665d97cd107688d64d3514fdd947c9b1793c0cb1e488a86b14837364b99","unstructured":"yes","targets":["state#/fields/collections"]},
"group#31e4ae724ba39e59cd98d770916bb777692169d783748a028326bbc5abe73cd6":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"structural_metadata","ip":[20,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"31e4ae724ba39e59cd98d770916bb777692169d783748a028326bbc5abe73cd6","unstructured":"yes","targets":["state#/fields/collections/field_type/array"]},
"group#aa8d8394bcc8e51353d2977a8357c0d89eeb525989f2611847fc781245f0101e":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"application_component","ip":[20,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"aa8d8394bcc8e51353d2977a8357c0d89eeb525989f2611847fc781245f0101e","unstructured":"yes","targets":["state#/fields/collections/field_type/array/object/config"]},
"group#24eaf8e9ffeb6d96399149c6abcea096efe810ad2d0b6e0699784ba91f1041d0":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"application_component","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"24eaf8e9ffeb6d96399149c6abcea096efe810ad2d0b6e0699784ba91f1041d0","unstructured":"yes","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/hnsw_config"]},
"group#5e120d1f518b63a048f950cd8d7cc6b8c21c5b75bae5e01ccd754a6726729672":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"application_component","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"5e120d1f518b63a048f950cd8d7cc6b8c21c5b75bae5e01ccd754a6726729672","unstructured":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/hnsw_config/field_type/object/ef_construct"]},
"group#21320833c056d5efd91638d081dfbff64627fe1458f8b8e91443810bfc3dd84d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"application_component","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"21320833c056d5efd91638d081dfbff64627fe1458f8b8e91443810bfc3dd84d","unstructured":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/hnsw_config/field_type/object/full_scan_threshold"]},
"group#1e2e348dc33423ed76b328f2cc3a1e6ef1ffb3ac226884fbe3dc01d0ca6a2103":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"application_component","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"1e2e348dc33423ed76b328f2cc3a1e6ef1ffb3ac226884fbe3dc01d0ca6a2103","unstructured":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/hnsw_config/field_type/object/m"]},
"group#6c279994a0e300e86a3910cf84b4d7b0ed78f1fd7c581431bc99cf685797d8df":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"application_component","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"6c279994a0e300e86a3910cf84b4d7b0ed78f1fd7c581431bc99cf685797d8df","unstructured":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/hnsw_config/field_type/object/m0"]},
"group#8a4b242c7a72ce0a9c3017e9930748b3cb161687d1fcc5bfe8f4e83086e6410a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"application_component","ip":[0,1000],"pii":[10,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"8a4b242c7a72ce0a9c3017e9930748b3cb161687d1fcc5bfe8f4e83086e6410a","unstructured":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/hnsw_config/field_type/object/max_indexing_threads"]},
"group#49e4cd4bf5d1470b0cb41cd302eaf0accefd114062cae0341421ee4319207bb1":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"application_component","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"49e4cd4bf5d1470b0cb41cd302eaf0accefd114062cae0341421ee4319207bb1","unstructured":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/hnsw_config/field_type/object/on_disk"]},
"group#4a001f968c2478efb1cd9de100241260541e2ed55919b5533fcd5a87b72daeea":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"4a001f968c2478efb1cd9de100241260541e2ed55919b5533fcd5a87b72daeea","unstructured":"unresolved","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/hnsw_config/field_type/object/payload_m"]},
"group#e73c8e21f14184d6d32dfda3cc407377d5fcafa3a9ae79988d8411873cc4070c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"application_component","ip":[30,970],"pii":[280,720]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e73c8e21f14184d6d32dfda3cc407377d5fcafa3a9ae79988d8411873cc4070c","unstructured":"yes","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/metadata"]},
"group#9192d790f4bd48642c36f3871d710b7a4bf0c1617090646e8e9ca4a73d615d31":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"application_component","ip":[20,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"9192d790f4bd48642c36f3871d710b7a4bf0c1617090646e8e9ca4a73d615d31","unstructured":"yes","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/optimizer_config"]},
"group#b10a431c9af5019216ec145be288c0ce9a3d44015d0cb5296672479fe12e080a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"b10a431c9af5019216ec145be288c0ce9a3d44015d0cb5296672479fe12e080a","unstructured":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/optimizer_config/field_type/object/default_segment_number"]},
"group#6278e5925e3eca96b93b4932c27188b9eeeb0a1f113d1bc46c17839e32409f1a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"application_component","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"6278e5925e3eca96b93b4932c27188b9eeeb0a1f113d1bc46c17839e32409f1a","unstructured":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/optimizer_config/field_type/object/deleted_threshold"]},
"group#faf89336cdf41c018972116b7538b231d42bdbca7df3ac54c308a54ffcc13510":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"application_component","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"faf89336cdf41c018972116b7538b231d42bdbca7df3ac54c308a54ffcc13510","unstructured":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/optimizer_config/field_type/object/flush_interval_sec"]},
"group#67fc0253eca5b7f63f4453cc1bd336b63b7a3345fd4f707718422ef0a65dd838":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"application_component","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"67fc0253eca5b7f63f4453cc1bd336b63b7a3345fd4f707718422ef0a65dd838","unstructured":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/optimizer_config/field_type/object/indexing_threshold"]},
"group#9363624830d4467c843012d04da203ca99e8c7efb0c084651611e0f6bdfa98e4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"application_component","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"9363624830d4467c843012d04da203ca99e8c7efb0c084651611e0f6bdfa98e4","unstructured":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/optimizer_config/field_type/object/max_segment_size"]},
"group#8a63de675ffc3bfd4c951e11673b4f8dcc0972f9ace655236c18354ffa116c02":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"application_component","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"8a63de675ffc3bfd4c951e11673b4f8dcc0972f9ace655236c18354ffa116c02","unstructured":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/optimizer_config/field_type/object/vacuum_min_vector_number"]},
"group#f5886191cf85f5e477903409408d8e354360b5f72901b12a5ee3c0bb56cd08aa":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"application_component","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f5886191cf85f5e477903409408d8e354360b5f72901b12a5ee3c0bb56cd08aa","unstructured":"yes","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/params"]},
"group#18cd62622e885bf96aa895bdcc25cffe7a8802bc6274a57e27f6aeded341ec2d":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"application_component","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"18cd62622e885bf96aa895bdcc25cffe7a8802bc6274a57e27f6aeded341ec2d","unstructured":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/params/field_type/object/on_disk_payload"]},
"group#4b541b4ba238a81b854d0d571f156f300b1bf4980338c19888dad557d5589107":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"application_component","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"4b541b4ba238a81b854d0d571f156f300b1bf4980338c19888dad557d5589107","unstructured":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/params/field_type/object/read_fan_out_factor"]},
"group#e6740bf9c55ceb3d6a321b49955eb469d4ebabc10f163e6473b8c40cf0025d6d":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"application_component","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"e6740bf9c55ceb3d6a321b49955eb469d4ebabc10f163e6473b8c40cf0025d6d","unstructured":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/params/field_type/object/replication_factor"]},
"group#1f3ca904213ea2675b82cc936034f2e175b35683ed4c8baf00fbf79ec1c09a25":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"application_component","ip":[10,1000],"pii":[30,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"1f3ca904213ea2675b82cc936034f2e175b35683ed4c8baf00fbf79ec1c09a25","unstructured":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/params/field_type/object/shard_number"]},
"group#58e58c3fdcd36be8fa4b0a9ebf98cffc6c5a2ec70f6480157dcf65b15d010cff":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"application_component","ip":[20,990],"pii":[160,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"58e58c3fdcd36be8fa4b0a9ebf98cffc6c5a2ec70f6480157dcf65b15d010cff","unstructured":"yes","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/params/field_type/object/sparse_vectors"]},
"group#351bd87bcd48ec4ff4a4aa3e2ae2e7389e27975d5e91a50f0c7c680b6ca6bd08":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"application_component","ip":[20,980],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"351bd87bcd48ec4ff4a4aa3e2ae2e7389e27975d5e91a50f0c7c680b6ca6bd08","unstructured":"yes","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/params/field_type/object/vectors"]},
"group#4f6393cacfa6aea043104312110221a77ef6879db08e6569d148f3c3297752ba":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"4f6393cacfa6aea043104312110221a77ef6879db08e6569d148f3c3297752ba","unstructured":"yes","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/params/field_type/object/vectors/field_type/object/datatype"]},
"group#3f91796aa8e66b395c5f698a1a89c27e43e0d81ffcbe81e1b3c24e0c6bf392b0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"application_component","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"3f91796aa8e66b395c5f698a1a89c27e43e0d81ffcbe81e1b3c24e0c6bf392b0","unstructured":"unresolved","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/params/field_type/object/vectors/field_type/object/distance"]},
"group#6f6df31d21296722f81e38cb93d22480bfa6f1627bdd23d4ae38159dd9ba38ed":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"application_component","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"6f6df31d21296722f81e38cb93d22480bfa6f1627bdd23d4ae38159dd9ba38ed","unstructured":"yes","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/params/field_type/object/vectors/field_type/object/hnsw_config"]},
"group#e97ea5c7c87062f40a23c8801cf4d42774bb62870102d2bb5dc21298c4c40c1a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"application_component","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"e97ea5c7c87062f40a23c8801cf4d42774bb62870102d2bb5dc21298c4c40c1a","unstructured":"yes","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/params/field_type/object/vectors/field_type/object/multivector_config"]},
"group#f4b78e585189a33112fc74d4cb71e717d61c6ee1e7055afe2e80f545e0757d75":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"application_component","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"f4b78e585189a33112fc74d4cb71e717d61c6ee1e7055afe2e80f545e0757d75","unstructured":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/params/field_type/object/vectors/field_type/object/on_disk"]},
"group#1ef6401ddd42c832e593f33378209463c0849adafda76143d1d35d31c7cf86e1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"application_component","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"1ef6401ddd42c832e593f33378209463c0849adafda76143d1d35d31c7cf86e1","unstructured":"yes","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/params/field_type/object/vectors/field_type/object/quantization_config"]},
"group#e339e6e5db1e9d25f386f4ac34b624fd5b67e9c1800482a88caba09aa5075f8d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"application_component","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e339e6e5db1e9d25f386f4ac34b624fd5b67e9c1800482a88caba09aa5075f8d","unstructured":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/params/field_type/object/vectors/field_type/object/size"]},
"group#60edda2cd1bf4791dd5d09baacdc6a670538e6826f164f829dc11205c0326d65":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"application_component","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"60edda2cd1bf4791dd5d09baacdc6a670538e6826f164f829dc11205c0326d65","unstructured":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/params/field_type/object/write_consistency_factor"]},
"group#5e8a8d029111fb55ed39848c35e5d1974e21b3d78cda53eec88b152998df1263":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"5e8a8d029111fb55ed39848c35e5d1974e21b3d78cda53eec88b152998df1263","unstructured":"yes","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/quantization_config"]},
"group#2c9d428d133a674e40833917fe99c182eca283ec0935ad412dbbd83138466193":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"application_component","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2c9d428d133a674e40833917fe99c182eca283ec0935ad412dbbd83138466193","unstructured":"yes","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/strict_mode_config"]},
"group#0d7d47036e29b45201832967ccbd98a4de9d4513b686c81611713aefbd386852":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"0d7d47036e29b45201832967ccbd98a4de9d4513b686c81611713aefbd386852","unstructured":"yes","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/wal_config"]},
"group#b5a95d22013780bf8ee261ca0b8f90fb480cedac5a4392d222b719e4cc12dfc5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"application_component","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b5a95d22013780bf8ee261ca0b8f90fb480cedac5a4392d222b719e4cc12dfc5","unstructured":"no","targets":["state#/fields/collections/field_type/array/object/indexed_vectors_count"]},
"group#47690d859cb0cb5abc23ab7cbc3664ff33e15c4dcc6411a2e897524199b93f9b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"application_component","ip":[30,970],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"47690d859cb0cb5abc23ab7cbc3664ff33e15c4dcc6411a2e897524199b93f9b","unstructured":"yes","targets":["state#/fields/collections/field_type/array/object/name"]},
"group#62184a761c3002c7eac016e30e7dc5b68dcdc9f19bb4324cd8ded7ee0e253c31":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"application_component","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"62184a761c3002c7eac016e30e7dc5b68dcdc9f19bb4324cd8ded7ee0e253c31","unstructured":"yes","targets":["state#/fields/collections/field_type/array/object/optimizer_status"]},
"group#cd34b93bbd0bf7bb91500bed8c4282b626d31a0724c7e187aaf6be0660b1f065":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"application_component","ip":[50,960],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"cd34b93bbd0bf7bb91500bed8c4282b626d31a0724c7e187aaf6be0660b1f065","unstructured":"yes","targets":["state#/fields/collections/field_type/array/object/payload_schema"]},
"group#10e7c2269f043dcf264d8298ccbf9130b8f56d0af7b05ff5a1d6e7a0afeb1c37":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"application_component","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"10e7c2269f043dcf264d8298ccbf9130b8f56d0af7b05ff5a1d6e7a0afeb1c37","unstructured":"no","targets":["state#/fields/collections/field_type/array/object/points_count"]},
"group#f3f8f599db0ca2de3374133d060d8e61370781e99b55d6c75de58c274bbe9fec":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"application_component","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"f3f8f599db0ca2de3374133d060d8e61370781e99b55d6c75de58c274bbe9fec","unstructured":"no","targets":["state#/fields/collections/field_type/array/object/segments_count"]},
"group#59608a41e060991f99876a465d8d78bb8bff45c40d6b02f4c718851edeb7c5ed":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"application_component","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"59608a41e060991f99876a465d8d78bb8bff45c40d6b02f4c718851edeb7c5ed","unstructured":"yes","targets":["state#/fields/collections/field_type/array/object/status"]},
"group#d677fe94a3061a066804aa5f2de020e368a2b0876c16660499cdb54990ba66d2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"structural_metadata","ip":[30,980],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d677fe94a3061a066804aa5f2de020e368a2b0876c16660499cdb54990ba66d2","unstructured":"yes","targets":["state#/fields/commit"]},
"group#65c684f56ca4650e330c0dba46fa3d5705897106052e3a19458904c67c05a31a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"infrastructure","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"65c684f56ca4650e330c0dba46fa3d5705897106052e3a19458904c67c05a31a","unstructured":"yes","targets":["state#/fields/grpc_endpoint"]},
"group#4871e486008ea56b91d71c70d2d734364e0cf98b1c4a6cffc0d875478a28c288":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"infrastructure","ip":[10,990],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4871e486008ea56b91d71c70d2d734364e0cf98b1c4a6cffc0d875478a28c288","unstructured":"yes","targets":["state#/fields/http_endpoint"]},
"group#8fec31f35b54257a073829af506abe10b3ba12fa523a9fba585e9c5627565451":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"compliance_audit","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8fec31f35b54257a073829af506abe10b3ba12fa523a9fba585e9c5627565451","unstructured":"yes","targets":["state#/fields/source_locator"]},
"group#a2ee93f8a657c899c5aad543b1baadff555d3c74a2ff35a04c23c7399f5c2d58":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"compliance_audit","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a2ee93f8a657c899c5aad543b1baadff555d3c74a2ff35a04c23c7399f5c2d58","unstructured":"yes","targets":["state#/fields/source_system"]},
"group#095a6aad6eb49c151371d911a8c13e80aa21ebd2ce950dee953c1b06ca7b44c7":{"direct_pii":"unresolved","domain":"observability","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"application_component","ip":[20,980],"pii":[250,750]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"095a6aad6eb49c151371d911a8c13e80aa21ebd2ce950dee953c1b06ca7b44c7","unstructured":"yes","targets":["state#/fields/telemetry"]},
"group#979fe03057c386514023f3be650171872195b2470de8224d53e7e42d37a4b178":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_3b2f84aabf81f20bccaeac4f_structured-v3_0","chunk_sha256":"756aba7659b5736f333398cae79edf2038a51e5cba2a6c0b3db7c354c7a03e9b","source_sha256":"93f5974b432f7147df94dac9e326a523f2918eeabdc12805a3a6ee724c951cc9","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/tests/data/author/versions/1.1.0/good_instance.md","version_id":"ver_3b2f84aabf81f20bccaeac4f"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":270,"context":"structural_metadata"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"979fe03057c386514023f3be650171872195b2470de8224d53e7e42d37a4b178","unstructured":"yes","targets":["state#/fields/title"]},
"group#9b90832cb9a99a9267bef4eaa746195fcd78c26e3d6089681fedd81c012d120d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"structural_metadata","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9b90832cb9a99a9267bef4eaa746195fcd78c26e3d6089681fedd81c012d120d","unstructured":"yes","targets":["state#/fields/version"]},
"group#e17e0c1a0946d52870d5ac23fc1624a852f89c96dcd84c454709e0afcbb4a43a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"code_schema","ip":[30,970],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e17e0c1a0946d52870d5ac23fc1624a852f89c96dcd84c454709e0afcbb4a43a","unstructured":"yes","targets":["method_input:create_collection#/methods/create_collection/args"]},
"group#2d6c750c6ca4882f287d2933ffcbf49228d7d38cbeee7fdb8498c6a2f625fa62":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"code_schema","ip":[40,960],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2d6c750c6ca4882f287d2933ffcbf49228d7d38cbeee7fdb8498c6a2f625fa62","unstructured":"yes","targets":["method_input:create_collection#/methods/create_collection/args/properties/name"]},
"group#980eb022270b28337c21ce6ab15c3c6e1b02076bc113e6d9b37a555c1123a411":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"application_component","ip":[20,980],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"980eb022270b28337c21ce6ab15c3c6e1b02076bc113e6d9b37a555c1123a411","unstructured":"yes","targets":["method_input:create_collection#/methods/create_collection/args/properties/vectors_config"]},
"group#cb460977db43dac828a9ec5fdca7b10d85d0e73c44611d290c1e5e02a98c7268":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":220,"context":"structural_metadata","ip":[20,980],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"cb460977db43dac828a9ec5fdca7b10d85d0e73c44611d290c1e5e02a98c7268","unstructured":"yes","targets":["method_result:create_collection#/methods/create_collection/returns"]},
"group#1eacab51793b028406b0f4c2e7a2c0937922aecbb71af108fe1108e65158a518":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":290,"context":"workflow_operation","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"1eacab51793b028406b0f4c2e7a2c0937922aecbb71af108fe1108e65158a518","unstructured":"no","targets":["method_result:create_collection#/methods/create_collection/returns/properties/result"]},
"group#e0345ec5e37242caa9a51659d0607d8a6adaf53b68260ce5ac51be996800e600":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"workflow_operation","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e0345ec5e37242caa9a51659d0607d8a6adaf53b68260ce5ac51be996800e600","unstructured":"yes","targets":["method_result:create_collection#/methods/create_collection/returns/properties/status"]},
"group#aca0a2602a06ef5a51d2919723892350a4ca052b9e41ae9e1a05cfb07c6d6f8a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"structural_metadata","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"aca0a2602a06ef5a51d2919723892350a4ca052b9e41ae9e1a05cfb07c6d6f8a","unstructured":"yes","targets":["method_input:create_payload_index#/methods/create_payload_index/args"]},
"group#a8c19477d7cc47bf81a3facee5c8ed95c4c827461971afe60c385137eddff58b":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"application_component","ip":[20,980],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a8c19477d7cc47bf81a3facee5c8ed95c4c827461971afe60c385137eddff58b","unstructured":"yes","targets":["method_input:create_payload_index#/methods/create_payload_index/args/properties/collection_name"]},
"group#7b2de98fb73bd7fda1604c70fcae19455bcfcc4962c034237d58f1719757b2b6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"application_component","ip":[30,970],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7b2de98fb73bd7fda1604c70fcae19455bcfcc4962c034237d58f1719757b2b6","unstructured":"yes","targets":["method_input:create_payload_index#/methods/create_payload_index/args/properties/field_name"]},
"group#5a98f77ba7cfc0e823f727810d405a519285a3abc83c07a669ada8c198df85e1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"code_schema","ip":[50,950],"pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"5a98f77ba7cfc0e823f727810d405a519285a3abc83c07a669ada8c198df85e1","unstructured":"yes","targets":["method_input:create_payload_index#/methods/create_payload_index/args/properties/field_schema"]},
"group#7f57cef11c3e61830c13e16c5e93917412f716d9cc0fb0e5cbe4fad9ec38ea78":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"structural_metadata","ip":[20,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7f57cef11c3e61830c13e16c5e93917412f716d9cc0fb0e5cbe4fad9ec38ea78","unstructured":"yes","targets":["method_result:create_payload_index#/methods/create_payload_index/returns"]},
"group#bef6296b98bb6ec76aefebda8667b9d0e8dfb5db1d2d64bc35a9b09e6b4220c7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"workflow_operation","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bef6296b98bb6ec76aefebda8667b9d0e8dfb5db1d2d64bc35a9b09e6b4220c7","unstructured":"no","targets":["method_result:create_payload_index#/methods/create_payload_index/returns/properties/operation_id"]},
"group#57fc6575ca52fb8749ab8a9127810f6f34e3f7c8e4e2eb772804cf56476cc0ac":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"workflow_operation","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"57fc6575ca52fb8749ab8a9127810f6f34e3f7c8e4e2eb772804cf56476cc0ac","unstructured":"yes","targets":["method_result:create_payload_index#/methods/create_payload_index/returns/properties/operation_status"]},
"group#6053fcee0144360116db2fdd9196fb8df2fee611323792a2d718f11b22c99618":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"workflow_operation","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"6053fcee0144360116db2fdd9196fb8df2fee611323792a2d718f11b22c99618","unstructured":"yes","targets":["method_result:create_payload_index#/methods/create_payload_index/returns/properties/status"]},
"group#8aba11ecbc47b462a41ae46d6384895c33c5c5e8d9d1527ad54012dfff86fad0":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":280,"context":"structural_metadata","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8aba11ecbc47b462a41ae46d6384895c33c5c5e8d9d1527ad54012dfff86fad0","unstructured":"yes","targets":["method_input:create_snapshot#/methods/create_snapshot/args"]},
"group#1a5ada1b803b25c2bdf81d89f4100f1beecc583672d9c95c78650b587731ef4f":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":270,"context":"infrastructure","ip":[20,980],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1a5ada1b803b25c2bdf81d89f4100f1beecc583672d9c95c78650b587731ef4f","unstructured":"yes","targets":["method_input:create_snapshot#/methods/create_snapshot/args/properties/collection_name"]},
"group#b1fccf45b944d4c363de5fb6372c4f17570a3468557a58437370d370e65c79cc":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"structural_metadata","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b1fccf45b944d4c363de5fb6372c4f17570a3468557a58437370d370e65c79cc","unstructured":"yes","targets":["method_result:create_snapshot#/methods/create_snapshot/returns"]},
"group#8996b68ca5bce2510a1c44392efc52fab051cfd1f1500c1fa6d8fad9e57d50a6":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"code_schema","ip":[20,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8996b68ca5bce2510a1c44392efc52fab051cfd1f1500c1fa6d8fad9e57d50a6","unstructured":"yes","targets":["method_result:create_snapshot#/methods/create_snapshot/returns/$defs/SnapshotDescription"]},
"group#aecc20ff609b00eff76355a65f9da32b2ae666911a58e76c7474de02767da067":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"aecc20ff609b00eff76355a65f9da32b2ae666911a58e76c7474de02767da067","unstructured":"yes","targets":["method_result:create_snapshot#/methods/create_snapshot/returns/properties/snapshot"]},
"group#306acd2b50e383b0fd3f846f35593627dff3f3b7463f3cbd1ce41d707d2844df":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"workflow_operation","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"306acd2b50e383b0fd3f846f35593627dff3f3b7463f3cbd1ce41d707d2844df","unstructured":"yes","targets":["method_result:create_snapshot#/methods/create_snapshot/returns/properties/status"]},
"group#1202f012e254902ad5b36d32359a4ff46e9b0c6d318117f45c463a49a5478b0c":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"structural_metadata","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1202f012e254902ad5b36d32359a4ff46e9b0c6d318117f45c463a49a5478b0c","unstructured":"yes","targets":["method_input:delete_collection#/methods/delete_collection/args"]},
"group#42f4f732251ac8288ba0071fa6a2e00b2b9f7a3afbdbf97694c45805118a620e":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":200,"context":"infrastructure","ip":[10,990],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"42f4f732251ac8288ba0071fa6a2e00b2b9f7a3afbdbf97694c45805118a620e","unstructured":"yes","targets":["method_input:delete_collection#/methods/delete_collection/args/properties/name"]},
"group#efb9da89b6ecd082e3d12653fb966e7f03f28ab869c6753dd3bd0051450eace8":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"structural_metadata","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"efb9da89b6ecd082e3d12653fb966e7f03f28ab869c6753dd3bd0051450eace8","unstructured":"yes","targets":["method_result:delete_collection#/methods/delete_collection/returns"]},
"group#5d7eb883de22d256b665ac01aca3025c8ac6aa6e0f0837f8e84b4c280dbc40cc":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"workflow_operation","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"5d7eb883de22d256b665ac01aca3025c8ac6aa6e0f0837f8e84b4c280dbc40cc","unstructured":"no","targets":["method_result:delete_collection#/methods/delete_collection/returns/properties/result"]},
"group#5190c763918eb48eb0fb6cecc63298338e38806a13e21135ad0bd7ecb82f0770":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"workflow_operation","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5190c763918eb48eb0fb6cecc63298338e38806a13e21135ad0bd7ecb82f0770","unstructured":"yes","targets":["method_result:delete_collection#/methods/delete_collection/returns/properties/status"]},
"group#72791059d80189e6cdaf738aab7430ed00c94ecc03b504d5160498dc758f375e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"structural_metadata","ip":[20,980],"pii":[240,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"72791059d80189e6cdaf738aab7430ed00c94ecc03b504d5160498dc758f375e","unstructured":"yes","targets":["method_input:delete_points#/methods/delete_points/args"]},
"group#daa40e58901ffd975d6fed272216b74887586a59c416c68a310e9869acb13cd0":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":230,"context":"application_component","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"daa40e58901ffd975d6fed272216b74887586a59c416c68a310e9869acb13cd0","unstructured":"yes","targets":["method_input:delete_points#/methods/delete_points/args/properties/collection_name"]},
"group#dc7cc4903f18b0a1e86472d36f13dc3b5d30f1ab348532c7d4736e595df495d8":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":130,"context":"application_component","ip":[20,980],"pii":[250,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dc7cc4903f18b0a1e86472d36f13dc3b5d30f1ab348532c7d4736e595df495d8","unstructured":"yes","targets":["method_input:delete_points#/methods/delete_points/args/properties/points"]},
"group#94497e84b64aea06dac8cfcc9588ffbf950159d2258741462b6ef3948deb024c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"structural_metadata","ip":[30,970],"pii":[210,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"94497e84b64aea06dac8cfcc9588ffbf950159d2258741462b6ef3948deb024c","unstructured":"yes","targets":["method_input:delete_points#/methods/delete_points/args/properties/points/items"]},
"group#d1a6a4490b13aa97c91f5adde4d656d53e04500b1c57d7b85d0d01f5479ac19f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"structural_metadata","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d1a6a4490b13aa97c91f5adde4d656d53e04500b1c57d7b85d0d01f5479ac19f","unstructured":"yes","targets":["method_result:delete_points#/methods/delete_points/returns"]},
"group#37f38b623022ce06451c7ad2338a93ecbf048758e610a7007ba2e982466d6ab4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"workflow_operation","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"37f38b623022ce06451c7ad2338a93ecbf048758e610a7007ba2e982466d6ab4","unstructured":"no","targets":["method_result:delete_points#/methods/delete_points/returns/properties/operation_id"]},
"group#b9d8dbec86086f1170ce5cb4e7b519015129ac5a2e27a713fb8b99be7bc08380":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"workflow_operation","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b9d8dbec86086f1170ce5cb4e7b519015129ac5a2e27a713fb8b99be7bc08380","unstructured":"yes","targets":["method_result:delete_points#/methods/delete_points/returns/properties/operation_status"]},
"group#6a746316c8220da0ac273edf636f466bc1a3784ad2f6f9049556757d9b65c026":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"workflow_operation","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6a746316c8220da0ac273edf636f466bc1a3784ad2f6f9049556757d9b65c026","unstructured":"yes","targets":["method_result:delete_points#/methods/delete_points/returns/properties/status"]},
"group#07608e7406c63064b6a7e1c7a59913b4ecb4b9c923a8ad7773c01daa3614b1fc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"structural_metadata","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"07608e7406c63064b6a7e1c7a59913b4ecb4b9c923a8ad7773c01daa3614b1fc","unstructured":"yes","targets":["method_input:list_collections#/methods/list_collections/args"]},
"group#7538af54bf11b7295d736ab4611459b95be4466a2ce3a76ecd32fd6a6cb111ea":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"structural_metadata","ip":[10,990],"pii":[120,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7538af54bf11b7295d736ab4611459b95be4466a2ce3a76ecd32fd6a6cb111ea","unstructured":"yes","targets":["method_result:list_collections#/methods/list_collections/returns"]},
"group#dad044d329fe9bcc14b0e9ecad8f02b898e65ea6170e69c0db5e6ead65412636":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":260,"context":"infrastructure","ip":[10,990],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"dad044d329fe9bcc14b0e9ecad8f02b898e65ea6170e69c0db5e6ead65412636","unstructured":"yes","targets":["method_result:list_collections#/methods/list_collections/returns/properties/collections"]},
"group#3e5336c3c2d8cd2bb17046a6427d845e035dfd557ff85a735a25d21605e09735":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"structural_metadata","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3e5336c3c2d8cd2bb17046a6427d845e035dfd557ff85a735a25d21605e09735","unstructured":"yes","targets":["method_result:list_collections#/methods/list_collections/returns/properties/collections/items"]},
"group#28ef9f81e6a757ad5543ae9796c06e8207bf0f01095d6bc8dab84935bf6c5a0d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"structural_metadata","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"28ef9f81e6a757ad5543ae9796c06e8207bf0f01095d6bc8dab84935bf6c5a0d","unstructured":"yes","targets":["method_input:list_snapshots#/methods/list_snapshots/args"]},
"group#763e833e7c5e9f9ff36bb4aee0baa6ef508b57599199b0d131e889d8580bcb78":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":290,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"763e833e7c5e9f9ff36bb4aee0baa6ef508b57599199b0d131e889d8580bcb78","unstructured":"yes","targets":["method_input:list_snapshots#/methods/list_snapshots/args/properties/collection_name"]},
"group#73b8ff6df5c81cddf6037032691ef68d282d9981c4b654ad6426542ba3ba3da2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"structural_metadata","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"73b8ff6df5c81cddf6037032691ef68d282d9981c4b654ad6426542ba3ba3da2","unstructured":"yes","targets":["method_result:list_snapshots#/methods/list_snapshots/returns"]},
"group#f2e4028f0fc557ba706fb5d13f9dd59135a5d09ce7f0d31c3f10210129e86b33":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f2e4028f0fc557ba706fb5d13f9dd59135a5d09ce7f0d31c3f10210129e86b33","unstructured":"yes","targets":["method_result:list_snapshots#/methods/list_snapshots/returns/properties/snapshots"]},
"group#691861018ed49eb95124f50440fe934fbc6d5e5a56fd5b12a606c32a61962dda":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"structural_metadata","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"691861018ed49eb95124f50440fe934fbc6d5e5a56fd5b12a606c32a61962dda","unstructured":"yes","targets":["method_result:list_snapshots#/methods/list_snapshots/returns/properties/snapshots/items"]},
"group#de95439ff7f2af18aeb7b27584e42b9a18efb3c5b547d8e84180effdbfb45927":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"code_schema","ip":[50,950],"pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"de95439ff7f2af18aeb7b27584e42b9a18efb3c5b547d8e84180effdbfb45927","unstructured":"yes","targets":["method_input:scroll_points#/methods/scroll_points/args"]},
"group#3eb085de9357297b9d1542a9a54956524df369c2b1f3b0519fda634d3cb31fa1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":290,"context":"code_schema","ip":[30,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3eb085de9357297b9d1542a9a54956524df369c2b1f3b0519fda634d3cb31fa1","unstructured":"yes","targets":["method_input:scroll_points#/methods/scroll_points/args/properties/collection_name"]},
"group#f75591a7db242ce4e6c944ab7a72acb25698d4aa2a56064bda2e1705b4a8cbbd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"code_schema","ip":[0,1000],"pii":[10,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f75591a7db242ce4e6c944ab7a72acb25698d4aa2a56064bda2e1705b4a8cbbd","unstructured":"no","targets":["method_input:scroll_points#/methods/scroll_points/args/properties/limit"]},
"group#d736896d0367d3d688fbabcf62251242bacfccca4fa1c310844945f16d9cbeea":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"structural_metadata","ip":[40,960],"pii":[240,770]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d736896d0367d3d688fbabcf62251242bacfccca4fa1c310844945f16d9cbeea","unstructured":"yes","targets":["method_result:scroll_points#/methods/scroll_points/returns"]},
"group#dbebdd3dcd7bff23fcd8c7ac19f71ee597cb382cea8ca937441a7bd8a7a399c0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"structural_metadata","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dbebdd3dcd7bff23fcd8c7ac19f71ee597cb382cea8ca937441a7bd8a7a399c0","unstructured":"yes","targets":["method_result:scroll_points#/methods/scroll_points/returns/properties/next_page_offset"]},
"group#fcf36f75b0d81a980928410c70a650e7c3aa6ece9d9cdcaa9191493e48f7f885":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":270,"context":"code_schema","ip":[80,930],"pii":[330,670]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"fcf36f75b0d81a980928410c70a650e7c3aa6ece9d9cdcaa9191493e48f7f885","unstructured":"yes","targets":["method_result:scroll_points#/methods/scroll_points/returns/properties/points"]},
"group#c0c9c6b3d5d10b38e482b1d752dddf5a46270291372e9bd11cc63eb2987a54d3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":280,"context":"arbitrary_content","ip":[60,940],"pii":[210,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c0c9c6b3d5d10b38e482b1d752dddf5a46270291372e9bd11cc63eb2987a54d3","unstructured":"yes","targets":["method_result:scroll_points#/methods/scroll_points/returns/properties/points/items"]},
"group#fa5ded08529bdaca706e0b0867a61dec35b62ba1cb9a599a3be68e9ba909efdd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"code_schema","ip":[50,960],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"fa5ded08529bdaca706e0b0867a61dec35b62ba1cb9a599a3be68e9ba909efdd","unstructured":"yes","targets":["method_input:search_points#/methods/search_points/args"]},
"group#ba30798bf74c16c9349b8927afc04e0e93e9af3301d75dffe6f7adf7e848ad02":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"code_schema","ip":[30,980],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ba30798bf74c16c9349b8927afc04e0e93e9af3301d75dffe6f7adf7e848ad02","unstructured":"yes","targets":["method_input:search_points#/methods/search_points/args/properties/collection_name"]},
"group#8fb401a5baf031b0a1db7a01d30673bc5a13e07e4258caf5763477f29370e65c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"code_schema","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8fb401a5baf031b0a1db7a01d30673bc5a13e07e4258caf5763477f29370e65c","unstructured":"no","targets":["method_input:search_points#/methods/search_points/args/properties/limit"]},
"group#9700ceda7c9c4c4f10228b4124a120e9284c25b72f8947c419a4db4935b45411":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"application_component","ip":[30,970],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9700ceda7c9c4c4f10228b4124a120e9284c25b72f8947c419a4db4935b45411","unstructured":"yes","targets":["method_input:search_points#/methods/search_points/args/properties/vector"]},
"group#fb7ac2405796434a13842d212a36ca5e1164340245e9c7bf9117aafa6b67d188":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"application_component","ip":[30,970],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fb7ac2405796434a13842d212a36ca5e1164340245e9c7bf9117aafa6b67d188","unstructured":"unresolved","targets":["method_input:search_points#/methods/search_points/args/properties/vector/items"]},
"group#60ddb25312248811d4f62772d01819c7bbf33405091f9a45a6412322d782ba1b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"code_schema","ip":[40,960],"pii":[210,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"60ddb25312248811d4f62772d01819c7bbf33405091f9a45a6412322d782ba1b","unstructured":"yes","targets":["method_result:search_points#/methods/search_points/returns"]},
"group#c337816ca07c3f3f7ae5c6d6d615fea2bd937c200afd56a6ab4567370191ce88":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"code_schema","ip":[70,940],"pii":[240,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c337816ca07c3f3f7ae5c6d6d615fea2bd937c200afd56a6ab4567370191ce88","unstructured":"yes","targets":["method_result:search_points#/methods/search_points/returns/properties/results"]},
"group#e2a1e3da516357ce09e28bc27f4b065466aefb35c8f8f77ce12d83555f0cbf22":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":200,"context":"arbitrary_content","ip":[60,940],"pii":[190,810]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e2a1e3da516357ce09e28bc27f4b065466aefb35c8f8f77ce12d83555f0cbf22","unstructured":"yes","targets":["method_result:search_points#/methods/search_points/returns/properties/results/items"]},
"group#af077a57dc5ea0cece2dc8f2055b2c21c1490414fd591cd66389bb73869329ea":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"code_schema","ip":[70,940],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"af077a57dc5ea0cece2dc8f2055b2c21c1490414fd591cd66389bb73869329ea","unstructured":"yes","targets":["method_input:upsert_points#/methods/upsert_points/args"]},
"group#b3d53e4caa16b2300bbb77d0e57672c12a5d858c5aaaadfa1dfeeed53e4f7ae7":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"code_schema","ip":[40,970],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b3d53e4caa16b2300bbb77d0e57672c12a5d858c5aaaadfa1dfeeed53e4f7ae7","unstructured":"yes","targets":["method_input:upsert_points#/methods/upsert_points/args/properties/collection_name"]},
"group#aa4f42aa7d158b58f6068b21c55145072ec170a92bde3b40fbb856a55c2c5252":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"code_schema","ip":[80,930],"pii":[330,680]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"aa4f42aa7d158b58f6068b21c55145072ec170a92bde3b40fbb856a55c2c5252","unstructured":"yes","targets":["method_input:upsert_points#/methods/upsert_points/args/properties/points"]},
"group#090ed1dbdd445e1db0d588771ed13556ccabe8f67aa2e4e271c0790854fc6b3b":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"arbitrary_content","ip":[80,930],"pii":[370,640]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"090ed1dbdd445e1db0d588771ed13556ccabe8f67aa2e4e271c0790854fc6b3b","unstructured":"yes","targets":["method_input:upsert_points#/methods/upsert_points/args/properties/points/items"]},
"group#d96e16e0c8a2678118b8b29034b8c9851e6bee2e849d78dc34e9282b18edab6a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"structural_metadata","ip":[20,980],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d96e16e0c8a2678118b8b29034b8c9851e6bee2e849d78dc34e9282b18edab6a","unstructured":"yes","targets":["method_result:upsert_points#/methods/upsert_points/returns"]},
"group#fead05b220668bc1da359fa4484000514165c388a8a0b8fe1cce9024f66b9a23":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"workflow_operation","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"fead05b220668bc1da359fa4484000514165c388a8a0b8fe1cce9024f66b9a23","unstructured":"no","targets":["method_result:upsert_points#/methods/upsert_points/returns/properties/operation_id"]},
"group#f94e35e224f0e99f63cf75ad35a5b98a8819040823da88a29943787b504834c2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"workflow_operation","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"f94e35e224f0e99f63cf75ad35a5b98a8819040823da88a29943787b504834c2","unstructured":"yes","targets":["method_result:upsert_points#/methods/upsert_points/returns/properties/operation_status"]},
"group#43ca99358c69e4d5b7ca17f5820855ba6def4dd12769b67a731e53d81eeb933f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"workflow_operation","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"43ca99358c69e4d5b7ca17f5820855ba6def4dd12769b67a731e53d81eeb933f","unstructured":"yes","targets":["method_result:upsert_points#/methods/upsert_points/returns/properties/status"]}
}"####,
    }
}
// End source-owned Jev field context.
