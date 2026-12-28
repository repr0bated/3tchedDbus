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
use qdrant_client::{Payload, Qdrant, qdrant};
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"infrastructure","ip":[20,980],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dba7c7281313c2f4c5017846c99d7c8bc3c406f15931ce2f8d638ada52b08d3e","st":[57,590,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"721fd5d084c82da09a2b0265aa79876fb94fb6cfc88d2c5ce89b4125e39e2928","st":[62,970,3],"unstructured":"no","semantic_type_hint":"size"} */ pub size: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"infrastructure","ip":[0,1000],"pii":[40,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"8da807536fb661dfb3c1ce336ce2e9c219185de26506ab7ff575481774995de9","st":[68,920,3],"unstructured":"yes","semantic_type_hint":"timestamp"} */ /// Preserve provider absence; do not synthesize a timestamp.
    #[serde(default)]
    pub creation_time: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"c3bc5017158f2377ac9ad922b059dd88e07eb1b5d5322515b33e820b33a7cdc6","st":[26,960,1],"unstructured":"yes","semantic_type_hint":"hash_digest"} */ #[serde(default)]
    pub checksum: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct CreateSnapshotOutput {
    pub status: String,
    pub snapshot: SnapshotDescription,
}

/// The plugin's only provider transport: Qdrant's gRPC API. Callers reach it
/// through the plugin's D-Bus object; Qdrant's REST port is refused on the
/// host (`deploy/runit/qdrant`), so nothing here may depend on it.
struct QdrantBackend {
    client: Qdrant,
}

/// Dense vector declaration accepted by `create_collection`, in the shape
/// Qdrant documents. Unknown settings are refused instead of dropped.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VectorSpec {
    size: u64,
    distance: String,
    hnsw_config: Option<HnswSpec>,
    quantization_config: Option<QuantizationSpec>,
    on_disk: Option<bool>,
    datatype: Option<String>,
    multivector_config: Option<MultivectorSpec>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HnswSpec {
    m: Option<u64>,
    ef_construct: Option<u64>,
    full_scan_threshold: Option<u64>,
    max_indexing_threads: Option<u64>,
    on_disk: Option<bool>,
    payload_m: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MultivectorSpec {
    comparator: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase", deny_unknown_fields)]
enum QuantizationSpec {
    Scalar {
        r#type: String,
        quantile: Option<f32>,
        always_ram: Option<bool>,
    },
    Product {
        compression: String,
        always_ram: Option<bool>,
    },
    Binary {
        always_ram: Option<bool>,
    },
}

/// Parameterized form of `create_payload_index.field_schema`.
#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
enum IndexSpec {
    Keyword {
        is_tenant: Option<bool>,
        on_disk: Option<bool>,
        enable_hnsw: Option<bool>,
    },
    Integer {
        lookup: Option<bool>,
        range: Option<bool>,
        is_principal: Option<bool>,
        on_disk: Option<bool>,
        enable_hnsw: Option<bool>,
    },
    Float {
        is_principal: Option<bool>,
        on_disk: Option<bool>,
        enable_hnsw: Option<bool>,
    },
    Geo {
        on_disk: Option<bool>,
        enable_hnsw: Option<bool>,
    },
    Text {
        tokenizer: Option<String>,
        lowercase: Option<bool>,
        min_token_len: Option<u64>,
        max_token_len: Option<u64>,
        phrase_matching: Option<bool>,
        on_disk: Option<bool>,
        enable_hnsw: Option<bool>,
    },
    Bool {
        on_disk: Option<bool>,
        enable_hnsw: Option<bool>,
    },
    Datetime {
        is_principal: Option<bool>,
        on_disk: Option<bool>,
        enable_hnsw: Option<bool>,
    },
    Uuid {
        is_tenant: Option<bool>,
        on_disk: Option<bool>,
        enable_hnsw: Option<bool>,
    },
}

impl QdrantBackend {
    fn new() -> Result<Self> {
        let api_key = std::env::var("QDRANT_API_KEY")
            .ok()
            .filter(|v| !v.is_empty());
        Self::with_endpoint(&QdrantPlugin::grpc_endpoint(), api_key)
    }

    fn with_endpoint(endpoint: &str, api_key: Option<String>) -> Result<Self> {
        let parsed = url::Url::parse(endpoint).context("invalid QDRANT_GRPC_URL")?;
        anyhow::ensure!(
            matches!(parsed.scheme(), "http" | "https"),
            "QDRANT_GRPC_URL must use http or https"
        );
        anyhow::ensure!(
            parsed.username().is_empty() && parsed.password().is_none(),
            "QDRANT_GRPC_URL must not contain userinfo"
        );
        anyhow::ensure!(
            parsed.query().is_none() && parsed.fragment().is_none(),
            "QDRANT_GRPC_URL must not contain query or fragment"
        );
        let mut config = Qdrant::from_url(endpoint.trim_end_matches('/'))
            .timeout(Duration::from_secs(30))
            .skip_compatibility_check();
        if let Some(key) = api_key {
            config = config.api_key(key);
        }
        Ok(Self {
            client: config.build().context("build Qdrant gRPC client")?,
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

    async fn collection_names(&self) -> Result<Vec<String>> {
        Ok(self
            .client
            .list_collections()
            .await
            .context("list Qdrant collections")?
            .collections
            .into_iter()
            .map(|item| item.name)
            .collect())
    }

    async fn upsert(
        &self,
        name: &str,
        points: &[serde_json::Value],
    ) -> Result<qdrant::PointsOperationResponse> {
        let points = points
            .iter()
            .map(point_from_json)
            .collect::<Result<Vec<_>>>()?;
        self.client
            .upsert_points(qdrant::UpsertPoints {
                collection_name: name.to_owned(),
                wait: Some(true),
                points,
                ..Default::default()
            })
            .await
            .context("upsert Qdrant points")
    }
}

fn vector_params(spec: VectorSpec) -> Result<qdrant::VectorParams> {
    let distance = qdrant::Distance::from_str_name(&spec.distance)
        .filter(|distance| *distance != qdrant::Distance::UnknownDistance)
        .with_context(|| format!("unknown vector distance '{}'", spec.distance))?;
    let datatype = spec
        .datatype
        .map(|name| match name.as_str() {
            "float32" => Ok(qdrant::Datatype::Float32 as i32),
            "float16" => Ok(qdrant::Datatype::Float16 as i32),
            "uint8" => Ok(qdrant::Datatype::Uint8 as i32),
            _ => Err(anyhow::anyhow!("unknown vector datatype '{name}'")),
        })
        .transpose()?;
    let multivector_config = spec
        .multivector_config
        .map(|config| {
            anyhow::ensure!(
                config.comparator == "max_sim",
                "unknown multivector comparator '{}'",
                config.comparator
            );
            Ok(qdrant::MultiVectorConfig {
                comparator: qdrant::MultiVectorComparator::MaxSim as i32,
            })
        })
        .transpose()?;
    Ok(qdrant::VectorParams {
        size: spec.size,
        distance: distance as i32,
        hnsw_config: spec.hnsw_config.map(|hnsw| qdrant::HnswConfigDiff {
            m: hnsw.m,
            ef_construct: hnsw.ef_construct,
            full_scan_threshold: hnsw.full_scan_threshold,
            max_indexing_threads: hnsw.max_indexing_threads,
            on_disk: hnsw.on_disk,
            payload_m: hnsw.payload_m,
            ..Default::default()
        }),
        quantization_config: spec
            .quantization_config
            .map(quantization_config)
            .transpose()?,
        on_disk: spec.on_disk,
        datatype,
        multivector_config,
        ..Default::default()
    })
}

fn quantization_config(spec: QuantizationSpec) -> Result<qdrant::QuantizationConfig> {
    use qdrant::quantization_config::Quantization;
    let quantization = match spec {
        QuantizationSpec::Scalar {
            r#type,
            quantile,
            always_ram,
        } => {
            anyhow::ensure!(r#type == "int8", "unknown scalar quantization '{type}'", type = r#type);
            Quantization::Scalar(qdrant::ScalarQuantization {
                r#type: qdrant::QuantizationType::Int8 as i32,
                quantile,
                always_ram,
                ..Default::default()
            })
        }
        QuantizationSpec::Product {
            compression,
            always_ram,
        } => Quantization::Product(qdrant::ProductQuantization {
            compression: match compression.as_str() {
                "x4" => qdrant::CompressionRatio::X4,
                "x8" => qdrant::CompressionRatio::X8,
                "x16" => qdrant::CompressionRatio::X16,
                "x32" => qdrant::CompressionRatio::X32,
                "x64" => qdrant::CompressionRatio::X64,
                _ => anyhow::bail!("unknown product compression '{compression}'"),
            } as i32,
            always_ram,
            ..Default::default()
        }),
        QuantizationSpec::Binary { always_ram } => {
            Quantization::Binary(qdrant::BinaryQuantization {
                always_ram,
                ..Default::default()
            })
        }
    };
    Ok(qdrant::QuantizationConfig {
        quantization: Some(quantization),
    })
}

/// One unnamed vector declaration, or a map of named ones.
fn vectors_config(value: &serde_json::Value) -> Result<qdrant::VectorsConfig> {
    use qdrant::vectors_config::Config;
    let object = value
        .as_object()
        .context("vectors_config must be an object")?;
    let parse = |value: &serde_json::Value| -> Result<qdrant::VectorParams> {
        vector_params(serde_json::from_value(value.clone()).context("invalid vector parameters")?)
    };
    let config = if object.get("size").is_some_and(|size| !size.is_object()) {
        Config::Params(parse(value)?)
    } else {
        Config::ParamsMap(qdrant::VectorParamsMap {
            map: object
                .iter()
                .map(|(name, value)| Ok((name.clone(), parse(value)?)))
                .collect::<Result<_>>()?,
        })
    };
    Ok(qdrant::VectorsConfig {
        config: Some(config),
    })
}

fn point_id_from_json(value: &serde_json::Value) -> Result<qdrant::PointId> {
    use qdrant::point_id::PointIdOptions;
    let id = if let Some(number) = value.as_u64() {
        PointIdOptions::Num(number)
    } else {
        let text = value
            .as_str()
            .context("Qdrant point id must be an unsigned integer or UUID string")?;
        uuid::Uuid::parse_str(text).context("Qdrant point id is not a UUID")?;
        PointIdOptions::Uuid(text.to_owned())
    };
    Ok(qdrant::PointId {
        point_id_options: Some(id),
    })
}

fn point_id_to_json(id: Option<qdrant::PointId>) -> Result<serde_json::Value> {
    use qdrant::point_id::PointIdOptions;
    match id.and_then(|id| id.point_id_options) {
        Some(PointIdOptions::Num(number)) => Ok(number.into()),
        Some(PointIdOptions::Uuid(uuid)) => Ok(uuid.into()),
        None => anyhow::bail!("Qdrant point omitted its id"),
    }
}

/// Dense `[..]`, multi-dense `[[..]]` or sparse `{"indices","values"}`.
fn vector_from_json(value: &serde_json::Value) -> Result<qdrant::Vector> {
    use qdrant::vector::Vector;
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Sparse {
        indices: Vec<u32>,
        values: Vec<f32>,
    }
    let vector = if value.is_object() {
        let sparse: Sparse =
            serde_json::from_value(value.clone()).context("invalid sparse vector")?;
        anyhow::ensure!(
            sparse.indices.len() == sparse.values.len(),
            "sparse vector indices and values differ in length"
        );
        Vector::Sparse(qdrant::SparseVector {
            values: sparse.values,
            indices: sparse.indices,
        })
    } else if value.get(0).is_some_and(serde_json::Value::is_array) {
        let rows: Vec<Vec<f32>> =
            serde_json::from_value(value.clone()).context("invalid multi-dense vector")?;
        Vector::MultiDense(qdrant::MultiDenseVector {
            vectors: rows
                .into_iter()
                .map(|data| qdrant::DenseVector { data })
                .collect(),
        })
    } else {
        Vector::Dense(qdrant::DenseVector {
            data: serde_json::from_value(value.clone()).context("invalid dense vector")?,
        })
    };
    Ok(qdrant::Vector {
        vector: Some(vector),
        ..Default::default()
    })
}

fn point_from_json(value: &serde_json::Value) -> Result<qdrant::PointStruct> {
    use qdrant::vectors::VectorsOptions;
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Point {
        id: serde_json::Value,
        vector: serde_json::Value,
        #[serde(default)]
        payload: Option<serde_json::Map<String, serde_json::Value>>,
    }
    let point: Point = serde_json::from_value(value.clone()).context("invalid Qdrant point")?;
    let vectors = match &point.vector {
        // An object is a set of named vectors, as in Qdrant's own contract.
        serde_json::Value::Object(named) => VectorsOptions::Vectors(qdrant::NamedVectors {
            vectors: named
                .iter()
                .map(|(name, vector)| Ok((name.clone(), vector_from_json(vector)?)))
                .collect::<Result<_>>()?,
        }),
        vector => VectorsOptions::Vector(vector_from_json(vector)?),
    };
    Ok(qdrant::PointStruct {
        id: Some(point_id_from_json(&point.id)?),
        payload: Payload::from(point.payload.unwrap_or_default()).into(),
        vectors: Some(qdrant::Vectors {
            vectors_options: Some(vectors),
        }),
    })
}

fn field_index(
    schema: &serde_json::Value,
) -> Result<(qdrant::FieldType, Option<qdrant::PayloadIndexParams>)> {
    use qdrant::{FieldType, payload_index_params::IndexParams};
    if let Some(name) = schema.as_str() {
        let field_type = match name {
            "keyword" => FieldType::Keyword,
            "integer" => FieldType::Integer,
            "float" => FieldType::Float,
            "geo" => FieldType::Geo,
            "text" => FieldType::Text,
            "bool" => FieldType::Bool,
            "datetime" => FieldType::Datetime,
            "uuid" => FieldType::Uuid,
            _ => anyhow::bail!("unknown payload index type '{name}'"),
        };
        return Ok((field_type, None));
    }
    let spec: IndexSpec =
        serde_json::from_value(schema.clone()).context("invalid payload index field_schema")?;
    let (field_type, params) = match spec {
        IndexSpec::Keyword {
            is_tenant,
            on_disk,
            enable_hnsw,
        } => (
            FieldType::Keyword,
            IndexParams::KeywordIndexParams(qdrant::KeywordIndexParams {
                is_tenant,
                on_disk,
                enable_hnsw,
                ..Default::default()
            }),
        ),
        IndexSpec::Integer {
            lookup,
            range,
            is_principal,
            on_disk,
            enable_hnsw,
        } => (
            FieldType::Integer,
            IndexParams::IntegerIndexParams(qdrant::IntegerIndexParams {
                lookup,
                range,
                is_principal,
                on_disk,
                enable_hnsw,
                ..Default::default()
            }),
        ),
        IndexSpec::Float {
            is_principal,
            on_disk,
            enable_hnsw,
        } => (
            FieldType::Float,
            IndexParams::FloatIndexParams(qdrant::FloatIndexParams {
                is_principal,
                on_disk,
                enable_hnsw,
                ..Default::default()
            }),
        ),
        IndexSpec::Geo {
            on_disk,
            enable_hnsw,
        } => (
            FieldType::Geo,
            IndexParams::GeoIndexParams(qdrant::GeoIndexParams {
                on_disk,
                enable_hnsw,
                ..Default::default()
            }),
        ),
        IndexSpec::Text {
            tokenizer,
            lowercase,
            min_token_len,
            max_token_len,
            phrase_matching,
            on_disk,
            enable_hnsw,
        } => (
            FieldType::Text,
            IndexParams::TextIndexParams(qdrant::TextIndexParams {
                tokenizer: match tokenizer.as_deref() {
                    None | Some("word") => qdrant::TokenizerType::Word,
                    Some("prefix") => qdrant::TokenizerType::Prefix,
                    Some("whitespace") => qdrant::TokenizerType::Whitespace,
                    Some("multilingual") => qdrant::TokenizerType::Multilingual,
                    Some(other) => anyhow::bail!("unknown text tokenizer '{other}'"),
                } as i32,
                lowercase,
                min_token_len,
                max_token_len,
                phrase_matching,
                on_disk,
                enable_hnsw,
                ..Default::default()
            }),
        ),
        IndexSpec::Bool {
            on_disk,
            enable_hnsw,
        } => (
            FieldType::Bool,
            IndexParams::BoolIndexParams(qdrant::BoolIndexParams {
                on_disk,
                enable_hnsw,
                ..Default::default()
            }),
        ),
        IndexSpec::Datetime {
            is_principal,
            on_disk,
            enable_hnsw,
        } => (
            FieldType::Datetime,
            IndexParams::DatetimeIndexParams(qdrant::DatetimeIndexParams {
                is_principal,
                on_disk,
                enable_hnsw,
                ..Default::default()
            }),
        ),
        IndexSpec::Uuid {
            is_tenant,
            on_disk,
            enable_hnsw,
        } => (
            FieldType::Uuid,
            IndexParams::UuidIndexParams(qdrant::UuidIndexParams {
                is_tenant,
                on_disk,
                enable_hnsw,
                ..Default::default()
            }),
        ),
    };
    Ok((
        field_type,
        Some(qdrant::PayloadIndexParams {
            index_params: Some(params),
        }),
    ))
}

fn collection_mutation(response: qdrant::CollectionOperationResponse) -> Result<serde_json::Value> {
    Ok(serde_json::to_value(CollectionMutationOutput {
        status: "ok".to_string(),
        result: response.result,
    })?)
}

fn operation_mutation(response: qdrant::PointsOperationResponse) -> Result<serde_json::Value> {
    let result = response.result.context("Qdrant operation omitted result")?;
    let operation_status = match qdrant::UpdateStatus::try_from(result.status) {
        Ok(qdrant::UpdateStatus::Acknowledged) => "acknowledged",
        Ok(qdrant::UpdateStatus::Completed) => "completed",
        Ok(qdrant::UpdateStatus::ClockRejected) => "clock_rejected",
        Ok(qdrant::UpdateStatus::WaitTimeout) => "wait_timeout",
        Ok(qdrant::UpdateStatus::UnknownUpdateStatus) | Err(_) => {
            anyhow::bail!("Qdrant operation returned an unknown status")
        }
    };
    Ok(serde_json::to_value(OperationMutationOutput {
        status: "ok".to_string(),
        operation_id: result
            .operation_id
            .context("Qdrant operation omitted operation_id")?,
        operation_status: operation_status.to_string(),
    })?)
}

fn snapshot_description(snapshot: qdrant::SnapshotDescription) -> Result<SnapshotDescription> {
    Ok(SnapshotDescription {
        name: snapshot.name,
        size: u64::try_from(snapshot.size).context("Qdrant snapshot size is negative")?,
        creation_time: snapshot
            .creation_time
            .map(|time| {
                chrono::DateTime::from_timestamp(time.seconds, 0)
                    .map(|time| time.format("%Y-%m-%dT%H:%M:%S").to_string())
                    .context("Qdrant snapshot creation time is out of range")
            })
            .transpose()?,
        checksum: snapshot.checksum,
    })
}

fn quantization_name(config: &qdrant::QuantizationConfig) -> Option<String> {
    use qdrant::quantization_config::Quantization;
    config.quantization.as_ref().map(|kind| {
        match kind {
            Quantization::Scalar(_) => "scalar",
            Quantization::Product(_) => "product",
            Quantization::Binary(_) => "binary",
            Quantization::Turboquant(_) => "turboquant",
        }
        .to_string()
    })
}

fn hnsw_json(hnsw: &qdrant::HnswConfigDiff) -> serde_json::Value {
    serde_json::json!({
        "m": hnsw.m,
        "ef_construct": hnsw.ef_construct,
        "full_scan_threshold": hnsw.full_scan_threshold,
        "max_indexing_threads": hnsw.max_indexing_threads,
        "on_disk": hnsw.on_disk,
        "payload_m": hnsw.payload_m,
    })
}

/// Project the provider's typed collection detail into the sealed state type.
fn collection_info(name: &str, info: qdrant::CollectionInfo) -> Result<QdrantCollectionInfo> {
    let status = match qdrant::CollectionStatus::try_from(info.status) {
        Ok(qdrant::CollectionStatus::Green) => "green",
        Ok(qdrant::CollectionStatus::Yellow) => "yellow",
        Ok(qdrant::CollectionStatus::Red) => "red",
        Ok(qdrant::CollectionStatus::Grey) => "grey",
        Ok(qdrant::CollectionStatus::UnknownCollectionStatus) | Err(_) => "unknown",
    };
    let optimizer = info
        .optimizer_status
        .context("collection omitted optimizer status")?;
    let config = info.config.context("collection omitted config")?;
    let params = config.params.context("collection omitted params")?;
    let vectors = match params.vectors_config.and_then(|vectors| vectors.config) {
        Some(qdrant::vectors_config::Config::Params(vectors)) => vectors,
        _ => anyhow::bail!("only collections with one unnamed dense vector fit the sealed state"),
    };
    let hnsw = config
        .hnsw_config
        .context("collection omitted HNSW config")?;
    let optimizers = config
        .optimizer_config
        .context("collection omitted optimizer config")?;
    let small = |value: Option<u64>, field: &str| -> Result<u32> {
        u32::try_from(value.with_context(|| format!("collection omitted {field}"))?)
            .with_context(|| format!("collection {field} is out of range"))
    };
    Ok(QdrantCollectionInfo {
        name: name.to_owned(),
        status: status.to_string(),
        optimizer_status: if optimizer.ok {
            "ok".to_string()
        } else {
            optimizer.error
        },
        points_count: info.points_count,
        indexed_vectors_count: info.indexed_vectors_count,
        segments_count: info.segments_count,
        config: QdrantCollectionConfig {
            params: QdrantCollectionParams {
                vectors: QdrantVectorParams {
                    size: vectors.size,
                    distance: qdrant::Distance::try_from(vectors.distance)
                        .context("collection distance is unknown")?
                        .as_str_name()
                        .to_string(),
                    hnsw_config: vectors.hnsw_config.as_ref().map(hnsw_json),
                    quantization_config: vectors
                        .quantization_config
                        .as_ref()
                        .and_then(quantization_name),
                    on_disk: vectors.on_disk,
                    datatype: vectors
                        .datatype
                        .and_then(|datatype| qdrant::Datatype::try_from(datatype).ok())
                        .filter(|datatype| *datatype != qdrant::Datatype::Default)
                        .map(|datatype| datatype.as_str_name().to_lowercase()),
                    multivector_config: vectors
                        .multivector_config
                        .map(|_| serde_json::json!({"comparator": "max_sim"})),
                },
                shard_number: Some(params.shard_number),
                replication_factor: params.replication_factor,
                write_consistency_factor: params.write_consistency_factor,
                read_fan_out_factor: params.read_fan_out_factor,
                on_disk_payload: Some(params.on_disk_payload),
                sparse_vectors: params
                    .sparse_vectors_config
                    .filter(|sparse| !sparse.map.is_empty())
                    .map(|sparse| {
                        sparse
                            .map
                            .into_iter()
                            .map(|(name, params)| {
                                let on_disk = params.index.and_then(|index| index.on_disk);
                                (name, serde_json::json!({"index": {"on_disk": on_disk}}))
                            })
                            .collect::<serde_json::Map<_, _>>()
                            .into()
                    }),
            },
            hnsw_config: QdrantHnswConfig {
                m: small(hnsw.m, "HNSW m")?,
                ef_construct: small(hnsw.ef_construct, "HNSW ef_construct")?,
                full_scan_threshold: small(hnsw.full_scan_threshold, "HNSW full_scan_threshold")?,
                // Zero is Qdrant's own "choose automatically" value.
                max_indexing_threads: small(
                    hnsw.max_indexing_threads.or(Some(0)),
                    "HNSW max_indexing_threads",
                )?,
                on_disk: hnsw.on_disk,
                payload_m: hnsw.payload_m.and_then(|m| u32::try_from(m).ok()),
                m0: None,
            },
            optimizer_config: QdrantOptimizersConfig {
                deleted_threshold: optimizers
                    .deleted_threshold
                    .context("collection omitted deleted_threshold")?,
                vacuum_min_vector_number: optimizers
                    .vacuum_min_vector_number
                    .context("collection omitted vacuum_min_vector_number")?,
                // Unset means automatic for the next two; the sealed state
                // carries that as zero.
                default_segment_number: small(
                    optimizers.default_segment_number.or(Some(0)),
                    "default_segment_number",
                )?,
                max_segment_size: optimizers.max_segment_size.unwrap_or(0),
                flush_interval_sec: optimizers
                    .flush_interval_sec
                    .context("collection omitted flush_interval_sec")?,
                indexing_threshold: optimizers.indexing_threshold,
            },
            quantization_config: config
                .quantization_config
                .as_ref()
                .and_then(quantization_name),
            wal_config: config.wal_config.map(|wal| {
                serde_json::json!({
                    "wal_capacity_mb": wal.wal_capacity_mb,
                    "wal_segments_ahead": wal.wal_segments_ahead,
                    "wal_retain_closed": wal.wal_retain_closed,
                })
            }),
            strict_mode_config: config.strict_mode_config.map(|strict| {
                serde_json::json!({
                    "enabled": strict.enabled,
                    "max_query_limit": strict.max_query_limit,
                    "max_timeout": strict.max_timeout,
                })
            }),
            metadata: (!config.metadata.is_empty())
                .then(|| serde_json::Value::from(Payload::from(config.metadata))),
        },
        payload_schema: info
            .payload_schema
            .into_iter()
            .map(|(field, index)| {
                let data_type = qdrant::PayloadSchemaType::try_from(index.data_type)
                    .map_or("unknown".to_string(), |kind| {
                        kind.as_str_name().to_lowercase()
                    });
                (
                    field,
                    serde_json::json!({"data_type": data_type, "points": index.points}),
                )
            })
            .collect::<serde_json::Map<_, _>>()
            .into(),
    })
}

pub async fn dispatch_qdrant_method(
    method: &str,
    args: &serde_json::Value,
) -> Result<serde_json::Value> {
    let backend = QdrantBackend::new()?;
    dispatch_qdrant_method_with_backend(&backend, method, args).await
}

/// Upsert points, creating a Cosine collection of `vector_dim` when missing.
pub async fn upsert_points(
    collection_name: &str,
    vector_dim: u64,
    points: Vec<serde_json::Value>,
) -> Result<()> {
    let backend = QdrantBackend::new()?;
    let name = QdrantBackend::collection_segment(collection_name)?;
    if !backend
        .client
        .collection_exists(name)
        .await
        .context("probe Qdrant collection")?
    {
        let created = backend
            .client
            .create_collection(qdrant::CreateCollection {
                collection_name: name.to_owned(),
                vectors_config: Some(vectors_config(&serde_json::json!({
                    "size": vector_dim, "distance": "Cosine"
                }))?),
                ..Default::default()
            })
            .await;
        // Losing a creation race is success; any other failure is not.
        if let Err(error) = created {
            anyhow::ensure!(
                error.to_string().contains("already exists"),
                "create Qdrant collection {name}: {error}"
            );
        }
    }
    backend.upsert(name, &points).await?;
    Ok(())
}

/// Read the real, current Qdrant state (server info + every collection's full
/// detail) for publication into the SHM projection. Used by the bridge's
/// typed dispatch, which has no other way to observe this plugin's live
/// state — the per-method responses above are each a narrow slice, not the
/// plugin's full state.
pub async fn current_state(collection_prefix: Option<&str>) -> Result<QdrantState> {
    let backend = QdrantBackend::new()?;
    let server = backend
        .client
        .health_check()
        .await
        .context("read Qdrant server info")?;
    let mut collections = Vec::new();
    for name in backend.collection_names().await? {
        if collection_prefix.is_some_and(|prefix| !name.starts_with(prefix)) {
            continue;
        }
        let detail = backend
            .client
            .collection_info(name.as_str())
            .await
            .with_context(|| format!("read collection info for '{name}'"))?
            .result
            .with_context(|| format!("Qdrant omitted collection info for '{name}'"))?;
        // One collection the sealed state cannot describe must not hide the rest.
        match collection_info(&name, detail) {
            Ok(info) => collections.push(info),
            Err(error) => {
                tracing::warn!(%error, collection = %name, "Qdrant collection left out of state")
            }
        }
    }

    Ok(QdrantState {
        version: server.version,
        title: server.title,
        commit: server.commit.unwrap_or_default(),
        http_endpoint: QdrantPlugin::http_endpoint(),
        grpc_endpoint: QdrantPlugin::grpc_endpoint(),
        collections,
        cluster_status: None,
        telemetry: None,
    })
}

async fn dispatch_qdrant_method_with_backend(
    backend: &QdrantBackend,
    method: &str,
    args: &serde_json::Value,
) -> Result<serde_json::Value> {
    let client = &backend.client;
    match method {
        "create_collection" => {
            let i: CreateCollectionInput = serde_json::from_value(args.clone())
                .context("invalid create_collection arguments")?;
            let name = QdrantBackend::collection_segment(&i.name)?;
            collection_mutation(
                client
                    .create_collection(qdrant::CreateCollection {
                        collection_name: name.to_owned(),
                        vectors_config: Some(vectors_config(&i.vectors_config)?),
                        ..Default::default()
                    })
                    .await
                    .context("create Qdrant collection")?,
            )
        }
        "delete_collection" => {
            let i: DeleteCollectionInput = serde_json::from_value(args.clone())
                .context("invalid delete_collection arguments")?;
            let name = QdrantBackend::collection_segment(&i.name)?;
            collection_mutation(
                client
                    .delete_collection(name)
                    .await
                    .context("delete Qdrant collection")?,
            )
        }
        "list_collections" => Ok(serde_json::to_value(ListCollectionsOutput {
            collections: backend.collection_names().await?,
        })?),
        "upsert_points" => {
            let i: UpsertPointsInput =
                serde_json::from_value(args.clone()).context("invalid upsert_points arguments")?;
            let name = QdrantBackend::collection_segment(&i.collection_name)?;
            operation_mutation(backend.upsert(name, &i.points).await?)
        }
        "search_points" => {
            let i: SearchPointsInput =
                serde_json::from_value(args.clone()).context("invalid search_points arguments")?;
            let name = QdrantBackend::collection_segment(&i.collection_name)?;
            let found = client
                .search_points(qdrant::SearchPoints {
                    collection_name: name.to_owned(),
                    vector: i.vector,
                    limit: i.limit as u64,
                    with_payload: Some(false.into()),
                    with_vectors: Some(false.into()),
                    ..Default::default()
                })
                .await
                .context("search Qdrant points")?;
            Ok(serde_json::to_value(SearchPointsOutput {
                results: found
                    .result
                    .into_iter()
                    .map(|point| {
                        Ok(serde_json::json!({
                            "id": point_id_to_json(point.id)?,
                            "version": point.version,
                            "score": point.score,
                        }))
                    })
                    .collect::<Result<_>>()?,
            })?)
        }
        "delete_points" => {
            let i: DeletePointsInput =
                serde_json::from_value(args.clone()).context("invalid delete_points arguments")?;
            let name = QdrantBackend::collection_segment(&i.collection_name)?;
            let ids = i
                .points
                .iter()
                .map(point_id_from_json)
                .collect::<Result<Vec<_>>>()?;
            operation_mutation(
                client
                    .delete_points(qdrant::DeletePoints {
                        collection_name: name.to_owned(),
                        wait: Some(true),
                        points: Some(ids.into()),
                        ..Default::default()
                    })
                    .await
                    .context("delete Qdrant points")?,
            )
        }
        "scroll_points" => {
            let i: ScrollPointsInput =
                serde_json::from_value(args.clone()).context("invalid scroll_points arguments")?;
            let name = QdrantBackend::collection_segment(&i.collection_name)?;
            let page = client
                .scroll(qdrant::ScrollPoints {
                    collection_name: name.to_owned(),
                    limit: Some(u32::try_from(i.limit).context("scroll limit is out of range")?),
                    with_payload: Some(true.into()),
                    with_vectors: Some(false.into()),
                    ..Default::default()
                })
                .await
                .context("scroll Qdrant points")?;
            Ok(serde_json::to_value(ScrollPointsOutput {
                points: page
                    .result
                    .into_iter()
                    .map(|point| {
                        Ok(serde_json::json!({
                            "id": point_id_to_json(point.id)?,
                            "payload": serde_json::Value::from(Payload::from(point.payload)),
                        }))
                    })
                    .collect::<Result<_>>()?,
                next_page_offset: page
                    .next_page_offset
                    .map(|id| point_id_to_json(Some(id)))
                    .transpose()?,
            })?)
        }
        "create_snapshot" => {
            let i: CreateSnapshotInput = serde_json::from_value(args.clone())
                .context("invalid create_snapshot arguments")?;
            let name = QdrantBackend::collection_segment(&i.collection_name)?;
            let created = client
                .create_snapshot(name)
                .await
                .context("create Qdrant snapshot")?
                .snapshot_description
                .context("Qdrant snapshot omitted result")?;
            Ok(serde_json::to_value(CreateSnapshotOutput {
                status: "ok".to_string(),
                snapshot: snapshot_description(created)?,
            })?)
        }
        "list_snapshots" => {
            let i: ListSnapshotsInput =
                serde_json::from_value(args.clone()).context("invalid list_snapshots arguments")?;
            let name = QdrantBackend::collection_segment(&i.collection_name)?;
            Ok(serde_json::to_value(ListSnapshotsOutput {
                snapshots: client
                    .list_snapshots(name)
                    .await
                    .context("list Qdrant snapshots")?
                    .snapshot_descriptions
                    .into_iter()
                    .map(|snapshot| snapshot.name)
                    .collect(),
            })?)
        }
        "create_payload_index" => {
            let i: CreatePayloadIndexInput = serde_json::from_value(args.clone())
                .context("invalid create_payload_index arguments")?;
            let name = QdrantBackend::collection_segment(&i.collection_name)?;
            let (field_type, params) = field_index(&i.field_schema)?;
            operation_mutation(
                client
                    .create_field_index(qdrant::CreateFieldIndexCollection {
                        collection_name: name.to_owned(),
                        wait: Some(true),
                        field_name: i.field_name,
                        field_type: Some(field_type as i32),
                        field_index_params: params,
                        ..Default::default()
                    })
                    .await
                    .context("create Qdrant payload index")?,
            )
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
"group#dba7c7281313c2f4c5017846c99d7c8bc3c406f15931ce2f8d638ada52b08d3e":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"infrastructure","ip":[20,980],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dba7c7281313c2f4c5017846c99d7c8bc3c406f15931ce2f8d638ada52b08d3e","st":[57,590,3],"unstructured":"yes","targets":["method_result:create_snapshot#/methods/create_snapshot/returns/$defs/SnapshotDescription/properties/name"]},
"group#721fd5d084c82da09a2b0265aa79876fb94fb6cfc88d2c5ce89b4125e39e2928":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"721fd5d084c82da09a2b0265aa79876fb94fb6cfc88d2c5ce89b4125e39e2928","st":[62,970,3],"unstructured":"no","targets":["method_result:create_snapshot#/methods/create_snapshot/returns/$defs/SnapshotDescription/properties/size"]},
"group#8da807536fb661dfb3c1ce336ce2e9c219185de26506ab7ff575481774995de9":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"infrastructure","ip":[0,1000],"pii":[40,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"8da807536fb661dfb3c1ce336ce2e9c219185de26506ab7ff575481774995de9","st":[68,920,3],"unstructured":"yes","targets":["method_result:create_snapshot#/methods/create_snapshot/returns/$defs/SnapshotDescription/properties/creation_time"]},
"group#c3bc5017158f2377ac9ad922b059dd88e07eb1b5d5322515b33e820b33a7cdc6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"c3bc5017158f2377ac9ad922b059dd88e07eb1b5d5322515b33e820b33a7cdc6","st":[26,960,1],"unstructured":"yes","targets":["method_result:create_snapshot#/methods/create_snapshot/returns/$defs/SnapshotDescription/properties/checksum"]},
"group#aef12ad34046a6380562d7472e58c2edf485f56c2410df8105c49eb9d175cec5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"aef12ad34046a6380562d7472e58c2edf485f56c2410df8105c49eb9d175cec5","st":[64,480,3],"unstructured":"yes","targets":["state#/fields/cluster_status"]},
"group#bae021096c20c558d3ff0758622f0f10620d25e93a10fc7f6e5fb6b881ec1259":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"application_component","ip":[30,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"bae021096c20c558d3ff0758622f0f10620d25e93a10fc7f6e5fb6b881ec1259","st":[3,990,3],"unstructured":"yes","targets":["state#/fields/collections"]},
"group#f6bb5ae8aeb4a175741280495e9356e4e59070133d6accfac5fe338a9b6e7d69":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"structural_metadata","ip":[20,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f6bb5ae8aeb4a175741280495e9356e4e59070133d6accfac5fe338a9b6e7d69","st":[65,530,3],"unstructured":"yes","targets":["state#/fields/collections/field_type/array"]},
"group#fafe5e21680b1b4effc8d87037c3fa3db984c2f8f1d906b7155cca20267c4b28":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"application_component","ip":[20,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"fafe5e21680b1b4effc8d87037c3fa3db984c2f8f1d906b7155cca20267c4b28","st":[65,980,3],"unstructured":"yes","targets":["state#/fields/collections/field_type/array/object/config"]},
"group#c8e006c8f97b1e01bdd39777a4a50207719afde6dd1ed7e488fbd19600fe4032":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"application_component","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"c8e006c8f97b1e01bdd39777a4a50207719afde6dd1ed7e488fbd19600fe4032","st":[65,990,3],"unstructured":"yes","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/hnsw_config"]},
"group#25394b2986c52b85e9080279f8e282e700ce3ddc1c93021bf12dce16b5b8ecf8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"application_component","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"25394b2986c52b85e9080279f8e282e700ce3ddc1c93021bf12dce16b5b8ecf8","st":[30,940,3],"unstructured":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/hnsw_config/field_type/object/ef_construct"]},
"group#51fe74b16643981d08ea6eefcfa6248786c453987c03904e5c769ba584f62419":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"application_component","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"51fe74b16643981d08ea6eefcfa6248786c453987c03904e5c769ba584f62419","st":[30,830,3],"unstructured":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/hnsw_config/field_type/object/full_scan_threshold"]},
"group#c83b348747c39188780ea53c039ed37c7e427e1c253b54b794dc1fe9348e4948":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"application_component","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"c83b348747c39188780ea53c039ed37c7e427e1c253b54b794dc1fe9348e4948","st":[30,950,3],"unstructured":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/hnsw_config/field_type/object/m"]},
"group#d78e66387a76cebaa61d4c7c4c9dee63dd88c3929f8318b8a796c9e0552dde1b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"application_component","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"d78e66387a76cebaa61d4c7c4c9dee63dd88c3929f8318b8a796c9e0552dde1b","st":[30,950,3],"unstructured":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/hnsw_config/field_type/object/m0"]},
"group#d8ec99ca8684a822564c3660d138621cfa3dbe4f399ec5c9e1e58a75bc5dbedb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"application_component","ip":[0,1000],"pii":[10,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"d8ec99ca8684a822564c3660d138621cfa3dbe4f399ec5c9e1e58a75bc5dbedb","st":[8,690,3],"unstructured":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/hnsw_config/field_type/object/max_indexing_threads"]},
"group#d471b731b3b6567c759210d002b85fd70b502ce46d28e36892e7d1a3d278f3f0":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"application_component","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"d471b731b3b6567c759210d002b85fd70b502ce46d28e36892e7d1a3d278f3f0","st":[1,1000,3],"unstructured":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/hnsw_config/field_type/object/on_disk"]},
"group#65a64db8a3f414f9494a90a1f5aca4525e2c3ee580e4a49f3656a605304b2f09":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"65a64db8a3f414f9494a90a1f5aca4525e2c3ee580e4a49f3656a605304b2f09","st":[30,950,3],"unstructured":"unresolved","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/hnsw_config/field_type/object/payload_m"]},
"group#d5091525496f4f094cd25c0cfc7f7bca90f3b5d7613cd6265bd86718fd902021":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"application_component","ip":[30,970],"pii":[280,720]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d5091525496f4f094cd25c0cfc7f7bca90f3b5d7613cd6265bd86718fd902021","st":[70,370,3],"unstructured":"yes","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/metadata"]},
"group#deca3c02052fe14c95f2812226588742cf2d654ef85dd5bc2f34bd4e184b82f1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"application_component","ip":[20,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"deca3c02052fe14c95f2812226588742cf2d654ef85dd5bc2f34bd4e184b82f1","st":[65,990,3],"unstructured":"yes","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/optimizer_config"]},
"group#159385682fd334e0159369aa5e70b9600b4555500cb7e8130085856d95813e78":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"159385682fd334e0159369aa5e70b9600b4555500cb7e8130085856d95813e78","st":[30,510,3],"unstructured":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/optimizer_config/field_type/object/default_segment_number"]},
"group#3bacec17f2724cef147ebfa03541fcb7b30b6c7f0df1c1d168d657e28c926f9c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"application_component","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"3bacec17f2724cef147ebfa03541fcb7b30b6c7f0df1c1d168d657e28c926f9c","st":[41,870,3],"unstructured":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/optimizer_config/field_type/object/deleted_threshold"]},
"group#cc114de8ede9e38548a0a6d6ec229da43dac10c2e4d978e7d0596c9bc6658bab":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"application_component","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cc114de8ede9e38548a0a6d6ec229da43dac10c2e4d978e7d0596c9bc6658bab","st":[17,750,3],"unstructured":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/optimizer_config/field_type/object/flush_interval_sec"]},
"group#5dad64b8ceafe6a07aa4e7f54234503a927bc5250d456783a090d8a99f332e2e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"application_component","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"5dad64b8ceafe6a07aa4e7f54234503a927bc5250d456783a090d8a99f332e2e","st":[30,720,3],"unstructured":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/optimizer_config/field_type/object/indexing_threshold"]},
"group#e8df4fb05123111f5ccaf38b1f2b18daf503852efa592b4339af0188995d9939":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"application_component","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"e8df4fb05123111f5ccaf38b1f2b18daf503852efa592b4339af0188995d9939","st":[30,570,3],"unstructured":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/optimizer_config/field_type/object/max_segment_size"]},
"group#0d9865f100d6a81bf95fa3aa73f5d3f021794386c1fdb03ae2d873efc653e2ec":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"application_component","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"0d9865f100d6a81bf95fa3aa73f5d3f021794386c1fdb03ae2d873efc653e2ec","st":[8,680,3],"unstructured":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/optimizer_config/field_type/object/vacuum_min_vector_number"]},
"group#c1b2655501307e5873f1bf2a84cabfd24c5dc3c91dc0dad10b815dafac0fdcee":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"application_component","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c1b2655501307e5873f1bf2a84cabfd24c5dc3c91dc0dad10b815dafac0fdcee","st":[65,990,3],"unstructured":"yes","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/params"]},
"group#a8e193962cdd335451400080641bee69dcd7ffe16d464839471f59c407ca127e":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"application_component","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"a8e193962cdd335451400080641bee69dcd7ffe16d464839471f59c407ca127e","st":[1,1000,3],"unstructured":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/params/field_type/object/on_disk_payload"]},
"group#3f10133bd15ae936dfac17f057f65275da3bb4634cd7aca091e02acfc7c00785":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"application_component","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"3f10133bd15ae936dfac17f057f65275da3bb4634cd7aca091e02acfc7c00785","st":[30,720,3],"unstructured":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/params/field_type/object/read_fan_out_factor"]},
"group#a74cd3fa5579f677496295022653720b75ed9bf84f9f6f3bd48280ad0dea62a6":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"application_component","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"a74cd3fa5579f677496295022653720b75ed9bf84f9f6f3bd48280ad0dea62a6","st":[8,630,3],"unstructured":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/params/field_type/object/replication_factor"]},
"group#759ea3f5022da69d9900c044132ce23b544d31995e2a7c3862780bbcc8b67c32":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"application_component","ip":[10,1000],"pii":[30,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"759ea3f5022da69d9900c044132ce23b544d31995e2a7c3862780bbcc8b67c32","st":[8,520,3],"unstructured":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/params/field_type/object/shard_number"]},
"group#45cd4cac4221bf86ed06f17f5d159a626445964da50d8b4daf0bc0e7670e78cb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"application_component","ip":[20,990],"pii":[160,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"45cd4cac4221bf86ed06f17f5d159a626445964da50d8b4daf0bc0e7670e78cb","st":[70,850,3],"unstructured":"yes","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/params/field_type/object/sparse_vectors"]},
"group#2c0b1ac54641f4b7d5f9edbb6dff5967a0c680a8dd3abf0822b83d8de8d5ef6a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"application_component","ip":[20,980],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2c0b1ac54641f4b7d5f9edbb6dff5967a0c680a8dd3abf0822b83d8de8d5ef6a","st":[65,900,3],"unstructured":"yes","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/params/field_type/object/vectors"]},
"group#94548dc5421742c7455224416e855be1c525f173f6a9e3cfd25e4efd09e9456a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"94548dc5421742c7455224416e855be1c525f173f6a9e3cfd25e4efd09e9456a","st":[19,540,3],"unstructured":"yes","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/params/field_type/object/vectors/field_type/object/datatype"]},
"group#3f422f5bd66e9959b0de8180cad358e8db8cbc2a3c049326d2cc3aef06ad7db6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"application_component","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"3f422f5bd66e9959b0de8180cad358e8db8cbc2a3c049326d2cc3aef06ad7db6","st":[19,500,3],"unstructured":"unresolved","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/params/field_type/object/vectors/field_type/object/distance"]},
"group#23ed4223402793439f81fa9de55d027954489010d74005b12aaca91e8f87cf04":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"application_component","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"23ed4223402793439f81fa9de55d027954489010d74005b12aaca91e8f87cf04","st":[65,760,3],"unstructured":"yes","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/params/field_type/object/vectors/field_type/object/hnsw_config"]},
"group#d1b4de72dbd999d12441bbb4cca357baed20d27ce763c0ade712dcf553b4aa9e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"application_component","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"d1b4de72dbd999d12441bbb4cca357baed20d27ce763c0ade712dcf553b4aa9e","st":[65,740,3],"unstructured":"yes","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/params/field_type/object/vectors/field_type/object/multivector_config"]},
"group#eaf2beae65855179b98a0d6fff812dff3d548ad6ef867a105ae82185df05e53b":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"application_component","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"eaf2beae65855179b98a0d6fff812dff3d548ad6ef867a105ae82185df05e53b","st":[1,1000,3],"unstructured":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/params/field_type/object/vectors/field_type/object/on_disk"]},
"group#ee6bcd15665cf3803da54ab4d2646df352d9f47ed39d3feeac42b5951af68151":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"application_component","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"ee6bcd15665cf3803da54ab4d2646df352d9f47ed39d3feeac42b5951af68151","st":[66,390,3],"unstructured":"yes","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/params/field_type/object/vectors/field_type/object/quantization_config"]},
"group#80ca79b12706574f0d05fb82c04174e2980996841a12cf6e7aa07e90e1874425":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"application_component","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"80ca79b12706574f0d05fb82c04174e2980996841a12cf6e7aa07e90e1874425","st":[62,670,3],"unstructured":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/params/field_type/object/vectors/field_type/object/size"]},
"group#175ef135d0bbabcb557137eb497bd82c05488b160b1ec019956a1f08f2bc2b0e":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"application_component","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"175ef135d0bbabcb557137eb497bd82c05488b160b1ec019956a1f08f2bc2b0e","st":[30,830,3],"unstructured":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/params/field_type/object/write_consistency_factor"]},
"group#a30c061b2c1e95e4ca28a914f4e87ec00a729369bfcd023c811963e1c28d7338":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"a30c061b2c1e95e4ca28a914f4e87ec00a729369bfcd023c811963e1c28d7338","st":[66,470,3],"unstructured":"yes","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/quantization_config"]},
"group#b63fabae5ff11f1319a9956422bc9c7aa7db90ce6cb9abd7f3bb0483dde32cb1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"application_component","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b63fabae5ff11f1319a9956422bc9c7aa7db90ce6cb9abd7f3bb0483dde32cb1","st":[65,570,3],"unstructured":"yes","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/strict_mode_config"]},
"group#e82ee6cf39a53b17cf5717bf9b2bf4029da9d2c268b6cb80df4c2349b48f9cd6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"e82ee6cf39a53b17cf5717bf9b2bf4029da9d2c268b6cb80df4c2349b48f9cd6","st":[65,740,3],"unstructured":"yes","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/wal_config"]},
"group#44eeb02bc2a3743d2727adf9850a8e57da561b7f030cd2277ed827f06a3bc444":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"application_component","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"44eeb02bc2a3743d2727adf9850a8e57da561b7f030cd2277ed827f06a3bc444","st":[8,980,3],"unstructured":"no","targets":["state#/fields/collections/field_type/array/object/indexed_vectors_count"]},
"group#425b549bcf08d0a76bd50cf564f73273d2aeb5e111d81dfc86b67b2bb77dc8c9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"application_component","ip":[30,970],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"425b549bcf08d0a76bd50cf564f73273d2aeb5e111d81dfc86b67b2bb77dc8c9","st":[57,800,3],"unstructured":"yes","targets":["state#/fields/collections/field_type/array/object/name"]},
"group#d1482752e1bdd22cb0dd41e5f5c53de318187e2382bc36032493c42bf99ae38f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"application_component","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"d1482752e1bdd22cb0dd41e5f5c53de318187e2382bc36032493c42bf99ae38f","st":[64,980,3],"unstructured":"yes","targets":["state#/fields/collections/field_type/array/object/optimizer_status"]},
"group#d741c5aabb3df7b805782261f62041ebfef2225b8653151bf518dbe7a3b47f8f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"application_component","ip":[50,960],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d741c5aabb3df7b805782261f62041ebfef2225b8653151bf518dbe7a3b47f8f","st":[65,410,3],"unstructured":"yes","targets":["state#/fields/collections/field_type/array/object/payload_schema"]},
"group#c0ef3f376a54c4553494cf9018fd977133e5ad406f565f90f874b7dbffcb69a2":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"application_component","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"c0ef3f376a54c4553494cf9018fd977133e5ad406f565f90f874b7dbffcb69a2","st":[8,950,3],"unstructured":"no","targets":["state#/fields/collections/field_type/array/object/points_count"]},
"group#870a4d37ba9839c99409d5cb3280829bb4718af9c61402b6887cad9ea5c889b1":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"application_component","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"870a4d37ba9839c99409d5cb3280829bb4718af9c61402b6887cad9ea5c889b1","st":[8,940,3],"unstructured":"no","targets":["state#/fields/collections/field_type/array/object/segments_count"]},
"group#8525a26eafa5d25bf33d74394fb388143148d5b3b1e2f34af18b8d777726c234":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"application_component","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"8525a26eafa5d25bf33d74394fb388143148d5b3b1e2f34af18b8d777726c234","st":[64,960,1],"unstructured":"yes","targets":["state#/fields/collections/field_type/array/object/status"]},
"group#983ccc64f49aa2095821851fe903d1f8576c4c4112dbfd52a34fc03658cf5307":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"structural_metadata","ip":[30,980],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"983ccc64f49aa2095821851fe903d1f8576c4c4112dbfd52a34fc03658cf5307","st":[66,330,3],"unstructured":"yes","targets":["state#/fields/commit"]},
"group#e51343207cb3abf8fd2d8be8d89df9a7f723c2ccbd6670ca00108d97e6d56a9b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"infrastructure","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"e51343207cb3abf8fd2d8be8d89df9a7f723c2ccbd6670ca00108d97e6d56a9b","st":[71,710,3],"unstructured":"yes","targets":["state#/fields/grpc_endpoint"]},
"group#0d35848a52f9f3878a2795489b27cbc94e2b354da401cf787af8b90e1dc52e74":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"infrastructure","ip":[10,990],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0d35848a52f9f3878a2795489b27cbc94e2b354da401cf787af8b90e1dc52e74","st":[71,820,3],"unstructured":"yes","targets":["state#/fields/http_endpoint"]},
"group#1db05d9a493265180a73dbe1deeb95a0cbab434a5ebb822f7fcf288f208e34b5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"compliance_audit","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1db05d9a493265180a73dbe1deeb95a0cbab434a5ebb822f7fcf288f208e34b5","st":[57,390,3],"unstructured":"yes","targets":["state#/fields/source_locator"]},
"group#27aeaccc9b9578b41c36f76deb0ee588cfe955c1768141cf67956bce1d8b6b13":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"compliance_audit","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"27aeaccc9b9578b41c36f76deb0ee588cfe955c1768141cf67956bce1d8b6b13","st":[57,410,3],"unstructured":"yes","targets":["state#/fields/source_system"]},
"group#c09329ebe97b4e09d1581947954034b44eda2235aa719272e1fd4e13f7f96cd6":{"direct_pii":"unresolved","domain":"observability","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"application_component","ip":[20,980],"pii":[250,750]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c09329ebe97b4e09d1581947954034b44eda2235aa719272e1fd4e13f7f96cd6","st":[65,430,3],"unstructured":"yes","targets":["state#/fields/telemetry"]},
"group#09f7d66bfce003ca0aa9c2d28dcb35fe08ab4e90839214d85b93eb14c1091b71":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_3b2f84aabf81f20bccaeac4f_structured-v3_0","chunk_sha256":"756aba7659b5736f333398cae79edf2038a51e5cba2a6c0b3db7c354c7a03e9b","source_sha256":"93f5974b432f7147df94dac9e326a523f2918eeabdc12805a3a6ee724c951cc9","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/tests/data/author/versions/1.1.0/good_instance.md","version_id":"ver_3b2f84aabf81f20bccaeac4f"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":270,"context":"structural_metadata"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"09f7d66bfce003ca0aa9c2d28dcb35fe08ab4e90839214d85b93eb14c1091b71","st":[66,930,3],"unstructured":"yes","targets":["state#/fields/title"]},
"group#aaa34b3554c76c2d5af4b6ade569243c3d2a0605ec050771043da6b9b396886e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"structural_metadata","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"aaa34b3554c76c2d5af4b6ade569243c3d2a0605ec050771043da6b9b396886e","st":[76,960,1],"unstructured":"yes","targets":["state#/fields/version"]},
"group#a191321a3882b305483d81b25520151deb6bccc33d02bf2d7493ab4a978665d1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"code_schema","ip":[30,970],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a191321a3882b305483d81b25520151deb6bccc33d02bf2d7493ab4a978665d1","st":[65,1000,2],"unstructured":"yes","targets":["method_input:create_collection#/methods/create_collection/args"]},
"group#ea81cb83842e74f9f80a1ab97fd0325132c4f0aebf1bbcc56cc22b56c5023b63":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"code_schema","ip":[40,960],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ea81cb83842e74f9f80a1ab97fd0325132c4f0aebf1bbcc56cc22b56c5023b63","st":[57,760,3],"unstructured":"yes","targets":["method_input:create_collection#/methods/create_collection/args/properties/name"]},
"group#3fe25480bbb1103dcc4ec33e01fbf2cc149d3952f17dcd5c0d012ff550b68cfa":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"application_component","ip":[20,980],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"3fe25480bbb1103dcc4ec33e01fbf2cc149d3952f17dcd5c0d012ff550b68cfa","st":[65,400,3],"unstructured":"yes","targets":["method_input:create_collection#/methods/create_collection/args/properties/vectors_config"]},
"group#81f5f51fc0ba7434da4f51db6a3ec981b4e1ad721a5296cf0b46a2e35a4ad286":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":220,"context":"structural_metadata","ip":[20,980],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"81f5f51fc0ba7434da4f51db6a3ec981b4e1ad721a5296cf0b46a2e35a4ad286","st":[65,1000,2],"unstructured":"yes","targets":["method_result:create_collection#/methods/create_collection/returns"]},
"group#d083c29f3e3e7f6db50000d88ca3da425580b7faad13b110cc189d0d907c53e8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":290,"context":"workflow_operation","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"d083c29f3e3e7f6db50000d88ca3da425580b7faad13b110cc189d0d907c53e8","st":[1,990,3],"unstructured":"no","targets":["method_result:create_collection#/methods/create_collection/returns/properties/result"]},
"group#90b16fc4e8d5758b597091b3ce91f824f961ceec8131994de77de95ee189fd1e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"workflow_operation","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"90b16fc4e8d5758b597091b3ce91f824f961ceec8131994de77de95ee189fd1e","st":[64,960,1],"unstructured":"yes","targets":["method_result:create_collection#/methods/create_collection/returns/properties/status"]},
"group#d362616ce4a8567c16e85159043d32e0e126ffbd8780e7a5264c590ebbaf4e74":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"structural_metadata","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d362616ce4a8567c16e85159043d32e0e126ffbd8780e7a5264c590ebbaf4e74","st":[65,1000,2],"unstructured":"yes","targets":["method_input:create_payload_index#/methods/create_payload_index/args"]},
"group#2993c0ef96a41d1783dab1c708f1b266e2f2c2c5c7f649add309f8b2b0d478c6":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"application_component","ip":[20,980],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2993c0ef96a41d1783dab1c708f1b266e2f2c2c5c7f649add309f8b2b0d478c6","st":[57,910,3],"unstructured":"yes","targets":["method_input:create_payload_index#/methods/create_payload_index/args/properties/collection_name"]},
"group#418f6a50f05cb0269b7603b6da8d96ed33654ce6dd0e6817765744380418b146":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"application_component","ip":[30,970],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"418f6a50f05cb0269b7603b6da8d96ed33654ce6dd0e6817765744380418b146","st":[75,400,3],"unstructured":"yes","targets":["method_input:create_payload_index#/methods/create_payload_index/args/properties/field_name"]},
"group#c0ba7ba140f2874b526885b6022d15c3318128e462201a9017c9db8995a35f73":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"code_schema","ip":[50,950],"pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"c0ba7ba140f2874b526885b6022d15c3318128e462201a9017c9db8995a35f73","st":[70,570,3],"unstructured":"yes","targets":["method_input:create_payload_index#/methods/create_payload_index/args/properties/field_schema"]},
"group#214b62dc461a43c01a74c353893af074e6956355e96313903f2835a8eb856c76":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"structural_metadata","ip":[20,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"214b62dc461a43c01a74c353893af074e6956355e96313903f2835a8eb856c76","st":[65,1000,2],"unstructured":"yes","targets":["method_result:create_payload_index#/methods/create_payload_index/returns"]},
"group#e14b5c59c04ee260f45838167f73923a8c2597494d70e0418f9757255c952655":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"workflow_operation","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e14b5c59c04ee260f45838167f73923a8c2597494d70e0418f9757255c952655","st":[30,430,3],"unstructured":"no","targets":["method_result:create_payload_index#/methods/create_payload_index/returns/properties/operation_id"]},
"group#95f2b8e9a7f6ec5c81ea9d251f0be7a1a9115c1899f26cdacd9b0f380bd251ab":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"workflow_operation","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"95f2b8e9a7f6ec5c81ea9d251f0be7a1a9115c1899f26cdacd9b0f380bd251ab","st":[64,970,3],"unstructured":"yes","targets":["method_result:create_payload_index#/methods/create_payload_index/returns/properties/operation_status"]},
"group#3e2be426c48a1af0df546daf69bcbc47e77f22dc723a4c4230a295c27daa06da":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"workflow_operation","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"3e2be426c48a1af0df546daf69bcbc47e77f22dc723a4c4230a295c27daa06da","st":[64,960,1],"unstructured":"yes","targets":["method_result:create_payload_index#/methods/create_payload_index/returns/properties/status"]},
"group#a5bbabb9b4cd091d81dc64c51600bf4cb7d890a5b82b14e0256167cde8d8a611":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":280,"context":"structural_metadata","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a5bbabb9b4cd091d81dc64c51600bf4cb7d890a5b82b14e0256167cde8d8a611","st":[65,1000,2],"unstructured":"yes","targets":["method_input:create_snapshot#/methods/create_snapshot/args"]},
"group#ac08873ddc661e91d83832842ac4f967d50db34fa50949dd083a4febce0d3223":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":270,"context":"infrastructure","ip":[20,980],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ac08873ddc661e91d83832842ac4f967d50db34fa50949dd083a4febce0d3223","st":[57,920,3],"unstructured":"yes","targets":["method_input:create_snapshot#/methods/create_snapshot/args/properties/collection_name"]},
"group#82a769b4eefee614d1a854fdc82d6c15abd7ef4742e4059f3243214f3e6cc390":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"structural_metadata","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"82a769b4eefee614d1a854fdc82d6c15abd7ef4742e4059f3243214f3e6cc390","st":[65,1000,2],"unstructured":"yes","targets":["method_result:create_snapshot#/methods/create_snapshot/returns"]},
"group#52999e1cf13f1bc776f26daa8996757b750db37a2151a265f6e63019ad649586":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"code_schema","ip":[20,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"52999e1cf13f1bc776f26daa8996757b750db37a2151a265f6e63019ad649586","st":[65,980,3],"unstructured":"yes","targets":["method_result:create_snapshot#/methods/create_snapshot/returns/$defs/SnapshotDescription"]},
"group#928b4cee07482ffb0f89a1f47c07069b74e5ac22f2b6ca440190206f23421972":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"928b4cee07482ffb0f89a1f47c07069b74e5ac22f2b6ca440190206f23421972","st":[65,590,3],"unstructured":"yes","targets":["method_result:create_snapshot#/methods/create_snapshot/returns/properties/snapshot"]},
"group#7c38534bde4adf1534f76fd3de4ee73971e5092f32630452ccf5e3804e1cf6e7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"workflow_operation","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"7c38534bde4adf1534f76fd3de4ee73971e5092f32630452ccf5e3804e1cf6e7","st":[64,960,1],"unstructured":"yes","targets":["method_result:create_snapshot#/methods/create_snapshot/returns/properties/status"]},
"group#051e089521875257c324c085a8976b35dc54818f6b1eb3b1c6251466cbf974ab":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"structural_metadata","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"051e089521875257c324c085a8976b35dc54818f6b1eb3b1c6251466cbf974ab","st":[65,1000,2],"unstructured":"yes","targets":["method_input:delete_collection#/methods/delete_collection/args"]},
"group#fc841d9a2d8a8bf11e57388cbe66d951cfe6940c20626d18468f78f6990c7668":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":200,"context":"infrastructure","ip":[10,990],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fc841d9a2d8a8bf11e57388cbe66d951cfe6940c20626d18468f78f6990c7668","st":[57,800,3],"unstructured":"yes","targets":["method_input:delete_collection#/methods/delete_collection/args/properties/name"]},
"group#9c01fef63bc7fe1ab7a26578d8738c3262c76ac510e9310dcc7df50ce3c395ac":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"structural_metadata","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9c01fef63bc7fe1ab7a26578d8738c3262c76ac510e9310dcc7df50ce3c395ac","st":[65,1000,2],"unstructured":"yes","targets":["method_result:delete_collection#/methods/delete_collection/returns"]},
"group#81d9c6146dec4cd6ec6793ea93393bbd2d0eb55257fb52bc84e7a1d3921df5c4":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"workflow_operation","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"81d9c6146dec4cd6ec6793ea93393bbd2d0eb55257fb52bc84e7a1d3921df5c4","st":[1,990,3],"unstructured":"no","targets":["method_result:delete_collection#/methods/delete_collection/returns/properties/result"]},
"group#10a2b7e27e3d1324aedb1df33694b8cd1f42da70a3b481917adf10c60a465914":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"workflow_operation","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"10a2b7e27e3d1324aedb1df33694b8cd1f42da70a3b481917adf10c60a465914","st":[64,960,1],"unstructured":"yes","targets":["method_result:delete_collection#/methods/delete_collection/returns/properties/status"]},
"group#d49cb8ef8020ce3f721d6d849810d62547abc6354a6efe903cd8ecc37f7f4b2e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"structural_metadata","ip":[20,980],"pii":[240,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d49cb8ef8020ce3f721d6d849810d62547abc6354a6efe903cd8ecc37f7f4b2e","st":[65,1000,2],"unstructured":"yes","targets":["method_input:delete_points#/methods/delete_points/args"]},
"group#17aba86ceda855b86451029a5862c77b9e4921e8b7dae8aa502c5f0a66a3ddc9":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":230,"context":"application_component","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"17aba86ceda855b86451029a5862c77b9e4921e8b7dae8aa502c5f0a66a3ddc9","st":[57,920,3],"unstructured":"yes","targets":["method_input:delete_points#/methods/delete_points/args/properties/collection_name"]},
"group#871b57185a6d2effc484c2f836fd1908ca91ba0cdb7c6bd1da6cf6e60a545e53":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":130,"context":"application_component","ip":[20,980],"pii":[250,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"871b57185a6d2effc484c2f836fd1908ca91ba0cdb7c6bd1da6cf6e60a545e53","st":[3,1000,3],"unstructured":"yes","targets":["method_input:delete_points#/methods/delete_points/args/properties/points"]},
"group#e53c8477e60b6e60e1e5bc9a4b3995fba70abb810ef11926c60f949e5457f9f8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"structural_metadata","ip":[30,970],"pii":[210,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e53c8477e60b6e60e1e5bc9a4b3995fba70abb810ef11926c60f949e5457f9f8","st":[70,710,3],"unstructured":"yes","targets":["method_input:delete_points#/methods/delete_points/args/properties/points/items"]},
"group#d26f06b4a4590ecc5a03cc318183f62a992d69cefaf272b35349679f6db759d3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"structural_metadata","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d26f06b4a4590ecc5a03cc318183f62a992d69cefaf272b35349679f6db759d3","st":[65,1000,2],"unstructured":"yes","targets":["method_result:delete_points#/methods/delete_points/returns"]},
"group#13f5a03291dd1e87cc857c23e4a2998bf681d173c58bac8ea6752694d1267363":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"workflow_operation","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"13f5a03291dd1e87cc857c23e4a2998bf681d173c58bac8ea6752694d1267363","st":[57,470,3],"unstructured":"no","targets":["method_result:delete_points#/methods/delete_points/returns/properties/operation_id"]},
"group#6f99bab29383248b6939d9b4665a8066ada3f12d88780fee2bb815479a336c8a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"workflow_operation","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6f99bab29383248b6939d9b4665a8066ada3f12d88780fee2bb815479a336c8a","st":[64,930,3],"unstructured":"yes","targets":["method_result:delete_points#/methods/delete_points/returns/properties/operation_status"]},
"group#18186afa9e2cf80c696189d16e9a4b146aba1707d60a5eae88cb3d02abbf302b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"workflow_operation","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"18186afa9e2cf80c696189d16e9a4b146aba1707d60a5eae88cb3d02abbf302b","st":[64,960,1],"unstructured":"yes","targets":["method_result:delete_points#/methods/delete_points/returns/properties/status"]},
"group#cd0c7f93c1e7226a4413d788342c5f66874a8ae367610f7484bcb06289be33fa":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"structural_metadata","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"cd0c7f93c1e7226a4413d788342c5f66874a8ae367610f7484bcb06289be33fa","st":[65,1000,2],"unstructured":"yes","targets":["method_input:list_collections#/methods/list_collections/args"]},
"group#bec5208bdcc30ec4b679853cf584c7bf71cc24c708abceb03a630835e9a540a1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"structural_metadata","ip":[10,990],"pii":[120,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"bec5208bdcc30ec4b679853cf584c7bf71cc24c708abceb03a630835e9a540a1","st":[65,1000,2],"unstructured":"yes","targets":["method_result:list_collections#/methods/list_collections/returns"]},
"group#ab4b4d98a809d0a7d5803d79ec096a233d466c0bddd2bf14eeb93a130fe22a35":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":260,"context":"infrastructure","ip":[10,990],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ab4b4d98a809d0a7d5803d79ec096a233d466c0bddd2bf14eeb93a130fe22a35","st":[3,1000,3],"unstructured":"yes","targets":["method_result:list_collections#/methods/list_collections/returns/properties/collections"]},
"group#e3aa5a0767d7bb908b0fd3cd9f265d5d4d543a5d3e9e367adf1039a6bf4b8304":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"structural_metadata","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e3aa5a0767d7bb908b0fd3cd9f265d5d4d543a5d3e9e367adf1039a6bf4b8304","st":[57,440,3],"unstructured":"yes","targets":["method_result:list_collections#/methods/list_collections/returns/properties/collections/items"]},
"group#146cd0022635b4f2a70a0b13f5314e6cc354f2bf02d9ad75868a7552f839e122":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"structural_metadata","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"146cd0022635b4f2a70a0b13f5314e6cc354f2bf02d9ad75868a7552f839e122","st":[65,1000,2],"unstructured":"yes","targets":["method_input:list_snapshots#/methods/list_snapshots/args"]},
"group#bca6c6fa2e8d64e0c75f6552ddb87ea3638642ab153a4e33a7c59355bb2717b2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":290,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bca6c6fa2e8d64e0c75f6552ddb87ea3638642ab153a4e33a7c59355bb2717b2","st":[57,850,3],"unstructured":"yes","targets":["method_input:list_snapshots#/methods/list_snapshots/args/properties/collection_name"]},
"group#0bf413083f412cb28603c836bdf1d77bbce954d0f5f704121320b54c5ebf7125":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"structural_metadata","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0bf413083f412cb28603c836bdf1d77bbce954d0f5f704121320b54c5ebf7125","st":[65,1000,2],"unstructured":"yes","targets":["method_result:list_snapshots#/methods/list_snapshots/returns"]},
"group#66f0d544e6f6a556a0c4be0329895b5e3ce1262f6d084a822431dbec59414dae":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"66f0d544e6f6a556a0c4be0329895b5e3ce1262f6d084a822431dbec59414dae","st":[3,1000,3],"unstructured":"yes","targets":["method_result:list_snapshots#/methods/list_snapshots/returns/properties/snapshots"]},
"group#85b80ec621e8d045b61419040db43cebe167e59e1137209f9a2b6f55717cebf2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"structural_metadata","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"85b80ec621e8d045b61419040db43cebe167e59e1137209f9a2b6f55717cebf2","st":[66,540,3],"unstructured":"yes","targets":["method_result:list_snapshots#/methods/list_snapshots/returns/properties/snapshots/items"]},
"group#f03e0b8fb59cbc75d5b7decf9cf563b4393501738d6297b841f44db1c6c6b1c8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"code_schema","ip":[50,950],"pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f03e0b8fb59cbc75d5b7decf9cf563b4393501738d6297b841f44db1c6c6b1c8","st":[65,1000,2],"unstructured":"yes","targets":["method_input:scroll_points#/methods/scroll_points/args"]},
"group#63a5cf2015b055705e97c07f71604f1c8b47b7dfcd1b1ba9363928af0832a95b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":290,"context":"code_schema","ip":[30,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"63a5cf2015b055705e97c07f71604f1c8b47b7dfcd1b1ba9363928af0832a95b","st":[57,910,3],"unstructured":"yes","targets":["method_input:scroll_points#/methods/scroll_points/args/properties/collection_name"]},
"group#9a944198793bf675bbde35bba75a29be49a43367b7c5f85169b7485da72f5479":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"code_schema","ip":[0,1000],"pii":[10,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9a944198793bf675bbde35bba75a29be49a43367b7c5f85169b7485da72f5479","st":[8,890,3],"unstructured":"no","targets":["method_input:scroll_points#/methods/scroll_points/args/properties/limit"]},
"group#f96e2a673ac935b9d84ab1422e90e301b9aeb80dc60ce18300e3377508e89a26":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"structural_metadata","ip":[40,960],"pii":[240,770]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f96e2a673ac935b9d84ab1422e90e301b9aeb80dc60ce18300e3377508e89a26","st":[65,1000,2],"unstructured":"yes","targets":["method_result:scroll_points#/methods/scroll_points/returns"]},
"group#cb2828c09eaff15c319bce73e2f01317b265a21ec5d530473784f895c51f6522":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"structural_metadata","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cb2828c09eaff15c319bce73e2f01317b265a21ec5d530473784f895c51f6522","st":[29,510,3],"unstructured":"yes","targets":["method_result:scroll_points#/methods/scroll_points/returns/properties/next_page_offset"]},
"group#8ec29777e3bfe582bc8aed4c36cbe6056b3dc5660d6eee3f5efb6a0a59900d84":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":270,"context":"code_schema","ip":[80,930],"pii":[330,670]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8ec29777e3bfe582bc8aed4c36cbe6056b3dc5660d6eee3f5efb6a0a59900d84","st":[3,1000,3],"unstructured":"yes","targets":["method_result:scroll_points#/methods/scroll_points/returns/properties/points"]},
"group#39e8855cb5fca808bda9042a9fb57ee1bd11a822ef55433a70966eddf4893552":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":280,"context":"arbitrary_content","ip":[60,940],"pii":[210,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"39e8855cb5fca808bda9042a9fb57ee1bd11a822ef55433a70966eddf4893552","st":[6,560,3],"unstructured":"yes","targets":["method_result:scroll_points#/methods/scroll_points/returns/properties/points/items"]},
"group#ce524765cad620de7407b64203d7faddc8bd929e6291c610511bdaf6c4caf364":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"code_schema","ip":[50,960],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ce524765cad620de7407b64203d7faddc8bd929e6291c610511bdaf6c4caf364","st":[65,1000,2],"unstructured":"yes","targets":["method_input:search_points#/methods/search_points/args"]},
"group#1f1b4b6b66d833809d6fdefe353991d70305f0a4144749ce18d99db866218414":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"code_schema","ip":[30,980],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1f1b4b6b66d833809d6fdefe353991d70305f0a4144749ce18d99db866218414","st":[57,860,3],"unstructured":"yes","targets":["method_input:search_points#/methods/search_points/args/properties/collection_name"]},
"group#c703d8abf27a6df3186b46230e47196b68e23cd5f8e012e1096a93a211777f2b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"code_schema","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c703d8abf27a6df3186b46230e47196b68e23cd5f8e012e1096a93a211777f2b","st":[8,890,3],"unstructured":"no","targets":["method_input:search_points#/methods/search_points/args/properties/limit"]},
"group#f4c828d45c05cc79a810aa580a98c5d22ba333771e07e6e8ace9bac16497e54e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"application_component","ip":[30,970],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f4c828d45c05cc79a810aa580a98c5d22ba333771e07e6e8ace9bac16497e54e","st":[3,1000,3],"unstructured":"yes","targets":["method_input:search_points#/methods/search_points/args/properties/vector"]},
"group#51975b7a0f279fe4fa3d511765b6ea0c0d3ebee7d6adad32a7c629556d35fb43":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"application_component","ip":[30,970],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"51975b7a0f279fe4fa3d511765b6ea0c0d3ebee7d6adad32a7c629556d35fb43","st":[41,1000,3],"unstructured":"unresolved","targets":["method_input:search_points#/methods/search_points/args/properties/vector/items"]},
"group#012682e170bd98875ff16401a8868fa1dc1785001657b59b882446a13afa597f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"code_schema","ip":[40,960],"pii":[210,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"012682e170bd98875ff16401a8868fa1dc1785001657b59b882446a13afa597f","st":[65,1000,2],"unstructured":"yes","targets":["method_result:search_points#/methods/search_points/returns"]},
"group#9e6116a92b6ee6c28aa136639cce1e5a210037912fb5cbbf81846d1b6b5830c0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"code_schema","ip":[70,940],"pii":[240,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9e6116a92b6ee6c28aa136639cce1e5a210037912fb5cbbf81846d1b6b5830c0","st":[3,1000,3],"unstructured":"yes","targets":["method_result:search_points#/methods/search_points/returns/properties/results"]},
"group#c15a4594121eb6488684b06dcbd007c699874dffc32f9d3adb7c8c0fbff6a20d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":200,"context":"arbitrary_content","ip":[60,940],"pii":[190,810]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c15a4594121eb6488684b06dcbd007c699874dffc32f9d3adb7c8c0fbff6a20d","st":[6,500,3],"unstructured":"yes","targets":["method_result:search_points#/methods/search_points/returns/properties/results/items"]},
"group#a57aac12abfe3ca1999463321d0cb5c027f68dadfda7ef5227f5c1d53a2a23f8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"code_schema","ip":[70,940],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a57aac12abfe3ca1999463321d0cb5c027f68dadfda7ef5227f5c1d53a2a23f8","st":[65,1000,2],"unstructured":"yes","targets":["method_input:upsert_points#/methods/upsert_points/args"]},
"group#3e2ff1111c02f7a7eeea467a08848921acc5bc86590f559b0aea230f68a54cff":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"code_schema","ip":[40,970],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3e2ff1111c02f7a7eeea467a08848921acc5bc86590f559b0aea230f68a54cff","st":[57,880,3],"unstructured":"yes","targets":["method_input:upsert_points#/methods/upsert_points/args/properties/collection_name"]},
"group#142118577c830274e33c67b53dae5bbf53d7de78193bff09c08d83ae53dec39e":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"code_schema","ip":[80,930],"pii":[330,680]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"142118577c830274e33c67b53dae5bbf53d7de78193bff09c08d83ae53dec39e","st":[3,990,3],"unstructured":"yes","targets":["method_input:upsert_points#/methods/upsert_points/args/properties/points"]},
"group#296db4c971c35652b69eb761a0c0882a510a3af2d9ed9ec20f7db9574205d8d6":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"arbitrary_content","ip":[80,930],"pii":[370,640]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"296db4c971c35652b69eb761a0c0882a510a3af2d9ed9ec20f7db9574205d8d6","st":[3,400,3],"unstructured":"yes","targets":["method_input:upsert_points#/methods/upsert_points/args/properties/points/items"]},
"group#053c6899434a5114e9395a32cba8a9e8efde5ea50449389b9f2db8762e5dab0a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"structural_metadata","ip":[20,980],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"053c6899434a5114e9395a32cba8a9e8efde5ea50449389b9f2db8762e5dab0a","st":[65,1000,2],"unstructured":"yes","targets":["method_result:upsert_points#/methods/upsert_points/returns"]},
"group#9dc90919968d9baf4f3d3151fec76c97b8f94de7fdffad97ecadbb198089ea70":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"workflow_operation","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"9dc90919968d9baf4f3d3151fec76c97b8f94de7fdffad97ecadbb198089ea70","st":[57,500,3],"unstructured":"no","targets":["method_result:upsert_points#/methods/upsert_points/returns/properties/operation_id"]},
"group#b2aa63a5227e5ebc18c71734df7c9a52b11898ed2697b37a93f9f640e2635e9b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"workflow_operation","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"b2aa63a5227e5ebc18c71734df7c9a52b11898ed2697b37a93f9f640e2635e9b","st":[64,980,3],"unstructured":"yes","targets":["method_result:upsert_points#/methods/upsert_points/returns/properties/operation_status"]},
"group#06f5e7d9931f42a73130d526123e16cbe2de8a3c47851584f175aac0b399c30d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"workflow_operation","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"06f5e7d9931f42a73130d526123e16cbe2de8a3c47851584f175aac0b399c30d","st":[64,960,1],"unstructured":"yes","targets":["method_result:upsert_points#/methods/upsert_points/returns/properties/status"]}
}"####,
    }
}
// End source-owned Jev field context.
