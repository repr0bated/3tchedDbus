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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"infrastructure","ip":[20,980],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a223b6fea07da64503459c44c952c42e86dc86904278efef7d7f3dcdc230adf6","st":[57,590,3],"unstructured":"yes","semantic_type_hint":"unknown"} */
    pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"29941a5637cbbea791d0cb6288816d306c1a6993a0f0e870f9bec5dacfe9e89d","st":[62,970,3],"unstructured":"no","semantic_type_hint":"size"} */
    pub size: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"infrastructure","ip":[0,1000],"pii":[40,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"db997f1f6496776f8cd26708d3bffc6c2a9130d0b09fd955f8ba082814282adc","st":[68,920,3],"unstructured":"yes","semantic_type_hint":"timestamp"} */
    /// Preserve provider absence; do not synthesize a timestamp.
    #[serde(default)]
    pub creation_time: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"a3f5fcdaf2d7921a47134b25e43a232b0930a3a2dc490986dfae740e176d72dc","st":[26,960,1],"unstructured":"yes","semantic_type_hint":"hash_digest"} */
    #[serde(default)]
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
"group#a223b6fea07da64503459c44c952c42e86dc86904278efef7d7f3dcdc230adf6":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"infrastructure","ip":[20,980],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a223b6fea07da64503459c44c952c42e86dc86904278efef7d7f3dcdc230adf6","st":[57,590,3],"unstructured":"yes","targets":["method_result:create_snapshot#/methods/create_snapshot/returns/$defs/SnapshotDescription/properties/name"]},
"group#29941a5637cbbea791d0cb6288816d306c1a6993a0f0e870f9bec5dacfe9e89d":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"29941a5637cbbea791d0cb6288816d306c1a6993a0f0e870f9bec5dacfe9e89d","st":[62,970,3],"unstructured":"no","targets":["method_result:create_snapshot#/methods/create_snapshot/returns/$defs/SnapshotDescription/properties/size"]},
"group#db997f1f6496776f8cd26708d3bffc6c2a9130d0b09fd955f8ba082814282adc":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"infrastructure","ip":[0,1000],"pii":[40,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"db997f1f6496776f8cd26708d3bffc6c2a9130d0b09fd955f8ba082814282adc","st":[68,920,3],"unstructured":"yes","targets":["method_result:create_snapshot#/methods/create_snapshot/returns/$defs/SnapshotDescription/properties/creation_time"]},
"group#a3f5fcdaf2d7921a47134b25e43a232b0930a3a2dc490986dfae740e176d72dc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"a3f5fcdaf2d7921a47134b25e43a232b0930a3a2dc490986dfae740e176d72dc","st":[26,960,1],"unstructured":"yes","targets":["method_result:create_snapshot#/methods/create_snapshot/returns/$defs/SnapshotDescription/properties/checksum"]},
"group#bf64dba9e7a2c51e7e1503e7355bf51445647fd8a088327d03397d2ab0bcb5b5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"bf64dba9e7a2c51e7e1503e7355bf51445647fd8a088327d03397d2ab0bcb5b5","st":[64,480,3],"unstructured":"yes","targets":["state#/fields/cluster_status"]},
"group#7c1a0f88e755d43fac370bcd7a5b53ba51173d634d1e219170b5939fe4b9ac2e":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"application_component","ip":[30,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7c1a0f88e755d43fac370bcd7a5b53ba51173d634d1e219170b5939fe4b9ac2e","st":[3,990,3],"unstructured":"yes","targets":["state#/fields/collections"]},
"group#a36915e610308c174f27a4e903839620345645b9366b2e11a03e2d908bc6f4fc":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"structural_metadata","ip":[20,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a36915e610308c174f27a4e903839620345645b9366b2e11a03e2d908bc6f4fc","st":[65,530,3],"unstructured":"yes","targets":["state#/fields/collections/field_type/array"]},
"group#f21dda953d253e215dd6dfab9eb776ab231c2c24995c4737b419b14cb0937240":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"application_component","ip":[20,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"f21dda953d253e215dd6dfab9eb776ab231c2c24995c4737b419b14cb0937240","st":[65,980,3],"unstructured":"yes","targets":["state#/fields/collections/field_type/array/object/config"]},
"group#5aed69ef0f0c2bce9407e2379a1a7330588d51e5cc21ae918c407062bbe7e200":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"application_component","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"5aed69ef0f0c2bce9407e2379a1a7330588d51e5cc21ae918c407062bbe7e200","st":[65,990,3],"unstructured":"yes","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/hnsw_config"]},
"group#8b427750150de3463bfd4ff7133a5feef74fce1ae31f4a741748082fa6558cb9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"application_component","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"8b427750150de3463bfd4ff7133a5feef74fce1ae31f4a741748082fa6558cb9","st":[30,940,3],"unstructured":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/hnsw_config/field_type/object/ef_construct"]},
"group#3a0e9715434ed062e925195b07e9534eb9bbb0a756ab96948dceccebe7f8589c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"application_component","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"3a0e9715434ed062e925195b07e9534eb9bbb0a756ab96948dceccebe7f8589c","st":[30,830,3],"unstructured":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/hnsw_config/field_type/object/full_scan_threshold"]},
"group#ba5b02e468342d8549d1eb507d3dce4dcd811e5195c50513949d19a0a1311496":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"application_component","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"ba5b02e468342d8549d1eb507d3dce4dcd811e5195c50513949d19a0a1311496","st":[30,950,3],"unstructured":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/hnsw_config/field_type/object/m"]},
"group#badcc74633a08a7a0c8cb44e61b75957d51e210da90749fabd1672503df17426":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"application_component","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"badcc74633a08a7a0c8cb44e61b75957d51e210da90749fabd1672503df17426","st":[30,950,3],"unstructured":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/hnsw_config/field_type/object/m0"]},
"group#4606b2dfb9e4adbcadae562314de617e5673c5076d4b9269f81e7f4a51f66b66":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"application_component","ip":[0,1000],"pii":[10,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"4606b2dfb9e4adbcadae562314de617e5673c5076d4b9269f81e7f4a51f66b66","st":[8,690,3],"unstructured":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/hnsw_config/field_type/object/max_indexing_threads"]},
"group#81e463bb1d42ad5d41265c8bc62d965f16b5bc880da19257c557009c98086caa":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"application_component","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"81e463bb1d42ad5d41265c8bc62d965f16b5bc880da19257c557009c98086caa","st":[1,1000,3],"unstructured":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/hnsw_config/field_type/object/on_disk"]},
"group#7fd5cdccf07ed6de3c6d97afb11d0c172681247ed06b1de3949509e432ae26da":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"7fd5cdccf07ed6de3c6d97afb11d0c172681247ed06b1de3949509e432ae26da","st":[30,950,3],"unstructured":"unresolved","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/hnsw_config/field_type/object/payload_m"]},
"group#8b57b7c35f5d869397230e88ede57d77480e32f6ef3dae0af09ca846beab7d82":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"application_component","ip":[30,970],"pii":[280,720]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8b57b7c35f5d869397230e88ede57d77480e32f6ef3dae0af09ca846beab7d82","st":[70,370,3],"unstructured":"yes","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/metadata"]},
"group#c2b68de75b4ed72a28c3579b2ea078deb95e93db940da9f3b3a74f93cc62580a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"application_component","ip":[20,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"c2b68de75b4ed72a28c3579b2ea078deb95e93db940da9f3b3a74f93cc62580a","st":[65,990,3],"unstructured":"yes","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/optimizer_config"]},
"group#19af14300b510dd8e94ca04330950dd84f3fbd02132d7f5cdb904c1e4f3a4f0e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"19af14300b510dd8e94ca04330950dd84f3fbd02132d7f5cdb904c1e4f3a4f0e","st":[30,510,3],"unstructured":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/optimizer_config/field_type/object/default_segment_number"]},
"group#1c6629ce4148b85faf07d75110126eae06d5f1fb22a5c485d1616b922dc76d1c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"application_component","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"1c6629ce4148b85faf07d75110126eae06d5f1fb22a5c485d1616b922dc76d1c","st":[41,870,3],"unstructured":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/optimizer_config/field_type/object/deleted_threshold"]},
"group#c114747e7e3a5c26f9b145e388f623f43f29eeeefe86c0d7852b3d0d057726d9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"application_component","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c114747e7e3a5c26f9b145e388f623f43f29eeeefe86c0d7852b3d0d057726d9","st":[17,750,3],"unstructured":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/optimizer_config/field_type/object/flush_interval_sec"]},
"group#6a377d9585a4f2044b4b09909d61ef419632343dc982f3495a8f97cf0e30fe76":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"application_component","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"6a377d9585a4f2044b4b09909d61ef419632343dc982f3495a8f97cf0e30fe76","st":[30,720,3],"unstructured":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/optimizer_config/field_type/object/indexing_threshold"]},
"group#a0d73cb047a7db5343be4f31c23124ed54e2203348c399e905d8c56ba5c3f16a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"application_component","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"a0d73cb047a7db5343be4f31c23124ed54e2203348c399e905d8c56ba5c3f16a","st":[30,570,3],"unstructured":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/optimizer_config/field_type/object/max_segment_size"]},
"group#8fcea893825af10d396e9552fa130e17c266f9c56552616a7bcaf96de12bcb50":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"application_component","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"8fcea893825af10d396e9552fa130e17c266f9c56552616a7bcaf96de12bcb50","st":[8,680,3],"unstructured":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/optimizer_config/field_type/object/vacuum_min_vector_number"]},
"group#741750ea76f2150c80d47ae9f6390bf962164f8707933c1bd2c9739597518ddc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"application_component","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"741750ea76f2150c80d47ae9f6390bf962164f8707933c1bd2c9739597518ddc","st":[65,990,3],"unstructured":"yes","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/params"]},
"group#9488ae4a861da0476ca3777fc639cc357e6909f4ffb673240755307cd50b6f63":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"application_component","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"9488ae4a861da0476ca3777fc639cc357e6909f4ffb673240755307cd50b6f63","st":[1,1000,3],"unstructured":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/params/field_type/object/on_disk_payload"]},
"group#cb666f758787c8a6ee20aec8ff53a0eee7c8e390f3c2fe7ac3f5d03cf91d37f1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"application_component","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"cb666f758787c8a6ee20aec8ff53a0eee7c8e390f3c2fe7ac3f5d03cf91d37f1","st":[30,720,3],"unstructured":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/params/field_type/object/read_fan_out_factor"]},
"group#39ecd8be3f95221160482735d9e0c50c5a06a5b365a6b81fd783bfff47f670c4":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"application_component","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"39ecd8be3f95221160482735d9e0c50c5a06a5b365a6b81fd783bfff47f670c4","st":[8,630,3],"unstructured":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/params/field_type/object/replication_factor"]},
"group#ebc4af80b1c8a09448933b150bad98f79edae1c5d9d66ad9c8ca0ed0d8524c14":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"application_component","ip":[10,1000],"pii":[30,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"ebc4af80b1c8a09448933b150bad98f79edae1c5d9d66ad9c8ca0ed0d8524c14","st":[8,520,3],"unstructured":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/params/field_type/object/shard_number"]},
"group#566912c397e8fadf1c7df42881e4213df6ec493333df6620a92fbad066953987":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"application_component","ip":[20,990],"pii":[160,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"566912c397e8fadf1c7df42881e4213df6ec493333df6620a92fbad066953987","st":[70,850,3],"unstructured":"yes","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/params/field_type/object/sparse_vectors"]},
"group#b2f4e02ded36a1eb4a0829522e0850405a5ec7a4d3b200ad60bde9a9baca5e05":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"application_component","ip":[20,980],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b2f4e02ded36a1eb4a0829522e0850405a5ec7a4d3b200ad60bde9a9baca5e05","st":[65,900,3],"unstructured":"yes","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/params/field_type/object/vectors"]},
"group#5df36de381cd3dbac2904959107e5f50eb48ee7d02942cd74df98ed1321a81d6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"5df36de381cd3dbac2904959107e5f50eb48ee7d02942cd74df98ed1321a81d6","st":[19,540,3],"unstructured":"yes","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/params/field_type/object/vectors/field_type/object/datatype"]},
"group#441ff4a21f0a91154e387ac5faeaa06918dd1cca434d979e6a52dfe912b5a268":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"application_component","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"441ff4a21f0a91154e387ac5faeaa06918dd1cca434d979e6a52dfe912b5a268","st":[19,500,3],"unstructured":"unresolved","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/params/field_type/object/vectors/field_type/object/distance"]},
"group#da2282d770370e88c235a9d3a78a349963d9dd6e0bc32720f9cd46d26a5124de":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"application_component","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"da2282d770370e88c235a9d3a78a349963d9dd6e0bc32720f9cd46d26a5124de","st":[65,760,3],"unstructured":"yes","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/params/field_type/object/vectors/field_type/object/hnsw_config"]},
"group#f31d3e2e8f4568d4b45376fdbda011390cec0f7afc467e66003107591c8686d2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"application_component","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"f31d3e2e8f4568d4b45376fdbda011390cec0f7afc467e66003107591c8686d2","st":[65,740,3],"unstructured":"yes","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/params/field_type/object/vectors/field_type/object/multivector_config"]},
"group#9baebdb8be63f7d4707d5ba00eb9a5d40db8dc5aad70dbd6130f9263a6d15246":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"application_component","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"9baebdb8be63f7d4707d5ba00eb9a5d40db8dc5aad70dbd6130f9263a6d15246","st":[1,1000,3],"unstructured":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/params/field_type/object/vectors/field_type/object/on_disk"]},
"group#82d71b446556c40a08cc98fa176983751b3574bac23fffb1d1379f938346680d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"application_component","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"82d71b446556c40a08cc98fa176983751b3574bac23fffb1d1379f938346680d","st":[66,390,3],"unstructured":"yes","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/params/field_type/object/vectors/field_type/object/quantization_config"]},
"group#e1d7b330f2501970b824ad3c976046b893495ff11edd9a3ee1e31d6379f4b811":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"application_component","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e1d7b330f2501970b824ad3c976046b893495ff11edd9a3ee1e31d6379f4b811","st":[62,670,3],"unstructured":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/params/field_type/object/vectors/field_type/object/size"]},
"group#bcbfb374d0b508ebe84b5878582a30087d91b817ed6a7c8624a81a7febb41631":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"application_component","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"bcbfb374d0b508ebe84b5878582a30087d91b817ed6a7c8624a81a7febb41631","st":[30,830,3],"unstructured":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/params/field_type/object/write_consistency_factor"]},
"group#ebb3df1aef8196f410f1036dd1a4bf0dbcfdac02325783fc095032b7e0042605":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"ebb3df1aef8196f410f1036dd1a4bf0dbcfdac02325783fc095032b7e0042605","st":[66,470,3],"unstructured":"yes","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/quantization_config"]},
"group#e95723e15b94907a8b0d0fff5f35381161ea4c0e9c43d3e4ae2d19d63f42826d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"application_component","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e95723e15b94907a8b0d0fff5f35381161ea4c0e9c43d3e4ae2d19d63f42826d","st":[65,570,3],"unstructured":"yes","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/strict_mode_config"]},
"group#276b9ed40b04f4ae1b4bf1c17800a68bbb22961dbde015b2eaead107923df904":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"276b9ed40b04f4ae1b4bf1c17800a68bbb22961dbde015b2eaead107923df904","st":[65,740,3],"unstructured":"yes","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/wal_config"]},
"group#861d6b68aee1a4f26691d6a33219854160b7d53c86a13682a74567ac9264e444":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"application_component","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"861d6b68aee1a4f26691d6a33219854160b7d53c86a13682a74567ac9264e444","st":[8,980,3],"unstructured":"no","targets":["state#/fields/collections/field_type/array/object/indexed_vectors_count"]},
"group#9ae5be445f8d26c7f7e7a0375fb7f9eedf2cdcd8d10fb36cac62bfcf9f940fb3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"application_component","ip":[30,970],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"9ae5be445f8d26c7f7e7a0375fb7f9eedf2cdcd8d10fb36cac62bfcf9f940fb3","st":[57,800,3],"unstructured":"yes","targets":["state#/fields/collections/field_type/array/object/name"]},
"group#e611f4af5bd04f83b57a2288883dc8135826d4ed0c0a5c839c7b3e3b3c9d52c3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"application_component","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"e611f4af5bd04f83b57a2288883dc8135826d4ed0c0a5c839c7b3e3b3c9d52c3","st":[64,980,3],"unstructured":"yes","targets":["state#/fields/collections/field_type/array/object/optimizer_status"]},
"group#bc648544bf41df48083d57978967f5c12d62d4080cf61f374cfca2986a65a00e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"application_component","ip":[50,960],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"bc648544bf41df48083d57978967f5c12d62d4080cf61f374cfca2986a65a00e","st":[65,410,3],"unstructured":"yes","targets":["state#/fields/collections/field_type/array/object/payload_schema"]},
"group#7ec71c00c16ee00f20eb9de33e905eb8037623d25b66413ac082c040e0083d27":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"application_component","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"7ec71c00c16ee00f20eb9de33e905eb8037623d25b66413ac082c040e0083d27","st":[8,950,3],"unstructured":"no","targets":["state#/fields/collections/field_type/array/object/points_count"]},
"group#bb1f3a190e2d6d0def49af36a292b14c95f13c3c91f96f500832336c16d6b7e0":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"application_component","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"bb1f3a190e2d6d0def49af36a292b14c95f13c3c91f96f500832336c16d6b7e0","st":[8,940,3],"unstructured":"no","targets":["state#/fields/collections/field_type/array/object/segments_count"]},
"group#7190a23bfa38cd726dce5e2a0ec5750d4f311934897156c1a523b33b28bb4db6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"application_component","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"7190a23bfa38cd726dce5e2a0ec5750d4f311934897156c1a523b33b28bb4db6","st":[64,960,1],"unstructured":"yes","targets":["state#/fields/collections/field_type/array/object/status"]},
"group#1f6b483aa8cb3745469ea75077113141b058869193a58dc2e4a47d2a660f4efb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"structural_metadata","ip":[30,980],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1f6b483aa8cb3745469ea75077113141b058869193a58dc2e4a47d2a660f4efb","st":[66,330,3],"unstructured":"yes","targets":["state#/fields/commit"]},
"group#9ac957cc47ac50079d6a80674c021ee46965a7938a857fcb17c624a1f4a54c6d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"infrastructure","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"9ac957cc47ac50079d6a80674c021ee46965a7938a857fcb17c624a1f4a54c6d","st":[71,710,3],"unstructured":"yes","targets":["state#/fields/grpc_endpoint"]},
"group#87b4d97090b6a263504ba9c266918318aec7a13a8412529b59f477fbfaee3330":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"infrastructure","ip":[10,990],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"87b4d97090b6a263504ba9c266918318aec7a13a8412529b59f477fbfaee3330","st":[71,820,3],"unstructured":"yes","targets":["state#/fields/http_endpoint"]},
"group#eac799ebdd80ae2cb9b4f88ad7c3905717e9ec446187070cd1bffd352a8d9920":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"compliance_audit","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"eac799ebdd80ae2cb9b4f88ad7c3905717e9ec446187070cd1bffd352a8d9920","st":[57,390,3],"unstructured":"yes","targets":["state#/fields/source_locator"]},
"group#c65819fd7e8dfe684d1bd06aa38031c57d45b07d88d3d4cb19d49fe39ecf47f5":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"compliance_audit","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c65819fd7e8dfe684d1bd06aa38031c57d45b07d88d3d4cb19d49fe39ecf47f5","st":[57,410,3],"unstructured":"yes","targets":["state#/fields/source_system"]},
"group#44420365328c9d4ae42d9a19ba85fcbc4ef0b4c2f6415c843db57ca1dd3cef90":{"direct_pii":"unresolved","domain":"observability","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"application_component","ip":[20,980],"pii":[250,750]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"44420365328c9d4ae42d9a19ba85fcbc4ef0b4c2f6415c843db57ca1dd3cef90","st":[65,430,3],"unstructured":"yes","targets":["state#/fields/telemetry"]},
"group#6f7e936e1d33afabbc7072fddd101b8e3e9a31b9fa64dce0ae068929b93ab7e5":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_3b2f84aabf81f20bccaeac4f_structured-v3_0","chunk_sha256":"756aba7659b5736f333398cae79edf2038a51e5cba2a6c0b3db7c354c7a03e9b","source_sha256":"93f5974b432f7147df94dac9e326a523f2918eeabdc12805a3a6ee724c951cc9","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/tests/data/author/versions/1.1.0/good_instance.md","version_id":"ver_3b2f84aabf81f20bccaeac4f"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":270,"context":"structural_metadata"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"6f7e936e1d33afabbc7072fddd101b8e3e9a31b9fa64dce0ae068929b93ab7e5","st":[66,930,3],"unstructured":"yes","targets":["state#/fields/title"]},
"group#2384283f774f44cc14ec476ae9a75866266f811a05aaad4478c127f414ba4e37":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"structural_metadata","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2384283f774f44cc14ec476ae9a75866266f811a05aaad4478c127f414ba4e37","st":[76,960,1],"unstructured":"yes","targets":["state#/fields/version"]},
"group#5627c8dd33a0a18bd3fb651756ecfde25faeee7cbdd2c57df933d9b668880f6d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"code_schema","ip":[30,970],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5627c8dd33a0a18bd3fb651756ecfde25faeee7cbdd2c57df933d9b668880f6d","st":[65,1000,2],"unstructured":"yes","targets":["method_input:create_collection#/methods/create_collection/args"]},
"group#559a05d7c6314e9a6ccd9c59a614f4ce521d9adc7f314a4f1c74e55537b21f8e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"code_schema","ip":[40,960],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"559a05d7c6314e9a6ccd9c59a614f4ce521d9adc7f314a4f1c74e55537b21f8e","st":[57,760,3],"unstructured":"yes","targets":["method_input:create_collection#/methods/create_collection/args/properties/name"]},
"group#0c7bd64efbc2fa9ae1560ec1460ed34f4a361ce699770c3d3506dbada1b54f75":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"application_component","ip":[20,980],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"0c7bd64efbc2fa9ae1560ec1460ed34f4a361ce699770c3d3506dbada1b54f75","st":[65,400,3],"unstructured":"yes","targets":["method_input:create_collection#/methods/create_collection/args/properties/vectors_config"]},
"group#a48bce2cab432a7f0d9329b950c5cae5e3975e5b6f4cc82e13e660b2bf763ed4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":220,"context":"structural_metadata","ip":[20,980],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a48bce2cab432a7f0d9329b950c5cae5e3975e5b6f4cc82e13e660b2bf763ed4","st":[65,1000,2],"unstructured":"yes","targets":["method_result:create_collection#/methods/create_collection/returns"]},
"group#a6e169f79645c6830b346dc343c7021219c5385d6a2a980e2c501a82a0e10b14":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":290,"context":"workflow_operation","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"a6e169f79645c6830b346dc343c7021219c5385d6a2a980e2c501a82a0e10b14","st":[1,990,3],"unstructured":"no","targets":["method_result:create_collection#/methods/create_collection/returns/properties/result"]},
"group#3821ed34b43bea24fb6711a384be6a2892c88f655cd83f2e2ed9281b400954b5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"workflow_operation","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3821ed34b43bea24fb6711a384be6a2892c88f655cd83f2e2ed9281b400954b5","st":[64,960,1],"unstructured":"yes","targets":["method_result:create_collection#/methods/create_collection/returns/properties/status"]},
"group#6901a6bd426151ac1d2ceb4024ba909c774e9644d47d8541bd83964b1c16a12c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"structural_metadata","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6901a6bd426151ac1d2ceb4024ba909c774e9644d47d8541bd83964b1c16a12c","st":[65,1000,2],"unstructured":"yes","targets":["method_input:create_payload_index#/methods/create_payload_index/args"]},
"group#c86662e0e339ffaf676b36569d4e7fc2a45c1dadab105674dfd41e47a02ace7e":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"application_component","ip":[20,980],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c86662e0e339ffaf676b36569d4e7fc2a45c1dadab105674dfd41e47a02ace7e","st":[57,910,3],"unstructured":"yes","targets":["method_input:create_payload_index#/methods/create_payload_index/args/properties/collection_name"]},
"group#952c1475475e62ea7569074cc605b447b4d453c45f9e49a5a7ed37de0d34ff1e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"application_component","ip":[30,970],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"952c1475475e62ea7569074cc605b447b4d453c45f9e49a5a7ed37de0d34ff1e","st":[75,400,3],"unstructured":"yes","targets":["method_input:create_payload_index#/methods/create_payload_index/args/properties/field_name"]},
"group#9852f8b2cb05052fd4b4a19861fba0bbc2b8b54e251b420cfdd13c5f0c327a26":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"code_schema","ip":[50,950],"pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"9852f8b2cb05052fd4b4a19861fba0bbc2b8b54e251b420cfdd13c5f0c327a26","st":[70,570,3],"unstructured":"yes","targets":["method_input:create_payload_index#/methods/create_payload_index/args/properties/field_schema"]},
"group#454cc0b235fb59c35ab7853029038de08e6420a72581bbd9aecdd5f2ff7efa2b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"structural_metadata","ip":[20,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"454cc0b235fb59c35ab7853029038de08e6420a72581bbd9aecdd5f2ff7efa2b","st":[65,1000,2],"unstructured":"yes","targets":["method_result:create_payload_index#/methods/create_payload_index/returns"]},
"group#8fac6b2ff06e63016e1ce7c599c73d3600788ff199eec7448c59befb570d7b5d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"workflow_operation","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8fac6b2ff06e63016e1ce7c599c73d3600788ff199eec7448c59befb570d7b5d","st":[30,430,3],"unstructured":"no","targets":["method_result:create_payload_index#/methods/create_payload_index/returns/properties/operation_id"]},
"group#fd3f54a1bcbbaefadc674579725d98c3861966fa38aa579d049f6221ccd72d19":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"workflow_operation","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"fd3f54a1bcbbaefadc674579725d98c3861966fa38aa579d049f6221ccd72d19","st":[64,970,3],"unstructured":"yes","targets":["method_result:create_payload_index#/methods/create_payload_index/returns/properties/operation_status"]},
"group#f71a8409a9bbe1a2e8e6023f1367740542bead77b0fd55eb5651f6ac9f8cbe92":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"workflow_operation","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"f71a8409a9bbe1a2e8e6023f1367740542bead77b0fd55eb5651f6ac9f8cbe92","st":[64,960,1],"unstructured":"yes","targets":["method_result:create_payload_index#/methods/create_payload_index/returns/properties/status"]},
"group#c1ae3cd23b98418a2079f9ab6b5ff7dc8b3cbf169e1cb6064cc971140ec90f43":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":280,"context":"structural_metadata","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c1ae3cd23b98418a2079f9ab6b5ff7dc8b3cbf169e1cb6064cc971140ec90f43","st":[65,1000,2],"unstructured":"yes","targets":["method_input:create_snapshot#/methods/create_snapshot/args"]},
"group#bbeccd553f57c2628071d5d7b91be1ea90aabaaddf2c095081ba46a2fd489329":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":270,"context":"infrastructure","ip":[20,980],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bbeccd553f57c2628071d5d7b91be1ea90aabaaddf2c095081ba46a2fd489329","st":[57,920,3],"unstructured":"yes","targets":["method_input:create_snapshot#/methods/create_snapshot/args/properties/collection_name"]},
"group#a8087f4ee336d18d6cfb8332db5b6aedaf75bfb97299db54e2b27ba6efad7026":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"structural_metadata","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a8087f4ee336d18d6cfb8332db5b6aedaf75bfb97299db54e2b27ba6efad7026","st":[65,1000,2],"unstructured":"yes","targets":["method_result:create_snapshot#/methods/create_snapshot/returns"]},
"group#2ee217c534d5fc95c26636e13d06e147f5ba67be175bd09039af8067254f040b":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"code_schema","ip":[20,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2ee217c534d5fc95c26636e13d06e147f5ba67be175bd09039af8067254f040b","st":[65,980,3],"unstructured":"yes","targets":["method_result:create_snapshot#/methods/create_snapshot/returns/$defs/SnapshotDescription"]},
"group#c33124735d97fa6639861ae2db6ee1f857673cf8e1e27571d5a2c665ec0aea27":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"c33124735d97fa6639861ae2db6ee1f857673cf8e1e27571d5a2c665ec0aea27","st":[65,590,3],"unstructured":"yes","targets":["method_result:create_snapshot#/methods/create_snapshot/returns/properties/snapshot"]},
"group#3a796105a69986d3f5854f6e789e47c0135ab29291c1e543823034dca97d1fe0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"workflow_operation","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"3a796105a69986d3f5854f6e789e47c0135ab29291c1e543823034dca97d1fe0","st":[64,960,1],"unstructured":"yes","targets":["method_result:create_snapshot#/methods/create_snapshot/returns/properties/status"]},
"group#6a2dae8f471281df62069739a14a62bca15c025f895852ecad6867eb18c54055":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"structural_metadata","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6a2dae8f471281df62069739a14a62bca15c025f895852ecad6867eb18c54055","st":[65,1000,2],"unstructured":"yes","targets":["method_input:delete_collection#/methods/delete_collection/args"]},
"group#a4ca488f8e316f966f9f2e4aacc99f2f2abab60bc2246adff48661a6370f2f2e":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":200,"context":"infrastructure","ip":[10,990],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a4ca488f8e316f966f9f2e4aacc99f2f2abab60bc2246adff48661a6370f2f2e","st":[57,800,3],"unstructured":"yes","targets":["method_input:delete_collection#/methods/delete_collection/args/properties/name"]},
"group#76eb4f91a60021405ffdca0a735fe4c8023070b80bd2315477386b194ab401c3":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"structural_metadata","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"76eb4f91a60021405ffdca0a735fe4c8023070b80bd2315477386b194ab401c3","st":[65,1000,2],"unstructured":"yes","targets":["method_result:delete_collection#/methods/delete_collection/returns"]},
"group#cf73d1e3f822d2fa500ed7586436c650d1363ee399e139990254af77a3fb52e1":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"workflow_operation","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"cf73d1e3f822d2fa500ed7586436c650d1363ee399e139990254af77a3fb52e1","st":[1,990,3],"unstructured":"no","targets":["method_result:delete_collection#/methods/delete_collection/returns/properties/result"]},
"group#6dd88ca5c80e2a105bdc6734838e1307b2d5111237e8a403acb5213c8e79a363":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"workflow_operation","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6dd88ca5c80e2a105bdc6734838e1307b2d5111237e8a403acb5213c8e79a363","st":[64,960,1],"unstructured":"yes","targets":["method_result:delete_collection#/methods/delete_collection/returns/properties/status"]},
"group#a9c672dd0683632f74102d85ffc34b4c2bc521af3dd0df88f1bb37b960f35aec":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"structural_metadata","ip":[20,980],"pii":[240,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a9c672dd0683632f74102d85ffc34b4c2bc521af3dd0df88f1bb37b960f35aec","st":[65,1000,2],"unstructured":"yes","targets":["method_input:delete_points#/methods/delete_points/args"]},
"group#e06a6f917fbda5026e96d239e229f12ba1a8ba5a5f9207424eb454b699e4ea53":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":230,"context":"application_component","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e06a6f917fbda5026e96d239e229f12ba1a8ba5a5f9207424eb454b699e4ea53","st":[57,920,3],"unstructured":"yes","targets":["method_input:delete_points#/methods/delete_points/args/properties/collection_name"]},
"group#f0181566ab64a24879c3871431c3419c796afbb70144982e9a7236b9665bd79b":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":130,"context":"application_component","ip":[20,980],"pii":[250,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f0181566ab64a24879c3871431c3419c796afbb70144982e9a7236b9665bd79b","st":[3,1000,3],"unstructured":"yes","targets":["method_input:delete_points#/methods/delete_points/args/properties/points"]},
"group#f365827e22b5d4d21674a386d1fe2db3530b6b52048ea1a8cb9bbcc992459a16":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"structural_metadata","ip":[30,970],"pii":[210,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f365827e22b5d4d21674a386d1fe2db3530b6b52048ea1a8cb9bbcc992459a16","st":[70,710,3],"unstructured":"yes","targets":["method_input:delete_points#/methods/delete_points/args/properties/points/items"]},
"group#69d8634cc072cb7ac375ad1599143e05319e916f2fc878480765b72764eb2d7f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"structural_metadata","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"69d8634cc072cb7ac375ad1599143e05319e916f2fc878480765b72764eb2d7f","st":[65,1000,2],"unstructured":"yes","targets":["method_result:delete_points#/methods/delete_points/returns"]},
"group#893eab5f7b126c4fe1ae6a4c0eb68985e2444561081a28841d123eb8d3454e83":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"workflow_operation","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"893eab5f7b126c4fe1ae6a4c0eb68985e2444561081a28841d123eb8d3454e83","st":[57,470,3],"unstructured":"no","targets":["method_result:delete_points#/methods/delete_points/returns/properties/operation_id"]},
"group#58fa374d540fd0d6d7e95c7442ed8857d951d5bbd51e4d951397bccf9bd3ca5d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"workflow_operation","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"58fa374d540fd0d6d7e95c7442ed8857d951d5bbd51e4d951397bccf9bd3ca5d","st":[64,930,3],"unstructured":"yes","targets":["method_result:delete_points#/methods/delete_points/returns/properties/operation_status"]},
"group#864f64195922622660531028bf91a20188f55a2cb6d02a234c70718971522d82":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"workflow_operation","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"864f64195922622660531028bf91a20188f55a2cb6d02a234c70718971522d82","st":[64,960,1],"unstructured":"yes","targets":["method_result:delete_points#/methods/delete_points/returns/properties/status"]},
"group#585c79c80f234007c61fa89e16ff42626d8e022c89686a7f9944d3e1c02464fe":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"structural_metadata","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"585c79c80f234007c61fa89e16ff42626d8e022c89686a7f9944d3e1c02464fe","st":[65,1000,2],"unstructured":"yes","targets":["method_input:list_collections#/methods/list_collections/args"]},
"group#2a406c9a2e24b1b2737cc5cc85372b179adbefa5b6baa88542c08449eaaecd9a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"structural_metadata","ip":[10,990],"pii":[120,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2a406c9a2e24b1b2737cc5cc85372b179adbefa5b6baa88542c08449eaaecd9a","st":[65,1000,2],"unstructured":"yes","targets":["method_result:list_collections#/methods/list_collections/returns"]},
"group#9c4d44ad6158b8938fa29255e1a7f20030bf79ca3a94b38ee297d4e8610bbdda":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":260,"context":"infrastructure","ip":[10,990],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9c4d44ad6158b8938fa29255e1a7f20030bf79ca3a94b38ee297d4e8610bbdda","st":[3,1000,3],"unstructured":"yes","targets":["method_result:list_collections#/methods/list_collections/returns/properties/collections"]},
"group#77bdccf1c9860670c894effbba3b772ec2a0f1d98d099a6ac885416621565da2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"structural_metadata","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"77bdccf1c9860670c894effbba3b772ec2a0f1d98d099a6ac885416621565da2","st":[57,440,3],"unstructured":"yes","targets":["method_result:list_collections#/methods/list_collections/returns/properties/collections/items"]},
"group#f7cfa2ac2fa34f3230798493c81537667205353a3b3760b540d627d5542054be":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"structural_metadata","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f7cfa2ac2fa34f3230798493c81537667205353a3b3760b540d627d5542054be","st":[65,1000,2],"unstructured":"yes","targets":["method_input:list_snapshots#/methods/list_snapshots/args"]},
"group#fbbf7185188a0b8ee21bc9c9f8e183b95b1cb69c031445bb1d41c270abeb837e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":290,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fbbf7185188a0b8ee21bc9c9f8e183b95b1cb69c031445bb1d41c270abeb837e","st":[57,850,3],"unstructured":"yes","targets":["method_input:list_snapshots#/methods/list_snapshots/args/properties/collection_name"]},
"group#df5d0256f9f92ef8dceb46023e837b1bb91ab66bd862f3843f5cfc6df562fa67":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"structural_metadata","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"df5d0256f9f92ef8dceb46023e837b1bb91ab66bd862f3843f5cfc6df562fa67","st":[65,1000,2],"unstructured":"yes","targets":["method_result:list_snapshots#/methods/list_snapshots/returns"]},
"group#5b1e60478512a52b236c40531370d6fbe670322874982944f8aaca663549dfa7":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5b1e60478512a52b236c40531370d6fbe670322874982944f8aaca663549dfa7","st":[3,1000,3],"unstructured":"yes","targets":["method_result:list_snapshots#/methods/list_snapshots/returns/properties/snapshots"]},
"group#8874c2726ed1ae29566ca9458a738b0239566919d6cd65bfb07a7b927a6e1141":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"structural_metadata","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8874c2726ed1ae29566ca9458a738b0239566919d6cd65bfb07a7b927a6e1141","st":[66,540,3],"unstructured":"yes","targets":["method_result:list_snapshots#/methods/list_snapshots/returns/properties/snapshots/items"]},
"group#0776459492c7a49867da05b7a4a45b10d6b88b0c1550b70fe8bfa59d317c603f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"code_schema","ip":[50,950],"pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0776459492c7a49867da05b7a4a45b10d6b88b0c1550b70fe8bfa59d317c603f","st":[65,1000,2],"unstructured":"yes","targets":["method_input:scroll_points#/methods/scroll_points/args"]},
"group#02c4bd88c84be7908faf21a7fb9f78ccd52403623108757282f4c98a0d93c562":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":290,"context":"code_schema","ip":[30,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"02c4bd88c84be7908faf21a7fb9f78ccd52403623108757282f4c98a0d93c562","st":[57,910,3],"unstructured":"yes","targets":["method_input:scroll_points#/methods/scroll_points/args/properties/collection_name"]},
"group#08b92f5ecadbf574917814ed57c2d15fbc41b6cb493b5cf3e728742f61cbedf9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"code_schema","ip":[0,1000],"pii":[10,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"08b92f5ecadbf574917814ed57c2d15fbc41b6cb493b5cf3e728742f61cbedf9","st":[8,890,3],"unstructured":"no","targets":["method_input:scroll_points#/methods/scroll_points/args/properties/limit"]},
"group#f7e71e534a80bec5f0726bdc817448251efc847f324f04793c360c714785382b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"structural_metadata","ip":[40,960],"pii":[240,770]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f7e71e534a80bec5f0726bdc817448251efc847f324f04793c360c714785382b","st":[65,1000,2],"unstructured":"yes","targets":["method_result:scroll_points#/methods/scroll_points/returns"]},
"group#1314fea7961c90d067fffd80abaf43538622311ee96e61fc53810884d50a7aeb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"structural_metadata","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1314fea7961c90d067fffd80abaf43538622311ee96e61fc53810884d50a7aeb","st":[29,510,3],"unstructured":"yes","targets":["method_result:scroll_points#/methods/scroll_points/returns/properties/next_page_offset"]},
"group#041f8d76bfebacab101de6aba32ea5655d0b5c16f86594df42f88563ca5f1ad1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":270,"context":"code_schema","ip":[80,930],"pii":[330,670]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"041f8d76bfebacab101de6aba32ea5655d0b5c16f86594df42f88563ca5f1ad1","st":[3,1000,3],"unstructured":"yes","targets":["method_result:scroll_points#/methods/scroll_points/returns/properties/points"]},
"group#48b0d989f63721ca4d7434450991e3f97635b351cc564d1023bf58e8b3661a33":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":280,"context":"arbitrary_content","ip":[60,940],"pii":[210,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"48b0d989f63721ca4d7434450991e3f97635b351cc564d1023bf58e8b3661a33","st":[6,560,3],"unstructured":"yes","targets":["method_result:scroll_points#/methods/scroll_points/returns/properties/points/items"]},
"group#d478323562046a041c50175ae25591c7cf8fa29e7d63cb631b28b4a616db80ff":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"code_schema","ip":[50,960],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d478323562046a041c50175ae25591c7cf8fa29e7d63cb631b28b4a616db80ff","st":[65,1000,2],"unstructured":"yes","targets":["method_input:search_points#/methods/search_points/args"]},
"group#96c56327a3ebb90f84b759f8eadbf38401a98f687bfb9da36ef418c412baeb3e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"code_schema","ip":[30,980],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"96c56327a3ebb90f84b759f8eadbf38401a98f687bfb9da36ef418c412baeb3e","st":[57,860,3],"unstructured":"yes","targets":["method_input:search_points#/methods/search_points/args/properties/collection_name"]},
"group#6e4fd307a261c71da60ec67fed659d097a88a09a095d866cf7dae854fc413a35":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"code_schema","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6e4fd307a261c71da60ec67fed659d097a88a09a095d866cf7dae854fc413a35","st":[8,890,3],"unstructured":"no","targets":["method_input:search_points#/methods/search_points/args/properties/limit"]},
"group#aa745dcb983f5fe01570c269a71c0a8026414221a80f2ca6608e60b0d4db611d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"application_component","ip":[30,970],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"aa745dcb983f5fe01570c269a71c0a8026414221a80f2ca6608e60b0d4db611d","st":[3,1000,3],"unstructured":"yes","targets":["method_input:search_points#/methods/search_points/args/properties/vector"]},
"group#e163fc5b23483800225ed2551e038a2b0718cc1677d1fce2af4521769de38f97":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"application_component","ip":[30,970],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e163fc5b23483800225ed2551e038a2b0718cc1677d1fce2af4521769de38f97","st":[41,1000,3],"unstructured":"unresolved","targets":["method_input:search_points#/methods/search_points/args/properties/vector/items"]},
"group#d8612890a311bf5117b239da309594e412c9c2fc8bf1d2a4809536f6762b08d5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"code_schema","ip":[40,960],"pii":[210,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d8612890a311bf5117b239da309594e412c9c2fc8bf1d2a4809536f6762b08d5","st":[65,1000,2],"unstructured":"yes","targets":["method_result:search_points#/methods/search_points/returns"]},
"group#e264cf1948c2026e71e4149b733865ce11e4851e9483cd606ebabb6d375e0510":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"code_schema","ip":[70,940],"pii":[240,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e264cf1948c2026e71e4149b733865ce11e4851e9483cd606ebabb6d375e0510","st":[3,1000,3],"unstructured":"yes","targets":["method_result:search_points#/methods/search_points/returns/properties/results"]},
"group#37cdf3b6984ec193920f3aa952b09b86cb201eaa3dd2d72dcb2f2f58bd8d31f3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":200,"context":"arbitrary_content","ip":[60,940],"pii":[190,810]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"37cdf3b6984ec193920f3aa952b09b86cb201eaa3dd2d72dcb2f2f58bd8d31f3","st":[6,500,3],"unstructured":"yes","targets":["method_result:search_points#/methods/search_points/returns/properties/results/items"]},
"group#f18fe89e83b1ee0ed922960d601541b9a5adbbf509177466b61c8e9f92590354":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"code_schema","ip":[70,940],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f18fe89e83b1ee0ed922960d601541b9a5adbbf509177466b61c8e9f92590354","st":[65,1000,2],"unstructured":"yes","targets":["method_input:upsert_points#/methods/upsert_points/args"]},
"group#3009aae661259d9c347558b2799b58440832d5c2ad173db96a7e522351d857d6":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"code_schema","ip":[40,970],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3009aae661259d9c347558b2799b58440832d5c2ad173db96a7e522351d857d6","st":[57,880,3],"unstructured":"yes","targets":["method_input:upsert_points#/methods/upsert_points/args/properties/collection_name"]},
"group#a1ad8fb6b7535381facedf6ebadb57791b7923a4e4e8ba43cda632192463228b":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"code_schema","ip":[80,930],"pii":[330,680]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a1ad8fb6b7535381facedf6ebadb57791b7923a4e4e8ba43cda632192463228b","st":[3,990,3],"unstructured":"yes","targets":["method_input:upsert_points#/methods/upsert_points/args/properties/points"]},
"group#c4043a836d93cb99d6ce117ac6d0e5075a4778c932343ecf5a7ad4763d92581f":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"arbitrary_content","ip":[80,930],"pii":[370,640]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c4043a836d93cb99d6ce117ac6d0e5075a4778c932343ecf5a7ad4763d92581f","st":[3,400,3],"unstructured":"yes","targets":["method_input:upsert_points#/methods/upsert_points/args/properties/points/items"]},
"group#a835170ca48c78b00b0b8b7339af3525a6f78806e30e2912a858537868e4e2b9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"structural_metadata","ip":[20,980],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a835170ca48c78b00b0b8b7339af3525a6f78806e30e2912a858537868e4e2b9","st":[65,1000,2],"unstructured":"yes","targets":["method_result:upsert_points#/methods/upsert_points/returns"]},
"group#c9bc09a8977f2da94f0644853d454537fe567086fdabc6a984613be2c99977a2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"workflow_operation","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"c9bc09a8977f2da94f0644853d454537fe567086fdabc6a984613be2c99977a2","st":[57,500,3],"unstructured":"no","targets":["method_result:upsert_points#/methods/upsert_points/returns/properties/operation_id"]},
"group#13acd245756f2dce42c4112d21e1bdb8b7abb6c4f217634c78baf78c4a3f09d0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"workflow_operation","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"13acd245756f2dce42c4112d21e1bdb8b7abb6c4f217634c78baf78c4a3f09d0","st":[64,980,3],"unstructured":"yes","targets":["method_result:upsert_points#/methods/upsert_points/returns/properties/operation_status"]},
"group#d2b4b705dfd2a10fba2007e048b245fd073a8b3a5d8756311430c5bdd70828bb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"workflow_operation","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"d2b4b705dfd2a10fba2007e048b245fd073a8b3a5d8756311430c5bdd70828bb","st":[64,960,1],"unstructured":"yes","targets":["method_result:upsert_points#/methods/upsert_points/returns/properties/status"]}
}"####,
    }
}
// End source-owned Jev field context.
