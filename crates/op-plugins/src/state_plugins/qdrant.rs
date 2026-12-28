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
    pub name: String,
    pub size: u64,
    /// Preserve provider absence; do not synthesize a timestamp.
    #[serde(default)]
    pub creation_time: Option<String>,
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
        annotations_json: r####"{"version":2,"runs":[{"model":"jev-1.16.0","questions_sha256":"ccbfe5b0f3852cf895b03e49d8f616019e7b471535a6ecde2ba77def254c27a3","date":"2026-12-28"}],"categories":["identifiers_references","quantities","ai_search_analytics","enumerations_sets_choice","temporal_date_time","geospatial_physical_measurement","financial_commerce","devops_cloud_sre","text_markup_structured_content","coding_vcs_software_architecture"],"types":["name","limit","embedding","enum","digest","timestamp","measurement","cursor","count","percentage","duration","git_oid","uri","display_text","version"],"restricted_reasons":[],"labels":[
{"run":0,"secret":["unresolved",20,"contents"],"personal":["unresolved",40,"contents"],"restricted":"unresolved","targets":["method_input:create_collection#/methods/create_collection/args"]},
{"run":0,"category":0,"type":[0,990],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:create_collection#/methods/create_collection/args/properties/name"]},
{"run":0,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"unresolved","targets":["method_input:create_collection#/methods/create_collection/args/properties/vectors_config"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",20,"contents"],"restricted":"unresolved","targets":["method_input:create_payload_index#/methods/create_payload_index/args"]},
{"run":0,"category":0,"type":[0,980],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:create_payload_index#/methods/create_payload_index/args/properties/collection_name"]},
{"run":0,"category":0,"type":[0,930],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:create_payload_index#/methods/create_payload_index/args/properties/field_name"]},
{"run":0,"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"unresolved","targets":["method_input:create_payload_index#/methods/create_payload_index/args/properties/field_schema"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_input:create_snapshot#/methods/create_snapshot/args"]},
{"run":0,"category":0,"type":[0,970],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:create_snapshot#/methods/create_snapshot/args/properties/collection_name"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:delete_collection#/methods/delete_collection/args"]},
{"run":0,"category":0,"type":[0,980],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:delete_collection#/methods/delete_collection/args/properties/name"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",30,"contents"],"restricted":"unresolved","targets":["method_input:delete_points#/methods/delete_points/args"]},
{"run":0,"category":0,"type":[0,970],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:delete_points#/methods/delete_points/args/properties/collection_name"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",20,"contents"],"restricted":"unresolved","targets":["method_input:delete_points#/methods/delete_points/args/properties/points"]},
{"run":0,"secret":["no",10,"model"],"personal":["no",30,"model"],"restricted":"unresolved","targets":["method_input:delete_points#/methods/delete_points/args/properties/points/items"]},
{"run":0,"secret":["no",20,"model"],"personal":["no",20,"model"],"restricted":"unresolved","targets":["method_input:list_collections#/methods/list_collections/args"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_input:list_snapshots#/methods/list_snapshots/args"]},
{"run":0,"category":0,"type":[0,980],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:list_snapshots#/methods/list_snapshots/args/properties/collection_name"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",110,"contents"],"restricted":"no","targets":["method_input:scroll_points#/methods/scroll_points/args"]},
{"run":0,"category":0,"type":[0,980],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:scroll_points#/methods/scroll_points/args/properties/collection_name"]},
{"run":0,"category":1,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:scroll_points#/methods/scroll_points/args/properties/limit"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",130,"contents"],"restricted":"no","targets":["method_input:search_points#/methods/search_points/args"]},
{"run":0,"category":0,"type":[0,980],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:search_points#/methods/search_points/args/properties/collection_name"]},
{"run":0,"category":1,"type":[1,770],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:search_points#/methods/search_points/args/properties/limit"]},
{"run":0,"category":2,"type":[2,1000],"secret":["no",10,"contents"],"personal":["no",50,"contents"],"restricted":"no","targets":["method_input:search_points#/methods/search_points/args/properties/vector"]},
{"run":0,"category":2,"type":[2,980],"secret":["no",0,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:search_points#/methods/search_points/args/properties/vector/items"]},
{"run":0,"secret":["unresolved",40,"contents"],"personal":["unresolved",100,"contents"],"restricted":"unresolved","targets":["method_input:upsert_points#/methods/upsert_points/args"]},
{"run":0,"category":0,"type":[0,980],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:upsert_points#/methods/upsert_points/args/properties/collection_name"]},
{"run":0,"secret":["unresolved",20,"contents"],"personal":["unresolved",80,"contents"],"restricted":"unresolved","targets":["method_input:upsert_points#/methods/upsert_points/args/properties/points"]},
{"run":0,"secret":["no",30,"model"],"personal":["no",80,"model"],"restricted":"unresolved","targets":["method_input:upsert_points#/methods/upsert_points/args/properties/points/items"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:create_collection#/methods/create_collection/returns"]},
{"run":0,"category":3,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:create_collection#/methods/create_collection/returns/properties/result"]},
{"run":0,"category":3,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:create_collection#/methods/create_collection/returns/properties/status"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:create_payload_index#/methods/create_payload_index/returns"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:create_payload_index#/methods/create_payload_index/returns/properties/operation_id"]},
{"run":0,"category":3,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:create_payload_index#/methods/create_payload_index/returns/properties/operation_status"]},
{"run":0,"category":3,"type":[3,730],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:create_payload_index#/methods/create_payload_index/returns/properties/status"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:create_snapshot#/methods/create_snapshot/returns"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:create_snapshot#/methods/create_snapshot/returns/$defs/SnapshotDescription"]},
{"run":0,"category":0,"type":[4,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:create_snapshot#/methods/create_snapshot/returns/$defs/SnapshotDescription/properties/checksum"]},
{"run":0,"category":4,"type":[5,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:create_snapshot#/methods/create_snapshot/returns/$defs/SnapshotDescription/properties/creation_time"]},
{"run":0,"category":0,"type":[0,970],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:create_snapshot#/methods/create_snapshot/returns/$defs/SnapshotDescription/properties/name"]},
{"run":0,"category":5,"type":[6,900],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:create_snapshot#/methods/create_snapshot/returns/$defs/SnapshotDescription/properties/size"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:create_snapshot#/methods/create_snapshot/returns/properties/snapshot"]},
{"run":0,"category":3,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:create_snapshot#/methods/create_snapshot/returns/properties/status"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:delete_collection#/methods/delete_collection/returns"]},
{"run":0,"category":3,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:delete_collection#/methods/delete_collection/returns/properties/result"]},
{"run":0,"category":3,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:delete_collection#/methods/delete_collection/returns/properties/status"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:delete_points#/methods/delete_points/returns"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:delete_points#/methods/delete_points/returns/properties/operation_id"]},
{"run":0,"category":3,"type":[3,740],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:delete_points#/methods/delete_points/returns/properties/operation_status"]},
{"run":0,"category":3,"type":[3,710],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:delete_points#/methods/delete_points/returns/properties/status"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:list_collections#/methods/list_collections/returns"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:list_collections#/methods/list_collections/returns/properties/collections"]},
{"run":0,"category":0,"type":[0,910],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:list_collections#/methods/list_collections/returns/properties/collections/items"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:list_snapshots#/methods/list_snapshots/returns"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:list_snapshots#/methods/list_snapshots/returns/properties/snapshots"]},
{"run":0,"category":0,"type":[0,740],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:list_snapshots#/methods/list_snapshots/returns/properties/snapshots/items"]},
{"run":0,"secret":["unresolved",60,"contents"],"personal":["unresolved",100,"contents"],"restricted":"unresolved","targets":["method_result:scroll_points#/methods/scroll_points/returns"]},
{"run":0,"category":0,"type":[7,980],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"unresolved","targets":["method_result:scroll_points#/methods/scroll_points/returns/properties/next_page_offset"]},
{"run":0,"secret":["unresolved",30,"contents"],"personal":["unresolved",60,"contents"],"restricted":"unresolved","targets":["method_result:scroll_points#/methods/scroll_points/returns/properties/points"]},
{"run":0,"secret":["no",40,"model"],"personal":["no",50,"model"],"restricted":"unresolved","targets":["method_result:scroll_points#/methods/scroll_points/returns/properties/points/items"]},
{"run":0,"secret":["unresolved",70,"contents"],"personal":["unresolved",80,"contents"],"restricted":"unresolved","targets":["method_result:search_points#/methods/search_points/returns"]},
{"run":0,"secret":["unresolved",20,"contents"],"personal":["unresolved",60,"contents"],"restricted":"unresolved","targets":["method_result:search_points#/methods/search_points/returns/properties/results"]},
{"run":0,"secret":["no",30,"model"],"personal":["no",60,"model"],"restricted":"unresolved","targets":["method_result:search_points#/methods/search_points/returns/properties/results/items"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_result:upsert_points#/methods/upsert_points/returns"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:upsert_points#/methods/upsert_points/returns/properties/operation_id"]},
{"run":0,"category":3,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:upsert_points#/methods/upsert_points/returns/properties/operation_status"]},
{"run":0,"category":3,"type":[3,720],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:upsert_points#/methods/upsert_points/returns/properties/status"]},
{"run":0,"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"unresolved","targets":["state#/fields/cluster_status"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["state#/fields/collections"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",30,"contents"],"restricted":"unresolved","targets":["state#/fields/collections/field_type/array"]},
{"run":0,"secret":["unresolved",40,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["state#/fields/collections/field_type/array/object/config"]},
{"run":0,"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/hnsw_config"]},
{"run":0,"category":1,"type":[8,950],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/hnsw_config/field_type/object/ef_construct"]},
{"run":0,"category":1,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/hnsw_config/field_type/object/full_scan_threshold"]},
{"run":0,"category":1,"type":[8,900],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/hnsw_config/field_type/object/m"]},
{"run":0,"category":1,"type":[8,970],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/hnsw_config/field_type/object/m0"]},
{"run":0,"category":1,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/hnsw_config/field_type/object/max_indexing_threads"]},
{"run":0,"category":3,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/hnsw_config/field_type/object/on_disk"]},
{"run":0,"category":1,"type":[8,940],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/hnsw_config/field_type/object/payload_m"]},
{"run":0,"secret":["no",30,"model"],"personal":["no",30,"model"],"restricted":"unresolved","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/metadata"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/optimizer_config"]},
{"run":0,"category":1,"type":[8,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/optimizer_config/field_type/object/default_segment_number"]},
{"run":0,"category":6,"type":[9,830],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/optimizer_config/field_type/object/deleted_threshold"]},
{"run":0,"category":4,"type":[10,970],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/optimizer_config/field_type/object/flush_interval_sec"]},
{"run":0,"category":1,"type":[8,720],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/optimizer_config/field_type/object/indexing_threshold"]},
{"run":0,"category":1,"type":[1,880],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/optimizer_config/field_type/object/max_segment_size"]},
{"run":0,"category":1,"type":[8,800],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/optimizer_config/field_type/object/vacuum_min_vector_number"]},
{"run":0,"secret":["unresolved",40,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/params"]},
{"run":0,"category":3,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/params/field_type/object/on_disk_payload"]},
{"run":0,"category":1,"type":[8,990],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/params/field_type/object/read_fan_out_factor"]},
{"run":0,"category":1,"type":[8,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/params/field_type/object/replication_factor"]},
{"run":0,"category":1,"type":[8,960],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/params/field_type/object/shard_number"]},
{"run":0,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"unresolved","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/params/field_type/object/sparse_vectors"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/params/field_type/object/vectors"]},
{"run":0,"category":3,"type":[3,960],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/params/field_type/object/vectors/field_type/object/datatype"]},
{"run":0,"category":3,"type":[3,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/params/field_type/object/vectors/field_type/object/distance"]},
{"run":0,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"unresolved","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/params/field_type/object/vectors/field_type/object/hnsw_config"]},
{"run":0,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"unresolved","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/params/field_type/object/vectors/field_type/object/multivector_config"]},
{"run":0,"category":7,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/params/field_type/object/vectors/field_type/object/on_disk"]},
{"run":0,"category":8,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/params/field_type/object/vectors/field_type/object/quantization_config"]},
{"run":0,"category":1,"type":[8,790],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/params/field_type/object/vectors/field_type/object/size"]},
{"run":0,"category":1,"type":[8,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/params/field_type/object/write_consistency_factor"]},
{"run":0,"category":8,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/quantization_config"]},
{"run":0,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"unresolved","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/strict_mode_config"]},
{"run":0,"secret":["no",20,"model"],"personal":["no",0,"model"],"restricted":"unresolved","targets":["state#/fields/collections/field_type/array/object/config/field_type/object/wal_config"]},
{"run":0,"category":1,"type":[8,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/collections/field_type/array/object/indexed_vectors_count"]},
{"run":0,"category":0,"type":[0,990],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/collections/field_type/array/object/name"]},
{"run":0,"category":3,"type":[3,840],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/collections/field_type/array/object/optimizer_status"]},
{"run":0,"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"unresolved","targets":["state#/fields/collections/field_type/array/object/payload_schema"]},
{"run":0,"category":1,"type":[8,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/collections/field_type/array/object/points_count"]},
{"run":0,"category":1,"type":[8,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/collections/field_type/array/object/segments_count"]},
{"run":0,"category":3,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/collections/field_type/array/object/status"]},
{"run":0,"category":9,"type":[11,930],"secret":["no",10,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["state#/fields/commit"]},
{"run":0,"category":0,"secret":["no",40,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/grpc_endpoint"]},
{"run":0,"category":0,"secret":["no",30,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/http_endpoint"]},
{"run":0,"category":0,"type":[12,950],"secret":["no",60,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/source_locator"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/source_system"]},
{"run":0,"secret":["no",60,"model"],"personal":["no",30,"model"],"restricted":"unresolved","targets":["state#/fields/telemetry"]},
{"run":0,"category":8,"type":[13,980],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["state#/fields/title"]},
{"run":0,"category":0,"type":[14,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/version"]}
]}"####,
    }
}
// End source-owned Jev field context.
