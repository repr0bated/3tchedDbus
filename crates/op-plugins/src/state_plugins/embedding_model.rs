//! Provider-agnostic embedding contracts and native request adapters.
//!
//! One nonsecret runtime configuration is persisted in RuntimeDocuments and
//! read for every canonical request. Credentials stay in the environment.

use anyhow::Result;
use async_trait::async_trait;
use op_state::{ApplyResult, Checkpoint, DiffMetadata, PluginCapabilities, StateDiff, StatePlugin};
use op_state_store::PluginSchema;
use serde::{Deserialize, Serialize};
use simd_json::OwnedValue as Value;

#[path = "embedding_model_methods.rs"]
pub mod methods;
pub use methods::{
    dispatch_embedding_model_method, dispatch_embedding_model_method_observed,
    embedding_model_state, restored_embedding_state,
};

/// Default public Voyage AI endpoint. The only copy of this constant — consumers
/// (e.g. `op-cognitive`) resolve their call-time endpoint through
/// [`voyage_embed_params`] rather than hardcoding it themselves.
const VOYAGE_PUBLIC_URL: &str = "https://api.voyageai.com/v1/embeddings";
/// MongoDB-hosted Voyage AI endpoint (for keys prefixed with `al-`). The only
/// copy of this constant.
const VOYAGE_MONGODB_URL: &str = "https://ai.mongodb.com/v1/embeddings";

/// Top-level state for the generic embedding surface.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.software.plugin.embedding-model.schema@v1"))]
#[schemars(extend("x-oscal-category" = "llm"))]
pub struct EmbeddingModelState {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"application_component","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"790c1cadcc265f636ac9f9579f733c3dde7410af2dd68323c105982a94e08af0","st":[76,840,3],"unstructured":"no","semantic_type_hint":"version"} */ /// Durable configuration revision; zero means environment bootstrap.
    #[serde(default)]
    pub config_revision: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"application_component","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f19ffe2bf7b40b4e9977678c70f8845c66a6e4a0e1bebbb9daa7cc733227333c","st":[57,410,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// Embedding provider / runtime — the only provider-aware field
    /// ("voyage", "ollama", …).
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.service.embedding-model.provider@v1"))]
    pub provider: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"application_component","ip":[20,980],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8ed78c22756a66bd11dcd25be3908428b133badcfa374f6274863c6c9184499d","st":[57,910,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// Active embedding model identifier, e.g. "voyage-4", "voyage-4-lite".
    /// Swappable; resolved from config / provider, never hardcoded.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.service.embedding-model.model-id@v1"))]
    pub model_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"application_component","ip":[30,980],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"4044fef521c95889a390409a6d6c6928e6aadf4a101fb54ba6e29d48ef102da2","st":[71,1000,3],"unstructured":"yes","semantic_type_hint":"uri"} */ /// Provider endpoint URL.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.service.embedding-model.endpoint@v1"))]
    pub endpoint: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"application_component","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"94e9902c3d376f7f7fdf2d97c485b48610c8a399d4b76fa18df8dff48f21b14e","st":[8,520,3],"unstructured":"no","semantic_type_hint":"unknown"} */ /// Shared output dimensionality of the embedding space. The voyage-4 trio
    /// all emit 1024-dim vectors into one Qdrant collection; one dim per space.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.service.embedding-model.dimensions@v1"))]
    pub dimensions: u32,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"675e45f4f6accc729a13c3fc64ab87260d081663b1f6d09952785b8942179e79","st":[64,960,1],"unstructured":"yes","semantic_type_hint":"status"} */ /// Configuration snapshots are "unprobed". Credential presence is not
    /// evidence that the remote embedding provider is reachable.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.embedding-model.status@v1"))]
    pub status: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"application_component","ip":[20,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"0f34d1c4e6f42a8fa8441c27e0d3ab301b85ef3ade0b93d6818d101dc5c87be3","st":[3,950,3],"unstructured":"yes","semantic_type_hint":"collection"} */ /// Models reported available by the provider (observed live where the
    /// provider supports enumeration; empty for cloud providers that don't).
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.embedding-model.available-models@v1"))]
    pub available_models: Vec<String>,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"audit","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_390","chunk_sha256":"43fd0a98b017b50cd20cf5eb6ec2051b644c4af791b461714f7338120dc67649","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"evidence","source_fingerprint":"1e1e21fbc09ba8568abcef404e9ecc1b658c84f869ba854f7c4f8f176567085f","st":[26,1000,3],"unstructured":"yes","semantic_type_hint":"hash_digest"} */ /// Content digest of the active model as reported by the provider (observed).
    /// Pins the exact weights the surface is bound to for audit / provenance;
    /// empty for providers that don't expose a digest.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.embedding-model.model-digest@v1"))]
    pub model_digest: String,
}

/// Interchangeable Voyage-4 embedding models — the canonical Voyage catalog.
///
/// `voyage-4-large`, `voyage-4` and `voyage-4-lite` share **one** embedding
/// space: vectors from any of the three are directly comparable, so all three
/// write to the *same* Qdrant collection at the *same* dimensionality
/// ([`VoyageModel::SHARED_EMBEDDING_DIMS`]). Switching models is a quality/cost
/// tradeoff only — it never requires re-vectorizing existing data.
///
/// This legacy catalog remains the compatibility set for the existing shared
/// collection. The generic dispatcher accepts other configured models without
/// claiming that their vectors share this collection's embedding space.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum VoyageModel {
    #[serde(rename = "voyage-4-large")]
    Voyage4Large,
    #[serde(rename = "voyage-4")]
    Voyage4,
    #[serde(rename = "voyage-4-lite")]
    Voyage4Lite,
}

impl Default for VoyageModel {
    fn default() -> Self {
        // POC target; cheapest of the shared-space trio.
        VoyageModel::Voyage4Lite
    }
}

impl VoyageModel {
    /// The single shared embedding dimensionality for the interchangeable
    /// voyage-4 trio. One collection, no re-index across models.
    pub const SHARED_EMBEDDING_DIMS: u32 = 1024;

    /// The interchangeable models, all in the shared embedding space.
    pub const SHARED_SPACE: [VoyageModel; 3] = [
        VoyageModel::Voyage4Large,
        VoyageModel::Voyage4,
        VoyageModel::Voyage4Lite,
    ];

    /// Canonical Voyage API model id.
    pub fn model_id(&self) -> &'static str {
        match self {
            VoyageModel::Voyage4Large => "voyage-4-large",
            VoyageModel::Voyage4 => "voyage-4",
            VoyageModel::Voyage4Lite => "voyage-4-lite",
        }
    }

    /// Output dimensionality. Identical across the trio so their vectors fuse
    /// and compare in the same Qdrant collection.
    pub fn dimensions(&self) -> u32 {
        Self::SHARED_EMBEDDING_DIMS
    }
}

/// Secret call parameters for the legacy Voyage-specific shared collection.
/// Deliberately not serializable, schema-derived, or Debug-printable.
pub struct VoyageEmbedParams {
    pub endpoint: String,
    pub model_id: String,
    pub api_key: String,
}

/// Incompatible providers, dimensions, model spaces, and credential origins
/// are rejected instead of sending Voyage requests to a different protocol.
pub fn voyage_embed_params() -> Option<VoyageEmbedParams> {
    let key = EmbeddingModelPlugin::voyage_api_key()?;
    let state = match op_core::projection_shm::read_projection_bytes("embedding_model") {
        Some(bytes) => serde_json::from_slice::<EmbeddingModelState>(&bytes).ok()?,
        None => methods::EmbeddingConfig::from_environment().ok()?.state(0),
    };
    let model_id = legacy_voyage_model(&state)?;
    methods::validate_voyage_credential_endpoint(&state.endpoint, &key).ok()?;
    Some(VoyageEmbedParams {
        endpoint: state.endpoint,
        model_id,
        api_key: key,
    })
}

fn legacy_voyage_model(state: &EmbeddingModelState) -> Option<String> {
    if state.provider != "voyage" || state.dimensions != VoyageModel::SHARED_EMBEDDING_DIMS {
        return None;
    }
    let model_id = if state.model_id.is_empty() {
        VoyageModel::default().model_id().to_string()
    } else {
        state.model_id.clone()
    };
    if !VoyageModel::SHARED_SPACE
        .iter()
        .any(|model| model.model_id() == model_id)
    {
        return None;
    }
    Some(model_id)
}

pub struct EmbeddingModelPlugin;
impl Default for EmbeddingModelPlugin {
    fn default() -> Self {
        Self
    }
}

impl EmbeddingModelPlugin {
    pub fn new() -> Self {
        Self
    }
    fn voyage_api_key() -> Option<String> {
        [
            "COGNITIVE_VOYAGE_API_KEY",
            "VOYAGE_API_KEY",
            "VOYAGE_API_KEY_RUST",
        ]
        .iter()
        .find_map(|key| {
            std::env::var(key)
                .ok()
                .filter(|value| !value.trim().is_empty())
        })
    }
    fn voyage_url_for_key(key: &str) -> String {
        if key.trim().starts_with("al-") {
            VOYAGE_MONGODB_URL
        } else {
            VOYAGE_PUBLIC_URL
        }
        .to_string()
    }
}

#[async_trait]
impl StatePlugin for EmbeddingModelPlugin {
    fn name(&self) -> &str {
        "embedding_model"
    }
    fn version(&self) -> &str {
        "2.0.0"
    }
    fn schema(&self) -> Option<PluginSchema> {
        let mut schema = embedding_model_schema();
        super::common::oscal::ensure_category_metadata_fields(&mut schema);
        Some(
            schema.subsidiary(|capability| {
                matches!(capability, "embedding.invoke" | "embedding.read")
            }),
        )
    }
    async fn calculate_diff(&self, _current: &Value, _desired: &Value) -> Result<StateDiff> {
        Ok(StateDiff {
            plugin: self.name().to_string(),
            actions: vec![],
            metadata: DiffMetadata {
                timestamp: chrono::Utc::now().timestamp(),
                current_hash: "schema-declared".to_string(),
                desired_hash: "schema-declared".to_string(),
            },
        })
    }
    async fn apply_state(&self, _diff: &StateDiff) -> Result<ApplyResult> {
        anyhow::bail!("embedding configuration changes require set_model or update_config")
    }
    async fn verify_state(&self, desired: &Value) -> Result<bool> {
        let actual = simd_json::serde::to_owned_value(embedding_model_state().await?)?;
        Ok(&actual == desired)
    }
    async fn create_checkpoint(&self) -> Result<Checkpoint> {
        Ok(Checkpoint {
            id: uuid::Uuid::new_v4().to_string(),
            plugin: self.name().to_string(),
            timestamp: chrono::Utc::now().timestamp(),
            state_snapshot: simd_json::serde::to_owned_value(embedding_model_state().await?)?,
            backend_checkpoint: None,
        })
    }
    async fn rollback(&self, _checkpoint: &Checkpoint) -> Result<()> {
        anyhow::bail!("embedding configuration rollback requires an explicit update_config")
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

/// Every input/output is plugin-owned and seals with this versioned contract.
pub(crate) fn embedding_model_schema() -> PluginSchema {
    use super::plugin_scaffold_helpers::method_decl_from_schemars_with_output;
    use methods::*;
    use op_state_store::SideEffect;
    let root = serde_json::to_value(schemars::schema_for!(EmbeddingModelState))
        .expect("embedding state schema serializes");
    let mut schema = super::schemars_adapter::plugin_schema_from_json(
        "embedding_model",
        "2.0.0",
        "Native embeddings through a configured Voyage, Ollama, or OpenAI-compatible provider",
        &root,
    );
    macro_rules! method {
        ($name:literal, $input:ty, $output:ty, $effect:ident, $cap:literal, $subid:literal) => {
            schema.methods.insert(
                $name.into(),
                method_decl_from_schemars_with_output::<$input, $output>(
                    $name,
                    SideEffect::$effect,
                    true,
                    $cap,
                    $subid,
                ),
            );
        };
    }
    method!(
        "embed",
        EmbedInput,
        EmbedOutput,
        Mutation,
        "embedding.invoke",
        "mut.service.embedding.embed@v1"
    );
    method!(
        "list_models",
        EmptyInput,
        ListModelsOutput,
        Read,
        "embedding.read",
        "obs.service.embedding.model.list@v1"
    );
    method!(
        "get_config",
        EmptyInput,
        ConfigOutput,
        Read,
        "embedding.read",
        "obs.service.embedding.config.get@v1"
    );
    method!(
        "set_model",
        SetModelInput,
        ConfigOutput,
        Mutation,
        "embedding.invoke",
        "mut.service.embedding.model.set@v1"
    );
    method!(
        "update_config",
        UpdateConfigInput,
        ConfigOutput,
        Mutation,
        "embedding.invoke",
        "mut.service.embedding.config.update@v1"
    );
    for (id, description) in [
        (
            "embedding.invoke",
            "Embed texts and change the nonsecret embedding selection",
        ),
        (
            "embedding.read",
            "Read embedding configuration and provider model metadata",
        ),
    ] {
        schema.capabilities.insert(
            id.into(),
            op_state_store::CapabilityDecl {
                id: id.into(),
                description: description.into(),
            },
        );
    }
    schema
}
inventory::submit! {
    crate::default_registry::PluginReg::new("embedding_model", |_ctx| std::sync::Arc::new(EmbeddingModelPlugin::new()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_voyage_consumer_rejects_other_protocols_and_vector_spaces() {
        let mut state = EmbeddingModelState {
            provider: "voyage".into(),
            model_id: "voyage-4-lite".into(),
            dimensions: 1024,
            ..Default::default()
        };
        assert_eq!(
            legacy_voyage_model(&state).as_deref(),
            Some("voyage-4-lite")
        );
        for provider in ["ollama", "openai", "openai_compatible", "unknown"] {
            state.provider = provider.into();
            assert!(legacy_voyage_model(&state).is_none());
        }
        state.provider = "voyage".into();
        state.dimensions = 512;
        assert!(legacy_voyage_model(&state).is_none());
        state.dimensions = 1024;
        state.model_id = "different-vector-space".into();
        assert!(legacy_voyage_model(&state).is_none());
    }
}

// Source-owned Jev field context. Candidate classifications require review.
inventory::submit! {
    op_blob::field_context::PluginFieldContexts {
        plugin_id: "embedding_model",
        contract_sha256: "786787db90befc0e0b6c86e319683728f4ec4df3a2cc4a1f3519bfff2f7ca196",
        annotations_json: r####"{
"group#790c1cadcc265f636ac9f9579f733c3dde7410af2dd68323c105982a94e08af0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"application_component","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"790c1cadcc265f636ac9f9579f733c3dde7410af2dd68323c105982a94e08af0","st":[76,840,3],"unstructured":"no","targets":["state#/fields/config_revision"]},
"group#f19ffe2bf7b40b4e9977678c70f8845c66a6e4a0e1bebbb9daa7cc733227333c":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"application_component","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f19ffe2bf7b40b4e9977678c70f8845c66a6e4a0e1bebbb9daa7cc733227333c","st":[57,410,3],"unstructured":"yes","targets":["state#/fields/provider"]},
"group#8ed78c22756a66bd11dcd25be3908428b133badcfa374f6274863c6c9184499d":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"application_component","ip":[20,980],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8ed78c22756a66bd11dcd25be3908428b133badcfa374f6274863c6c9184499d","st":[57,910,3],"unstructured":"yes","targets":["state#/fields/model_id"]},
"group#4044fef521c95889a390409a6d6c6928e6aadf4a101fb54ba6e29d48ef102da2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"application_component","ip":[30,980],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"4044fef521c95889a390409a6d6c6928e6aadf4a101fb54ba6e29d48ef102da2","st":[71,1000,3],"unstructured":"yes","targets":["state#/fields/endpoint"]},
"group#94e9902c3d376f7f7fdf2d97c485b48610c8a399d4b76fa18df8dff48f21b14e":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"application_component","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"94e9902c3d376f7f7fdf2d97c485b48610c8a399d4b76fa18df8dff48f21b14e","st":[8,520,3],"unstructured":"no","targets":["state#/fields/dimensions"]},
"group#675e45f4f6accc729a13c3fc64ab87260d081663b1f6d09952785b8942179e79":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"675e45f4f6accc729a13c3fc64ab87260d081663b1f6d09952785b8942179e79","st":[64,960,1],"unstructured":"yes","targets":["state#/fields/status"]},
"group#0f34d1c4e6f42a8fa8441c27e0d3ab301b85ef3ade0b93d6818d101dc5c87be3":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"application_component","ip":[20,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"0f34d1c4e6f42a8fa8441c27e0d3ab301b85ef3ade0b93d6818d101dc5c87be3","st":[3,950,3],"unstructured":"yes","targets":["state#/fields/available_models"]},
"group#1e1e21fbc09ba8568abcef404e9ecc1b658c84f869ba854f7c4f8f176567085f":{"direct_pii":"no","domain":"audit","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_390","chunk_sha256":"43fd0a98b017b50cd20cf5eb6ec2051b644c4af791b461714f7338120dc67649","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"evidence","source_fingerprint":"1e1e21fbc09ba8568abcef404e9ecc1b658c84f869ba854f7c4f8f176567085f","st":[26,1000,3],"unstructured":"yes","targets":["state#/fields/model_digest"]},
"group#e3b688c5837e0fb437b0c077e4f04fbea7c748d64ea9d710077dc72d1fe56ebe":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"application_component","ip":[20,980],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e3b688c5837e0fb437b0c077e4f04fbea7c748d64ea9d710077dc72d1fe56ebe","st":[59,860,3],"unstructured":"unresolved","targets":["method_input:update_config#/methods/update_config/args/$defs/EmbeddingConfig/properties/provider","method_result:get_config#/methods/get_config/returns/$defs/EmbeddingConfig/properties/provider","method_result:set_model#/methods/set_model/returns/$defs/EmbeddingConfig/properties/provider","method_result:update_config#/methods/update_config/returns/$defs/EmbeddingConfig/properties/provider"]},
"group#347e3888c56ab7f9b48b8ed067051a15789ce967af4b9a201c9c9f8b263d57b9":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"application_component","ip":[30,970],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"347e3888c56ab7f9b48b8ed067051a15789ce967af4b9a201c9c9f8b263d57b9","st":[57,930,3],"unstructured":"yes","targets":["method_input:update_config#/methods/update_config/args/$defs/EmbeddingConfig/properties/model_id","method_result:get_config#/methods/get_config/returns/$defs/EmbeddingConfig/properties/model_id","method_result:set_model#/methods/set_model/returns/$defs/EmbeddingConfig/properties/model_id","method_result:update_config#/methods/update_config/returns/$defs/EmbeddingConfig/properties/model_id"]},
"group#5b74ce36759113ab12bd726fff218a2af6f8b0a6e693cd83ce62d72ddebef9a6":{"direct_pii":"no","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"application_component","decisions":{"direct_pii":[960,2110],"linkable_pii":[960,2110],"secret":[800,2710]},"ip":[20,980],"pii":[60,950]},"rubric":"field-context-v5-semantic-choice","secret":"no","semantic_role":"configuration","source_fingerprint":"5b74ce36759113ab12bd726fff218a2af6f8b0a6e693cd83ce62d72ddebef9a6","st":[71,1000,3],"unstructured":"yes","targets":["method_input:update_config#/methods/update_config/args/$defs/EmbeddingConfig/properties/endpoint","method_result:get_config#/methods/get_config/returns/$defs/EmbeddingConfig/properties/endpoint","method_result:set_model#/methods/set_model/returns/$defs/EmbeddingConfig/properties/endpoint","method_result:update_config#/methods/update_config/returns/$defs/EmbeddingConfig/properties/endpoint"]},
"group#b17161eb11332920c18eab5e4e4d9675ca3c0446a8b64d0fe7b463296910459c":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"application_component","ip":[0,1000],"pii":[10,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b17161eb11332920c18eab5e4e4d9675ca3c0446a8b64d0fe7b463296910459c","st":[62,540,3],"unstructured":"no","targets":["method_input:update_config#/methods/update_config/args/$defs/EmbeddingConfig/properties/dimensions","method_result:get_config#/methods/get_config/returns/$defs/EmbeddingConfig/properties/dimensions","method_result:set_model#/methods/set_model/returns/$defs/EmbeddingConfig/properties/dimensions","method_result:update_config#/methods/update_config/returns/$defs/EmbeddingConfig/properties/dimensions"]},
"group#b17dc63439b3d15cee2981abd50ec67c2559ff92a3953a4e4b8bd30da80a4d46":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"application_component","ip":[10,990],"pii":[10,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b17dc63439b3d15cee2981abd50ec67c2559ff92a3953a4e4b8bd30da80a4d46","st":[1,1000,3],"unstructured":"no","targets":["method_input:update_config#/methods/update_config/args/$defs/EmbeddingConfig/properties/request_dimensions","method_result:get_config#/methods/get_config/returns/$defs/EmbeddingConfig/properties/request_dimensions","method_result:set_model#/methods/set_model/returns/$defs/EmbeddingConfig/properties/request_dimensions","method_result:update_config#/methods/update_config/returns/$defs/EmbeddingConfig/properties/request_dimensions"]},
"group#fd6a9b14018718a67a6605e84bfa18b1d54b5ad80d05966f4b37479512fa9ecc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"application_component","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"fd6a9b14018718a67a6605e84bfa18b1d54b5ad80d05966f4b37479512fa9ecc","st":[17,970,3],"unstructured":"no","targets":["method_input:update_config#/methods/update_config/args/$defs/EmbeddingConfig/properties/timeout_ms","method_result:get_config#/methods/get_config/returns/$defs/EmbeddingConfig/properties/timeout_ms","method_result:set_model#/methods/set_model/returns/$defs/EmbeddingConfig/properties/timeout_ms","method_result:update_config#/methods/update_config/returns/$defs/EmbeddingConfig/properties/timeout_ms"]},
"group#8992cd14201899a77077cacca6bdf6d3042c758cba6c821d0e577ccbdcd12b7b":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"application_component","ip":[20,980],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8992cd14201899a77077cacca6bdf6d3042c758cba6c821d0e577ccbdcd12b7b","st":[19,520,3],"unstructured":"unresolved","targets":["method_input:embed#/methods/embed/args/properties/input_type"]},
"group#5fc3b792d809860bc3561e468aef1e95156718f863cacf862286944893c5b6e3":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"application_component","ip":[20,980],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5fc3b792d809860bc3561e468aef1e95156718f863cacf862286944893c5b6e3","st":[57,860,3],"unstructured":"yes","targets":["method_result:embed#/methods/embed/returns/properties/model"]},
"group#89db1700aebb1fa015802ef47a3f3cedacdb735aa59badde91aaffa5d663958d":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"89db1700aebb1fa015802ef47a3f3cedacdb735aa59badde91aaffa5d663958d","st":[19,790,3],"unstructured":"yes","targets":["method_result:list_models#/methods/list_models/returns/properties/source"]},
"group#eedf2c255b6fdd43852e26813062ecdc418969d816b4b8241ef1eba1915cf8fd":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"application_component","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"eedf2c255b6fdd43852e26813062ecdc418969d816b4b8241ef1eba1915cf8fd","st":[1,1000,3],"unstructured":"no","targets":["method_result:list_models#/methods/list_models/returns/properties/embedding_support_verified"]},
"group#72bea08302d0aaf4f76a4d2300477379ee1e718a238c5bc817ed64e36af46331":{"direct_pii":"unresolved","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_53","chunk_sha256":"1299269ea94776efcdfb12941fbc444a687e582262e03760569ec1d192d19217","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":610,"context":"compliance_audit","pii":[1160,570]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"72bea08302d0aaf4f76a4d2300477379ee1e718a238c5bc817ed64e36af46331","st":[72,580,3],"unstructured":"yes","targets":["state#/fields/actor_id"]},
"group#8f9dce07d7b46236a10fda7357af4e912708ded49eee8108e64c12a6ef4892ed":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"application_component","ip":[30,970],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8f9dce07d7b46236a10fda7357af4e912708ded49eee8108e64c12a6ef4892ed","st":[66,290,3],"unstructured":"yes","targets":["state#/fields/available_models/field_type/array"]},
"group#14714d8aa5dc59e2a7a246a48440e708360afb62b96fa95ad1107217ae884367":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"identity_access","ip":[10,990],"pii":[140,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"14714d8aa5dc59e2a7a246a48440e708360afb62b96fa95ad1107217ae884367","st":[47,640,3],"unstructured":"yes","targets":["state#/fields/capability_id"]},
"group#d821cced6b4aaf94da7de236c016cd257881167ff319599b3c3a1c54afeaa245":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"code_schema","ip":[120,880],"pii":[510,510]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d821cced6b4aaf94da7de236c016cd257881167ff319599b3c3a1c54afeaa245","st":[65,1000,2],"unstructured":"yes","targets":["method_input:embed#/methods/embed/args"]},
"group#b95ac51647e5867916409743da257d86534492f4dd7dfca815e2e4418ec95740":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"code_schema","ip":[30,970],"pii":[40,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b95ac51647e5867916409743da257d86534492f4dd7dfca815e2e4418ec95740","st":[19,450,3],"unstructured":"yes","targets":["method_input:embed#/methods/embed/args/$defs/EmbeddingInputType"]},
"group#aa4b39f75a33c770d531696021ebd7cdce00033b60ea801197eef207f0d263b3":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"code_schema","ip":[40,960],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"aa4b39f75a33c770d531696021ebd7cdce00033b60ea801197eef207f0d263b3","st":[58,1000,2],"unstructured":"no","targets":["method_input:embed#/methods/embed/args/additionalProperties"]},
"group#1a8960e15a88e3994b5f79a1b42382f248c676af204d317c991f8797a2a66fda":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"code_schema","ip":[40,960],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1a8960e15a88e3994b5f79a1b42382f248c676af204d317c991f8797a2a66fda","st":[59,1000,2],"unstructured":"unresolved","targets":["method_input:embed#/methods/embed/args/properties/input_type/anyOf/0"]},
"group#3bc70a1f565c191f4eab4afdb932aed0df06ca5486ad34f9b4aeb7eb952928bf":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"code_schema","ip":[20,980],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3bc70a1f565c191f4eab4afdb932aed0df06ca5486ad34f9b4aeb7eb952928bf","st":[40,1000,2],"unstructured":"no","targets":["method_input:embed#/methods/embed/args/properties/input_type/anyOf/1"]},
"group#9668815c28229861c5ba977fa32b8cc6f78077ea283a820993b02a3e74343c76":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"arbitrary_content","ip":[130,870],"pii":[690,680]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"9668815c28229861c5ba977fa32b8cc6f78077ea283a820993b02a3e74343c76","st":[3,880,3],"unstructured":"yes","targets":["method_input:embed#/methods/embed/args/properties/texts"]},
"group#72db66fbba37f29a8468a57699c91352e19265ef554624bdfb530f174fc56a45":{"direct_pii":"no","domain":"ai_agent","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_109","chunk_sha256":"736cf7a3fcb55526529cc068d418893c8f867b19068543a50984c110f5eb584b","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"content","source_fingerprint":"72db66fbba37f29a8468a57699c91352e19265ef554624bdfb530f174fc56a45","st":[66,540,3],"unstructured":"yes","targets":["method_input:embed#/methods/embed/args/properties/texts/items"]},
"group#5131ebe551ddf25cc7815b382d6e7020f2e54c5a2d5ae5f4bad1efc060fee64e":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"code_schema","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"5131ebe551ddf25cc7815b382d6e7020f2e54c5a2d5ae5f4bad1efc060fee64e","st":[1,1000,3],"unstructured":"no","targets":["method_input:embed#/methods/embed/args/properties/truncate"]},
"group#30d0b1d518f2628822efb490951177d81b153c16f36a3e5a46d1f05d8d35e4ea":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"code_schema","ip":[70,930],"pii":[360,640]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"30d0b1d518f2628822efb490951177d81b153c16f36a3e5a46d1f05d8d35e4ea","st":[65,1000,2],"unstructured":"yes","targets":["method_result:embed#/methods/embed/returns"]},
"group#5f0ce72bbbab93032908d8b087b7dffcc0f513447ebac6765c47138ba51ca452":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"structural_metadata","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5f0ce72bbbab93032908d8b087b7dffcc0f513447ebac6765c47138ba51ca452","st":[59,400,3],"unstructured":"yes","targets":["method_input:update_config#/methods/update_config/args/$defs/EmbeddingProvider","method_result:embed#/methods/embed/returns/$defs/EmbeddingProvider","method_result:get_config#/methods/get_config/returns/$defs/EmbeddingProvider","method_result:list_models#/methods/list_models/returns/$defs/EmbeddingProvider","method_result:set_model#/methods/set_model/returns/$defs/EmbeddingProvider","method_result:update_config#/methods/update_config/returns/$defs/EmbeddingProvider"]},
"group#aac53889d933fa3ba0ed312adbc89be0d62a8ed52ef668042d58253da5f08af8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"structural_metadata","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"aac53889d933fa3ba0ed312adbc89be0d62a8ed52ef668042d58253da5f08af8","st":[76,860,3],"unstructured":"no","targets":["method_result:embed#/methods/embed/returns/properties/config_revision"]},
"group#ea108863c96a19b868fc68e52d9364742fd03e9508b944c86d7ed34206acb43c":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"application_component","ip":[10,990],"pii":[30,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"ea108863c96a19b868fc68e52d9364742fd03e9508b944c86d7ed34206acb43c","st":[36,710,3],"unstructured":"no","targets":["method_result:embed#/methods/embed/returns/properties/dimensions"]},
"group#1f140047a5de6d81f494e8214f3c7eba87717521fceb997b1fcf25ba4af0ef3b":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1f140047a5de6d81f494e8214f3c7eba87717521fceb997b1fcf25ba4af0ef3b","st":[59,660,3],"unstructured":"unresolved","targets":["method_result:embed#/methods/embed/returns/properties/provider"]},
"group#925cdc58a035a530592494062cedf22e56c73f55af800a18c174ed584d784e1c":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"application_component","ip":[30,970],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"925cdc58a035a530592494062cedf22e56c73f55af800a18c174ed584d784e1c","st":[57,730,3],"unstructured":"yes","targets":["method_result:embed#/methods/embed/returns/properties/provider_model"]},
"group#4149c33098be06816c3df89254ff65ed1d9e62e2317ceee32aadb32a6b307cdc":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"application_component","ip":[50,960],"pii":[140,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4149c33098be06816c3df89254ff65ed1d9e62e2317ceee32aadb32a6b307cdc","st":[3,1000,3],"unstructured":"yes","targets":["method_result:embed#/methods/embed/returns/properties/vectors"]},
"group#cab548ae614f28ff4fcc4ce1118a140822a41daccddc0d32c140277dfcbaf775":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"structural_metadata","ip":[20,980],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"cab548ae614f28ff4fcc4ce1118a140822a41daccddc0d32c140277dfcbaf775","st":[3,1000,2],"unstructured":"yes","targets":["method_result:embed#/methods/embed/returns/properties/vectors/items"]},
"group#9a3431c1233103259ff1d34127c08e9e3cd31faa16f3da460a8cdbf138067960":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"application_component","ip":[20,980],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9a3431c1233103259ff1d34127c08e9e3cd31faa16f3da460a8cdbf138067960","st":[41,970,3],"unstructured":"unresolved","targets":["method_result:embed#/methods/embed/returns/properties/vectors/items/items"]},
"group#9bc91651f348d0c2b2e2ea485b34c2104fd0e1bd924625ca7b30fb37ec863a4e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"structural_metadata","ip":[20,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9bc91651f348d0c2b2e2ea485b34c2104fd0e1bd924625ca7b30fb37ec863a4e","st":[65,1000,2],"unstructured":"yes","targets":["method_input:get_config#/methods/get_config/args"]},
"group#d75fbbc556fa71d926c03437f9022b17e30388dd7bd19aa879d53550a0ffe7ad":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"code_schema","ip":[20,980],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d75fbbc556fa71d926c03437f9022b17e30388dd7bd19aa879d53550a0ffe7ad","st":[58,1000,2],"unstructured":"no","targets":["method_input:get_config#/methods/get_config/args/additionalProperties"]},
"group#ea71b52f0fda79a7f5dd6617e7648c14789328ae4b85c658e56bb868dd9f8d0b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"structural_metadata","ip":[40,970],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ea71b52f0fda79a7f5dd6617e7648c14789328ae4b85c658e56bb868dd9f8d0b","st":[65,1000,2],"unstructured":"yes","targets":["method_result:get_config#/methods/get_config/returns"]},
"group#296c54edb483d59e76121fa3af7a03e72a1aa1876d8b1b538f53c4412ae26123":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"application_component","ip":[30,970],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"296c54edb483d59e76121fa3af7a03e72a1aa1876d8b1b538f53c4412ae26123","st":[65,970,3],"unstructured":"no","targets":["method_input:update_config#/methods/update_config/args/$defs/EmbeddingConfig","method_result:get_config#/methods/get_config/returns/$defs/EmbeddingConfig","method_result:set_model#/methods/set_model/returns/$defs/EmbeddingConfig","method_result:update_config#/methods/update_config/returns/$defs/EmbeddingConfig"]},
"group#63a123d705630cb25f21f68bad03e538256798a35da3dc69d1b9147b68f029aa":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"code_schema","ip":[90,920],"pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"63a123d705630cb25f21f68bad03e538256798a35da3dc69d1b9147b68f029aa","st":[58,1000,2],"unstructured":"no","targets":["method_input:update_config#/methods/update_config/args/$defs/EmbeddingConfig/additionalProperties","method_result:get_config#/methods/get_config/returns/$defs/EmbeddingConfig/additionalProperties","method_result:set_model#/methods/set_model/returns/$defs/EmbeddingConfig/additionalProperties","method_result:update_config#/methods/update_config/returns/$defs/EmbeddingConfig/additionalProperties"]},
"group#dc74e64e4b7547b2739a436de46ef4ac8873025be980f67fe15aa245e635d221":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"application_component","ip":[50,960],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"dc74e64e4b7547b2739a436de46ef4ac8873025be980f67fe15aa245e635d221","st":[65,780,3],"unstructured":"no","targets":["method_result:get_config#/methods/get_config/returns/properties/config"]},
"group#585fc081969b394f489fc10815a21985b8386133a4534141254550c2846170b4":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"structural_metadata","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"585fc081969b394f489fc10815a21985b8386133a4534141254550c2846170b4","st":[76,830,3],"unstructured":"no","targets":["method_result:get_config#/methods/get_config/returns/properties/revision"]},
"group#50994177903cbc497818f42ea2618511e3ef8bec43dd2d8d6cc05203bc6cb4ec":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"structural_metadata","ip":[20,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"50994177903cbc497818f42ea2618511e3ef8bec43dd2d8d6cc05203bc6cb4ec","st":[65,1000,2],"unstructured":"no","targets":["method_input:list_models#/methods/list_models/args"]},
"group#5758057eda4a5aded517c5c617bd71634c7f071544b9f4ffcda60f37c5f860ff":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"code_schema","ip":[20,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5758057eda4a5aded517c5c617bd71634c7f071544b9f4ffcda60f37c5f860ff","st":[58,1000,2],"unstructured":"no","targets":["method_input:list_models#/methods/list_models/args/additionalProperties"]},
"group#1eb1b2b6dd4687a377aadd61181da51bb167e8869948da26b61aca911f97fc86":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"code_schema","ip":[50,950],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1eb1b2b6dd4687a377aadd61181da51bb167e8869948da26b61aca911f97fc86","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:list_models#/methods/list_models/returns"]},
"group#69682366c71645c33bb691c1e60c4c4c3a7eb9d899ab72e460258e7d638af044":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"structural_metadata","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"69682366c71645c33bb691c1e60c4c4c3a7eb9d899ab72e460258e7d638af044","st":[76,870,3],"unstructured":"no","targets":["method_result:list_models#/methods/list_models/returns/properties/config_revision"]},
"group#45646024aec306492e16a10f4eda6e465721081019dff3ac8ca9dbf85e485424":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"application_component","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"45646024aec306492e16a10f4eda6e465721081019dff3ac8ca9dbf85e485424","st":[1,990,3],"unstructured":"no","targets":["method_result:list_models#/methods/list_models/returns/properties/enumerated"]},
"group#9d3c802ce45257406bca206f65d5bf5e3f3ed23e3584c86040352348d7b79bea":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"application_component","ip":[20,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9d3c802ce45257406bca206f65d5bf5e3f3ed23e3584c86040352348d7b79bea","st":[3,1000,3],"unstructured":"yes","targets":["method_result:list_models#/methods/list_models/returns/properties/models"]},
"group#7f0a76555bcb457906e6026635f5c5546f2e85388ff47cbe70d5353912fa321c":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"structural_metadata","ip":[20,980],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7f0a76555bcb457906e6026635f5c5546f2e85388ff47cbe70d5353912fa321c","st":[57,580,3],"unstructured":"yes","targets":["method_result:list_models#/methods/list_models/returns/properties/models/items"]},
"group#4aebd81e9854de3fc792cb14edc4da6099eb7b72242abe63f099d23232a54e70":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"application_component","ip":[20,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4aebd81e9854de3fc792cb14edc4da6099eb7b72242abe63f099d23232a54e70","st":[59,710,3],"unstructured":"unresolved","targets":["method_result:list_models#/methods/list_models/returns/properties/provider"]},
"group#9b6b6607ca90f89b6c6fbaa4437731563c8f5b08d2a196a6b1210ad5ff83bfaf":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"code_schema","ip":[40,970],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9b6b6607ca90f89b6c6fbaa4437731563c8f5b08d2a196a6b1210ad5ff83bfaf","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:set_model#/methods/set_model/args"]},
"group#3542013c31ec4f20a731dfd5b61bb10a7f55e426faa94d0645a793669cee72aa":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"code_schema","ip":[30,980],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3542013c31ec4f20a731dfd5b61bb10a7f55e426faa94d0645a793669cee72aa","st":[58,1000,2],"unstructured":"no","targets":["method_input:set_model#/methods/set_model/args/additionalProperties"]},
"group#039d106012d44dd35f015c0e4c2a4d9431e2601314e853f3eb1be0d25c6176bb":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"application_component","ip":[20,980],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"039d106012d44dd35f015c0e4c2a4d9431e2601314e853f3eb1be0d25c6176bb","st":[57,910,3],"unstructured":"yes","targets":["method_input:set_model#/methods/set_model/args/properties/model_id"]},
"group#006049afb817d07441636c81c2559ff0014a8c8446e474435781d463603d18fb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"structural_metadata","ip":[30,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"006049afb817d07441636c81c2559ff0014a8c8446e474435781d463603d18fb","st":[65,1000,2],"unstructured":"yes","targets":["method_result:set_model#/methods/set_model/returns"]},
"group#4c4aa1986af870c421247a9ae22b44d94c94529373e61d3c8811b1fa035b20d5":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"application_component","ip":[80,930],"pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"4c4aa1986af870c421247a9ae22b44d94c94529373e61d3c8811b1fa035b20d5","st":[65,790,3],"unstructured":"unresolved","targets":["method_result:set_model#/methods/set_model/returns/properties/config"]},
"group#63cc8c94a64bc279d84a2f39c42aa208946f92d17104926ecdd684bb6ca8b227":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"structural_metadata","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"63cc8c94a64bc279d84a2f39c42aa208946f92d17104926ecdd684bb6ca8b227","st":[76,810,3],"unstructured":"no","targets":["method_result:set_model#/methods/set_model/returns/properties/revision"]},
"group#8b96e7b983e3c58b0e0a1358166be086eb40f7b858a928d3797386077e4823f0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":230,"context":"structural_metadata","ip":[50,960],"pii":[130,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8b96e7b983e3c58b0e0a1358166be086eb40f7b858a928d3797386077e4823f0","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:update_config#/methods/update_config/args"]},
"group#2254e95827c8b7b52b12a5f165aeee6b8aac0700651e99d4e3a41e2146f3cf55":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"code_schema","ip":[20,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2254e95827c8b7b52b12a5f165aeee6b8aac0700651e99d4e3a41e2146f3cf55","st":[58,1000,2],"unstructured":"no","targets":["method_input:update_config#/methods/update_config/args/additionalProperties"]},
"group#6f7dfff84bd3839ab3eca07f10ecd6d3f077edd2547ff030102df501777256d0":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"application_component","ip":[70,940],"pii":[140,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"6f7dfff84bd3839ab3eca07f10ecd6d3f077edd2547ff030102df501777256d0","st":[65,770,3],"unstructured":"unresolved","targets":["method_input:update_config#/methods/update_config/args/properties/config"]},
"group#6acab2b1d5972b87bc94b8bf6707858bc8eae40b1b8bebbefea3159d16d5ec75":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":280,"context":"structural_metadata","ip":[20,980],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6acab2b1d5972b87bc94b8bf6707858bc8eae40b1b8bebbefea3159d16d5ec75","st":[65,1000,2],"unstructured":"yes","targets":["method_result:update_config#/methods/update_config/returns"]},
"group#113dd875160060533070dd5f9e306258d06bee19bd1b4eb98def1b465798f876":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"application_component","ip":[40,960],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"113dd875160060533070dd5f9e306258d06bee19bd1b4eb98def1b465798f876","st":[65,810,3],"unstructured":"yes","targets":["method_result:update_config#/methods/update_config/returns/properties/config"]},
"group#c5497e088a74ab5e3646c92b5d1a876c7d284976dcfdda980e4349107f436cc1":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_648dd804ba66bded1ca50c03_structured-v3_20","chunk_sha256":"fa50ad333dbdf7f7cb1497ceb8e30f7c13bb55fe2318258ca7334b4786a0b600","source_sha256":"ed28b68c8e56cc7d39f0c6076a5d7da3e8100fbe25abf5bb731120bd34f8817e","source_uri":"https://github.com/usnistgov/OSCAL/releases/download/v1.2.3/oscal_mapping_schema.json","version_id":"ver_648dd804ba66bded1ca50c03"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":500,"context":"structural_metadata"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"c5497e088a74ab5e3646c92b5d1a876c7d284976dcfdda980e4349107f436cc1","st":[76,870,3],"unstructured":"no","targets":["method_result:update_config#/methods/update_config/returns/properties/revision"]}
}"####,
    }
}
// End source-owned Jev field context.
