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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"99cea0e78d0fccc63962682fa92d5bab231b07a8dfec33e3b8a4ffcb6ea5d7b9","unstructured":"no"} */ /// Durable configuration revision; zero means environment bootstrap.
    #[serde(default)]
    pub config_revision: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1c3ce1a3f6ae48e90e1dec5112a0116dec8f0c46432c749658398f86a90889e7","unstructured":"yes"} */ /// Embedding provider / runtime — the only provider-aware field
    /// ("voyage", "ollama", …).
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.service.embedding-model.provider@v1"))]
    pub provider: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3f8da9a7957e0402ac8ffac7220dc41b93d5a3e98d6a54bee848fc67b7010b11","unstructured":"yes"} */ /// Active embedding model identifier, e.g. "voyage-4", "voyage-4-lite".
    /// Swappable; resolved from config / provider, never hardcoded.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.service.embedding-model.model-id@v1"))]
    pub model_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"32cf45fc9cb06d81a3af0e10de8ae1d976eb4c0fd8c3ab69577399b321125db7","unstructured":"yes"} */ /// Provider endpoint URL.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.service.embedding-model.endpoint@v1"))]
    pub endpoint: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"df67b105dfabe3b8c9bf3d8b69653d0b4a3d568c9d0711695e2734be3548a962","unstructured":"no"} */ /// Shared output dimensionality of the embedding space. The voyage-4 trio
    /// all emit 1024-dim vectors into one Qdrant collection; one dim per space.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.service.embedding-model.dimensions@v1"))]
    pub dimensions: u32,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8b75ea0118af75ad3dd44d793dde6b2862e6d1db005859a18bbba62a8e3ee372","unstructured":"yes"} */ /// Configuration snapshots are "unprobed". Credential presence is not
    /// evidence that the remote embedding provider is reachable.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.embedding-model.status@v1"))]
    pub status: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"8c0ba3037b43d55b5d3001ad5c2a30e19d5e4fd49ae163c942e309ce9ab6586b","unstructured":"yes"} */ /// Models reported available by the provider (observed live where the
    /// provider supports enumeration; empty for cloud providers that don't).
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.embedding-model.available-models@v1"))]
    pub available_models: Vec<String>,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"audit","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_390","chunk_sha256":"43fd0a98b017b50cd20cf5eb6ec2051b644c4af791b461714f7338120dc67649","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"evidence","source_fingerprint":"68403353e8644cb1471a88f09499841e6f15d6d1a459abbb7d7579e139625443","unstructured":"yes"} */ /// Content digest of the active model as reported by the provider (observed).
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
"group#99cea0e78d0fccc63962682fa92d5bab231b07a8dfec33e3b8a4ffcb6ea5d7b9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"99cea0e78d0fccc63962682fa92d5bab231b07a8dfec33e3b8a4ffcb6ea5d7b9","unstructured":"no","targets":["state#/fields/config_revision"]},
"group#1c3ce1a3f6ae48e90e1dec5112a0116dec8f0c46432c749658398f86a90889e7":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1c3ce1a3f6ae48e90e1dec5112a0116dec8f0c46432c749658398f86a90889e7","unstructured":"yes","targets":["state#/fields/provider"]},
"group#3f8da9a7957e0402ac8ffac7220dc41b93d5a3e98d6a54bee848fc67b7010b11":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3f8da9a7957e0402ac8ffac7220dc41b93d5a3e98d6a54bee848fc67b7010b11","unstructured":"yes","targets":["state#/fields/model_id"]},
"group#32cf45fc9cb06d81a3af0e10de8ae1d976eb4c0fd8c3ab69577399b321125db7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"32cf45fc9cb06d81a3af0e10de8ae1d976eb4c0fd8c3ab69577399b321125db7","unstructured":"yes","targets":["state#/fields/endpoint"]},
"group#df67b105dfabe3b8c9bf3d8b69653d0b4a3d568c9d0711695e2734be3548a962":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"df67b105dfabe3b8c9bf3d8b69653d0b4a3d568c9d0711695e2734be3548a962","unstructured":"no","targets":["state#/fields/dimensions"]},
"group#8b75ea0118af75ad3dd44d793dde6b2862e6d1db005859a18bbba62a8e3ee372":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8b75ea0118af75ad3dd44d793dde6b2862e6d1db005859a18bbba62a8e3ee372","unstructured":"yes","targets":["state#/fields/status"]},
"group#8c0ba3037b43d55b5d3001ad5c2a30e19d5e4fd49ae163c942e309ce9ab6586b":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"8c0ba3037b43d55b5d3001ad5c2a30e19d5e4fd49ae163c942e309ce9ab6586b","unstructured":"yes","targets":["state#/fields/available_models"]},
"group#68403353e8644cb1471a88f09499841e6f15d6d1a459abbb7d7579e139625443":{"direct_pii":"no","domain":"audit","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_390","chunk_sha256":"43fd0a98b017b50cd20cf5eb6ec2051b644c4af791b461714f7338120dc67649","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"evidence","source_fingerprint":"68403353e8644cb1471a88f09499841e6f15d6d1a459abbb7d7579e139625443","unstructured":"yes","targets":["state#/fields/model_digest"]},
"group#206a1ad486fa008f25c327d9720d002121c6522b0b0de187f2f620eddcc69584":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"206a1ad486fa008f25c327d9720d002121c6522b0b0de187f2f620eddcc69584","unstructured":"unresolved","targets":["method_input:update_config#/methods/update_config/args/$defs/EmbeddingConfig/properties/provider","method_result:get_config#/methods/get_config/returns/$defs/EmbeddingConfig/properties/provider","method_result:set_model#/methods/set_model/returns/$defs/EmbeddingConfig/properties/provider","method_result:update_config#/methods/update_config/returns/$defs/EmbeddingConfig/properties/provider"]},
"group#e67f7dca2efe6ddecb791f7edfae1a62d30a90429413f3c5c6627fd26dbed014":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e67f7dca2efe6ddecb791f7edfae1a62d30a90429413f3c5c6627fd26dbed014","unstructured":"yes","targets":["method_input:update_config#/methods/update_config/args/$defs/EmbeddingConfig/properties/model_id","method_result:get_config#/methods/get_config/returns/$defs/EmbeddingConfig/properties/model_id","method_result:set_model#/methods/set_model/returns/$defs/EmbeddingConfig/properties/model_id","method_result:update_config#/methods/update_config/returns/$defs/EmbeddingConfig/properties/model_id"]},
"group#c16e2c20f31bf80afca6870fb0bc5587a139c25f9b795e912429f615184ff6da":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"c16e2c20f31bf80afca6870fb0bc5587a139c25f9b795e912429f615184ff6da","unstructured":"yes","targets":["method_input:update_config#/methods/update_config/args/$defs/EmbeddingConfig/properties/endpoint","method_result:get_config#/methods/get_config/returns/$defs/EmbeddingConfig/properties/endpoint","method_result:set_model#/methods/set_model/returns/$defs/EmbeddingConfig/properties/endpoint","method_result:update_config#/methods/update_config/returns/$defs/EmbeddingConfig/properties/endpoint"]},
"group#dc490b4a18b9c14f69b755343c1a1df5447f432647f5f073c30f5e0475aab68f":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dc490b4a18b9c14f69b755343c1a1df5447f432647f5f073c30f5e0475aab68f","unstructured":"no","targets":["method_input:update_config#/methods/update_config/args/$defs/EmbeddingConfig/properties/dimensions","method_result:get_config#/methods/get_config/returns/$defs/EmbeddingConfig/properties/dimensions","method_result:set_model#/methods/set_model/returns/$defs/EmbeddingConfig/properties/dimensions","method_result:update_config#/methods/update_config/returns/$defs/EmbeddingConfig/properties/dimensions"]},
"group#a3ba670ec03dff9074d3c397407e298be7ce046d8d36b3247ae7b98dd2777438":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a3ba670ec03dff9074d3c397407e298be7ce046d8d36b3247ae7b98dd2777438","unstructured":"no","targets":["method_input:update_config#/methods/update_config/args/$defs/EmbeddingConfig/properties/request_dimensions","method_result:get_config#/methods/get_config/returns/$defs/EmbeddingConfig/properties/request_dimensions","method_result:set_model#/methods/set_model/returns/$defs/EmbeddingConfig/properties/request_dimensions","method_result:update_config#/methods/update_config/returns/$defs/EmbeddingConfig/properties/request_dimensions"]},
"group#be7ae1a601feb34ad42805a5d552efeb1a0e4b2d3aa0fcfeb50d03ea4d66d00e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"be7ae1a601feb34ad42805a5d552efeb1a0e4b2d3aa0fcfeb50d03ea4d66d00e","unstructured":"no","targets":["method_input:update_config#/methods/update_config/args/$defs/EmbeddingConfig/properties/timeout_ms","method_result:get_config#/methods/get_config/returns/$defs/EmbeddingConfig/properties/timeout_ms","method_result:set_model#/methods/set_model/returns/$defs/EmbeddingConfig/properties/timeout_ms","method_result:update_config#/methods/update_config/returns/$defs/EmbeddingConfig/properties/timeout_ms"]},
"group#bf76cab8659764b17fdb99db0914a0c585914161bc8c19d426e56f7af67e8270":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bf76cab8659764b17fdb99db0914a0c585914161bc8c19d426e56f7af67e8270","unstructured":"unresolved","targets":["method_input:embed#/methods/embed/args/properties/input_type"]},
"group#c8f967bcecfd1fd6fa00a3eedfe71af4972fda405cf682ec44bc2ce18d07477d":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c8f967bcecfd1fd6fa00a3eedfe71af4972fda405cf682ec44bc2ce18d07477d","unstructured":"yes","targets":["method_result:embed#/methods/embed/returns/properties/model"]},
"group#c4a540579c59b721ebe2b148fedafb825dffd16a1605ebd18ba4af5a88fd825a":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c4a540579c59b721ebe2b148fedafb825dffd16a1605ebd18ba4af5a88fd825a","unstructured":"yes","targets":["method_result:list_models#/methods/list_models/returns/properties/source"]},
"group#f09ec25cd832756c49efe5a17d90524150f680db54d902f028926203345a3b22":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f09ec25cd832756c49efe5a17d90524150f680db54d902f028926203345a3b22","unstructured":"no","targets":["method_result:list_models#/methods/list_models/returns/properties/embedding_support_verified"]},
"group#80816c7d5e2c1458b5d1c377f247ea6aea4863cbdec8db96a7ab7d1ce53de518":{"direct_pii":"unresolved","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_53","chunk_sha256":"1299269ea94776efcdfb12941fbc444a687e582262e03760569ec1d192d19217","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"80816c7d5e2c1458b5d1c377f247ea6aea4863cbdec8db96a7ab7d1ce53de518","unstructured":"yes","targets":["state#/fields/actor_id"]},
"group#53edfade4784215160adce4fe3df21f01f55c114c849ebc2dee6325984abf4f1":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"53edfade4784215160adce4fe3df21f01f55c114c849ebc2dee6325984abf4f1","unstructured":"yes","targets":["state#/fields/available_models/field_type/array"]},
"group#0a6aec56647454cdb619e13cf8c214487c95756356b970e027e9adc86d0ebbc1":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"0a6aec56647454cdb619e13cf8c214487c95756356b970e027e9adc86d0ebbc1","unstructured":"yes","targets":["state#/fields/capability_id"]},
"group#1a0ccd52ee2604b0f8fbf65714df044c5b6831fc77087290ca8da18d963eb204":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1a0ccd52ee2604b0f8fbf65714df044c5b6831fc77087290ca8da18d963eb204","unstructured":"yes","targets":["method_input:embed#/methods/embed/args"]},
"group#238aae2b423f131edcbc07af42d15cfde0d2641a4eab990ae5e08c39c7ae76a6":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"238aae2b423f131edcbc07af42d15cfde0d2641a4eab990ae5e08c39c7ae76a6","unstructured":"yes","targets":["method_input:embed#/methods/embed/args/$defs/EmbeddingInputType"]},
"group#956bbb094ee889071109040574a1f00125833ba89f94fcee705932ad44359149":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"956bbb094ee889071109040574a1f00125833ba89f94fcee705932ad44359149","unstructured":"no","targets":["method_input:embed#/methods/embed/args/additionalProperties"]},
"group#267ee43c722f9174b0615d7d56f30e8e00341f55c2942cbb4194b56cb2d4fd32":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"267ee43c722f9174b0615d7d56f30e8e00341f55c2942cbb4194b56cb2d4fd32","unstructured":"unresolved","targets":["method_input:embed#/methods/embed/args/properties/input_type/anyOf/0"]},
"group#a41f1445228a04abee1dae04652f97d0043c5ee128d171f146747c0c2cdbb365":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a41f1445228a04abee1dae04652f97d0043c5ee128d171f146747c0c2cdbb365","unstructured":"no","targets":["method_input:embed#/methods/embed/args/properties/input_type/anyOf/1"]},
"group#f29d3fb2af607b8e641e03e9f6e9834edb4bfdf174ee3a9f6d9f24c8762ccaf8":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"f29d3fb2af607b8e641e03e9f6e9834edb4bfdf174ee3a9f6d9f24c8762ccaf8","unstructured":"yes","targets":["method_input:embed#/methods/embed/args/properties/texts"]},
"group#44c1cf0af19700ee569bc53a66946e6d4e46ca41367dd0544774ba1cdd7800dc":{"direct_pii":"no","domain":"ai_agent","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_109","chunk_sha256":"736cf7a3fcb55526529cc068d418893c8f867b19068543a50984c110f5eb584b","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"content","source_fingerprint":"44c1cf0af19700ee569bc53a66946e6d4e46ca41367dd0544774ba1cdd7800dc","unstructured":"yes","targets":["method_input:embed#/methods/embed/args/properties/texts/items"]},
"group#b458cae81b6b695e28e6226789adfc6bf4bd0c3a005a9373db409d528dd20c63":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"b458cae81b6b695e28e6226789adfc6bf4bd0c3a005a9373db409d528dd20c63","unstructured":"no","targets":["method_input:embed#/methods/embed/args/properties/truncate"]},
"group#8dc3942832426b85c2da664bc95e149243b07232ccd10f54a37ab1cf43b34009":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8dc3942832426b85c2da664bc95e149243b07232ccd10f54a37ab1cf43b34009","unstructured":"yes","targets":["method_result:embed#/methods/embed/returns"]},
"group#7282b4664babdb1e1a2dbabe589732583f07573c4e43725b565c563c1516fe4e":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7282b4664babdb1e1a2dbabe589732583f07573c4e43725b565c563c1516fe4e","unstructured":"yes","targets":["method_input:update_config#/methods/update_config/args/$defs/EmbeddingProvider","method_result:embed#/methods/embed/returns/$defs/EmbeddingProvider","method_result:get_config#/methods/get_config/returns/$defs/EmbeddingProvider","method_result:list_models#/methods/list_models/returns/$defs/EmbeddingProvider","method_result:set_model#/methods/set_model/returns/$defs/EmbeddingProvider","method_result:update_config#/methods/update_config/returns/$defs/EmbeddingProvider"]},
"group#69223ba40f4a432003aea92fc3f3d9eb3a6b5e7ab163b8da6896195340e9758f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"69223ba40f4a432003aea92fc3f3d9eb3a6b5e7ab163b8da6896195340e9758f","unstructured":"no","targets":["method_result:embed#/methods/embed/returns/properties/config_revision"]},
"group#5c862a6c9e3e22528d35d813da4976e2ba8b5aab21ab4b717a33168dc5f8df17":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"5c862a6c9e3e22528d35d813da4976e2ba8b5aab21ab4b717a33168dc5f8df17","unstructured":"no","targets":["method_result:embed#/methods/embed/returns/properties/dimensions"]},
"group#3c3204b61e9145f88c32490b4fd86b043a474b45321fc5d4c04bf85157d1ece0":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3c3204b61e9145f88c32490b4fd86b043a474b45321fc5d4c04bf85157d1ece0","unstructured":"unresolved","targets":["method_result:embed#/methods/embed/returns/properties/provider"]},
"group#be73d0c37b6f0b0654457b9fddcbe07f167b4efd36547bc4c30255b82512e44f":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"be73d0c37b6f0b0654457b9fddcbe07f167b4efd36547bc4c30255b82512e44f","unstructured":"yes","targets":["method_result:embed#/methods/embed/returns/properties/provider_model"]},
"group#e22278be7845d97127196bf077b47c80aa2a81dc310b8c9e8a112714c88cdded":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e22278be7845d97127196bf077b47c80aa2a81dc310b8c9e8a112714c88cdded","unstructured":"yes","targets":["method_result:embed#/methods/embed/returns/properties/vectors"]},
"group#e9b197858dd2682610c0884083fd4f81750f1982286d99fe287a2c80076769a4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e9b197858dd2682610c0884083fd4f81750f1982286d99fe287a2c80076769a4","unstructured":"yes","targets":["method_result:embed#/methods/embed/returns/properties/vectors/items"]},
"group#edde51409a8e3787daa398468ce361fccbdd89dfd25dfecc785b31d4ec3f2ca8":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"edde51409a8e3787daa398468ce361fccbdd89dfd25dfecc785b31d4ec3f2ca8","unstructured":"unresolved","targets":["method_result:embed#/methods/embed/returns/properties/vectors/items/items"]},
"group#a7ab83b339553c5bb31b754b194cad9a926011962dedb4974fa1586c9314e850":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a7ab83b339553c5bb31b754b194cad9a926011962dedb4974fa1586c9314e850","unstructured":"yes","targets":["method_input:get_config#/methods/get_config/args"]},
"group#6c9f15558f8a36c887711d251f56cf6d0dc18cc299476ea3c3cd4178758a075b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6c9f15558f8a36c887711d251f56cf6d0dc18cc299476ea3c3cd4178758a075b","unstructured":"no","targets":["method_input:get_config#/methods/get_config/args/additionalProperties"]},
"group#621bb0c4537acba89734c2ac55dcff41604746fd69f9ece5a096d7a58b8eea3f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"621bb0c4537acba89734c2ac55dcff41604746fd69f9ece5a096d7a58b8eea3f","unstructured":"yes","targets":["method_result:get_config#/methods/get_config/returns"]},
"group#ad0a5349edc45baa83276139af5c1639012c64a35d7d31420a3905c95599c4df":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"ad0a5349edc45baa83276139af5c1639012c64a35d7d31420a3905c95599c4df","unstructured":"no","targets":["method_input:update_config#/methods/update_config/args/$defs/EmbeddingConfig","method_result:get_config#/methods/get_config/returns/$defs/EmbeddingConfig","method_result:set_model#/methods/set_model/returns/$defs/EmbeddingConfig","method_result:update_config#/methods/update_config/returns/$defs/EmbeddingConfig"]},
"group#81b47ca1d21eba11bd0ea53bb457ae1d46a99574cdce52d504cdd51540e26d95":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"81b47ca1d21eba11bd0ea53bb457ae1d46a99574cdce52d504cdd51540e26d95","unstructured":"no","targets":["method_input:update_config#/methods/update_config/args/$defs/EmbeddingConfig/additionalProperties","method_result:get_config#/methods/get_config/returns/$defs/EmbeddingConfig/additionalProperties","method_result:set_model#/methods/set_model/returns/$defs/EmbeddingConfig/additionalProperties","method_result:update_config#/methods/update_config/returns/$defs/EmbeddingConfig/additionalProperties"]},
"group#771a871ee2e277f92dc65b8adac64dc192ce778d4dcdb6abcae23b4b2009376f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"771a871ee2e277f92dc65b8adac64dc192ce778d4dcdb6abcae23b4b2009376f","unstructured":"no","targets":["method_result:get_config#/methods/get_config/returns/properties/config"]},
"group#cfec8d80474543a4b4054c9bbd1a93e61f3bfb4b55e0ba98d45755502e27105b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cfec8d80474543a4b4054c9bbd1a93e61f3bfb4b55e0ba98d45755502e27105b","unstructured":"no","targets":["method_result:get_config#/methods/get_config/returns/properties/revision"]},
"group#4512160d44342e392b5c686bc0c18b849b611e738c04255bdb2a7418f93d1741":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4512160d44342e392b5c686bc0c18b849b611e738c04255bdb2a7418f93d1741","unstructured":"no","targets":["method_input:list_models#/methods/list_models/args"]},
"group#1873840590d76d2a48445b162ede289b67071bc75b3e5b99f47ddb9061ea3972":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1873840590d76d2a48445b162ede289b67071bc75b3e5b99f47ddb9061ea3972","unstructured":"no","targets":["method_input:list_models#/methods/list_models/args/additionalProperties"]},
"group#3e83d1b968f2ff03a2c67311093c6d2487427077829efa485a0baadf5963262c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3e83d1b968f2ff03a2c67311093c6d2487427077829efa485a0baadf5963262c","unstructured":"unresolved","targets":["method_result:list_models#/methods/list_models/returns"]},
"group#a0ada7af5e1ed52869642b6b21021ac30e80bd385a7e9bef5ac880c366fd2153":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"a0ada7af5e1ed52869642b6b21021ac30e80bd385a7e9bef5ac880c366fd2153","unstructured":"no","targets":["method_result:list_models#/methods/list_models/returns/properties/config_revision"]},
"group#154d374fe8767b83ba4ef9787140ae2f95658ae522b2067bdf16b28602e5a334":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"154d374fe8767b83ba4ef9787140ae2f95658ae522b2067bdf16b28602e5a334","unstructured":"no","targets":["method_result:list_models#/methods/list_models/returns/properties/enumerated"]},
"group#30ff7a2daac55e4c78c1fde54a342b3c75638e4aa490595cf4bea436fea09f60":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"30ff7a2daac55e4c78c1fde54a342b3c75638e4aa490595cf4bea436fea09f60","unstructured":"yes","targets":["method_result:list_models#/methods/list_models/returns/properties/models"]},
"group#9f05bf9e1bb5e9b438a6f5b045e06183e97a23134d91e22f882c3a5c72ab5166":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9f05bf9e1bb5e9b438a6f5b045e06183e97a23134d91e22f882c3a5c72ab5166","unstructured":"yes","targets":["method_result:list_models#/methods/list_models/returns/properties/models/items"]},
"group#68033b349f62bd4c20f40b0c297606db404e839f7e903a2325a71f3061b489ba":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"68033b349f62bd4c20f40b0c297606db404e839f7e903a2325a71f3061b489ba","unstructured":"unresolved","targets":["method_result:list_models#/methods/list_models/returns/properties/provider"]},
"group#419a95301b162517a53d7c5e7fa71115d61c4839d5125ee0b3f0c3a58d6a0258":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"419a95301b162517a53d7c5e7fa71115d61c4839d5125ee0b3f0c3a58d6a0258","unstructured":"unresolved","targets":["method_input:set_model#/methods/set_model/args"]},
"group#c32d7c17611e6fdf3d1f285a7a5144a1c1bbbeb7e20415b506759bd4dbebc7ca":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c32d7c17611e6fdf3d1f285a7a5144a1c1bbbeb7e20415b506759bd4dbebc7ca","unstructured":"no","targets":["method_input:set_model#/methods/set_model/args/additionalProperties"]},
"group#416f96750717c92a441cb603da4513a13fd3b9a021255490bc1464355218e513":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"416f96750717c92a441cb603da4513a13fd3b9a021255490bc1464355218e513","unstructured":"yes","targets":["method_input:set_model#/methods/set_model/args/properties/model_id"]},
"group#ca88fe3e71c02102f3df4a55de4ad1808b7650e7cd253d1b47b2ea848ed4e01a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ca88fe3e71c02102f3df4a55de4ad1808b7650e7cd253d1b47b2ea848ed4e01a","unstructured":"yes","targets":["method_result:set_model#/methods/set_model/returns"]},
"group#3ebb701530ba458a34998955bc967cebe4e24649433cb0bdfffd08be72a64299":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"3ebb701530ba458a34998955bc967cebe4e24649433cb0bdfffd08be72a64299","unstructured":"unresolved","targets":["method_result:set_model#/methods/set_model/returns/properties/config"]},
"group#c59edd142e10074b77fec62d5db62f651e820d259c94dcd38f3dd873a27f9fc8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c59edd142e10074b77fec62d5db62f651e820d259c94dcd38f3dd873a27f9fc8","unstructured":"no","targets":["method_result:set_model#/methods/set_model/returns/properties/revision"]},
"group#4652a5874cf473fd3aaf6ae346ef82112efa28bbcbd480848e0917cea18cbfa3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4652a5874cf473fd3aaf6ae346ef82112efa28bbcbd480848e0917cea18cbfa3","unstructured":"unresolved","targets":["method_input:update_config#/methods/update_config/args"]},
"group#9ea4fc6d6d7784cd749505e3983925be87236efdd2ba42a8c0e737eb39c87209":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9ea4fc6d6d7784cd749505e3983925be87236efdd2ba42a8c0e737eb39c87209","unstructured":"no","targets":["method_input:update_config#/methods/update_config/args/additionalProperties"]},
"group#21e8c2a94e223667f10b46b878b7bd8b4cd15cc95df56ab7d7e95e211e982e61":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"21e8c2a94e223667f10b46b878b7bd8b4cd15cc95df56ab7d7e95e211e982e61","unstructured":"unresolved","targets":["method_input:update_config#/methods/update_config/args/properties/config"]},
"group#7e30cca16fab169be42597e8a76ffa67beb345339aa3f163dc58fe5a058343ac":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7e30cca16fab169be42597e8a76ffa67beb345339aa3f163dc58fe5a058343ac","unstructured":"yes","targets":["method_result:update_config#/methods/update_config/returns"]},
"group#392b4230cc8bcfa0da6d4e7709258cea6be834d444535c8efd4f8c868f6d7f91":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"392b4230cc8bcfa0da6d4e7709258cea6be834d444535c8efd4f8c868f6d7f91","unstructured":"yes","targets":["method_result:update_config#/methods/update_config/returns/properties/config"]},
"group#19c8d58d3dcbc3fc03261af4c2e4ae1cfae36bf7f03c9aabfc42ef0aad2551b4":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_648dd804ba66bded1ca50c03_structured-v3_20","chunk_sha256":"fa50ad333dbdf7f7cb1497ceb8e30f7c13bb55fe2318258ca7334b4786a0b600","source_sha256":"ed28b68c8e56cc7d39f0c6076a5d7da3e8100fbe25abf5bb731120bd34f8817e","source_uri":"https://github.com/usnistgov/OSCAL/releases/download/v1.2.3/oscal_mapping_schema.json","version_id":"ver_648dd804ba66bded1ca50c03"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"19c8d58d3dcbc3fc03261af4c2e4ae1cfae36bf7f03c9aabfc42ef0aad2551b4","unstructured":"no","targets":["method_result:update_config#/methods/update_config/returns/properties/revision"]}
}"####,
    }
}
// End source-owned Jev field context.
