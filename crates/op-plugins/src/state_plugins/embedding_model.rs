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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"application_component","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"f3b1cede409614167b17f9fbae3e938f28c4e98f0e173c25206b3c7408d84695","unstructured":"no"} */ /// Durable configuration revision; zero means environment bootstrap.
    #[serde(default)]
    pub config_revision: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"application_component","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d5cd9f478cf69f3fb4ca923e707d7c94ab9ce313d0d4fb3537f6809a5dc87e6d","unstructured":"yes"} */ /// Embedding provider / runtime — the only provider-aware field
    /// ("voyage", "ollama", …).
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.service.embedding-model.provider@v1"))]
    pub provider: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"application_component","ip":[20,980],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4e330baff518c5c14e651acc9774f2be4e9597a158b03555f18e2daec9771878","unstructured":"yes"} */ /// Active embedding model identifier, e.g. "voyage-4", "voyage-4-lite".
    /// Swappable; resolved from config / provider, never hardcoded.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.service.embedding-model.model-id@v1"))]
    pub model_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"application_component","ip":[30,980],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"c66da1bd3e3ac28a5b97020e8c2d258ab83ef8a69b48f4ab22c5a0c20eaa7c9a","unstructured":"yes"} */ /// Provider endpoint URL.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.service.embedding-model.endpoint@v1"))]
    pub endpoint: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"application_component","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6bf6de78a8ac3b9fcaa30f32b5793520aa6f46e93c184365c8e21df72878ca83","unstructured":"no"} */ /// Shared output dimensionality of the embedding space. The voyage-4 trio
    /// all emit 1024-dim vectors into one Qdrant collection; one dim per space.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.service.embedding-model.dimensions@v1"))]
    pub dimensions: u32,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1b6540d0c5a52adabaaab2812f8ae4f8cfb4ce102f6b2bbe5652e5b390019169","unstructured":"yes"} */ /// Configuration snapshots are "unprobed". Credential presence is not
    /// evidence that the remote embedding provider is reachable.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.embedding-model.status@v1"))]
    pub status: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"application_component","ip":[20,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"c91adead640ab967862e8e44c9416777da49363bdfcbe26c78d99bf1f4f654d7","unstructured":"yes"} */ /// Models reported available by the provider (observed live where the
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
"group#f3b1cede409614167b17f9fbae3e938f28c4e98f0e173c25206b3c7408d84695":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"application_component","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"f3b1cede409614167b17f9fbae3e938f28c4e98f0e173c25206b3c7408d84695","unstructured":"no","targets":["state#/fields/config_revision"]},
"group#d5cd9f478cf69f3fb4ca923e707d7c94ab9ce313d0d4fb3537f6809a5dc87e6d":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"application_component","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d5cd9f478cf69f3fb4ca923e707d7c94ab9ce313d0d4fb3537f6809a5dc87e6d","unstructured":"yes","targets":["state#/fields/provider"]},
"group#4e330baff518c5c14e651acc9774f2be4e9597a158b03555f18e2daec9771878":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"application_component","ip":[20,980],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4e330baff518c5c14e651acc9774f2be4e9597a158b03555f18e2daec9771878","unstructured":"yes","targets":["state#/fields/model_id"]},
"group#c66da1bd3e3ac28a5b97020e8c2d258ab83ef8a69b48f4ab22c5a0c20eaa7c9a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"application_component","ip":[30,980],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"c66da1bd3e3ac28a5b97020e8c2d258ab83ef8a69b48f4ab22c5a0c20eaa7c9a","unstructured":"yes","targets":["state#/fields/endpoint"]},
"group#6bf6de78a8ac3b9fcaa30f32b5793520aa6f46e93c184365c8e21df72878ca83":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"application_component","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6bf6de78a8ac3b9fcaa30f32b5793520aa6f46e93c184365c8e21df72878ca83","unstructured":"no","targets":["state#/fields/dimensions"]},
"group#1b6540d0c5a52adabaaab2812f8ae4f8cfb4ce102f6b2bbe5652e5b390019169":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1b6540d0c5a52adabaaab2812f8ae4f8cfb4ce102f6b2bbe5652e5b390019169","unstructured":"yes","targets":["state#/fields/status"]},
"group#c91adead640ab967862e8e44c9416777da49363bdfcbe26c78d99bf1f4f654d7":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"application_component","ip":[20,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"c91adead640ab967862e8e44c9416777da49363bdfcbe26c78d99bf1f4f654d7","unstructured":"yes","targets":["state#/fields/available_models"]},
"group#68403353e8644cb1471a88f09499841e6f15d6d1a459abbb7d7579e139625443":{"direct_pii":"no","domain":"audit","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_390","chunk_sha256":"43fd0a98b017b50cd20cf5eb6ec2051b644c4af791b461714f7338120dc67649","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"evidence","source_fingerprint":"68403353e8644cb1471a88f09499841e6f15d6d1a459abbb7d7579e139625443","unstructured":"yes","targets":["state#/fields/model_digest"]},
"group#3f445f798f9919174d5336dc4b578c278bc5ae860a2ad71d4644b1a3343f54d6":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"application_component","ip":[20,980],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3f445f798f9919174d5336dc4b578c278bc5ae860a2ad71d4644b1a3343f54d6","unstructured":"unresolved","targets":["method_input:update_config#/methods/update_config/args/$defs/EmbeddingConfig/properties/provider","method_result:get_config#/methods/get_config/returns/$defs/EmbeddingConfig/properties/provider","method_result:set_model#/methods/set_model/returns/$defs/EmbeddingConfig/properties/provider","method_result:update_config#/methods/update_config/returns/$defs/EmbeddingConfig/properties/provider"]},
"group#5af7a4386637873365dd7e6b47e16c3ea62f831e9c4f990615d1187796b4226e":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"application_component","ip":[30,970],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5af7a4386637873365dd7e6b47e16c3ea62f831e9c4f990615d1187796b4226e","unstructured":"yes","targets":["method_input:update_config#/methods/update_config/args/$defs/EmbeddingConfig/properties/model_id","method_result:get_config#/methods/get_config/returns/$defs/EmbeddingConfig/properties/model_id","method_result:set_model#/methods/set_model/returns/$defs/EmbeddingConfig/properties/model_id","method_result:update_config#/methods/update_config/returns/$defs/EmbeddingConfig/properties/model_id"]},
"group#43bdd089b6a96f3cf718fd32e7517985652074f3d9af3aa67d22e3f1ba22dfab":{"direct_pii":"no","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"application_component","decisions":{"direct_pii":[960,2110],"linkable_pii":[960,2110],"secret":[800,2710]},"ip":[20,980],"pii":[60,950]},"rubric":"field-context-v5-semantic-choice","secret":"no","semantic_role":"configuration","source_fingerprint":"43bdd089b6a96f3cf718fd32e7517985652074f3d9af3aa67d22e3f1ba22dfab","unstructured":"yes","targets":["method_input:update_config#/methods/update_config/args/$defs/EmbeddingConfig/properties/endpoint","method_result:get_config#/methods/get_config/returns/$defs/EmbeddingConfig/properties/endpoint","method_result:set_model#/methods/set_model/returns/$defs/EmbeddingConfig/properties/endpoint","method_result:update_config#/methods/update_config/returns/$defs/EmbeddingConfig/properties/endpoint"]},
"group#75f2ca9b9cacdf53f4f2f4813518d9c4b9d50902a7d77c0f23a45291874a8aa8":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"application_component","ip":[0,1000],"pii":[10,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"75f2ca9b9cacdf53f4f2f4813518d9c4b9d50902a7d77c0f23a45291874a8aa8","unstructured":"no","targets":["method_input:update_config#/methods/update_config/args/$defs/EmbeddingConfig/properties/dimensions","method_result:get_config#/methods/get_config/returns/$defs/EmbeddingConfig/properties/dimensions","method_result:set_model#/methods/set_model/returns/$defs/EmbeddingConfig/properties/dimensions","method_result:update_config#/methods/update_config/returns/$defs/EmbeddingConfig/properties/dimensions"]},
"group#3312ef6dcbcfcb9c42411772a62e5fb8124040b42016489a6797b118d6356adc":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"application_component","ip":[10,990],"pii":[10,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3312ef6dcbcfcb9c42411772a62e5fb8124040b42016489a6797b118d6356adc","unstructured":"no","targets":["method_input:update_config#/methods/update_config/args/$defs/EmbeddingConfig/properties/request_dimensions","method_result:get_config#/methods/get_config/returns/$defs/EmbeddingConfig/properties/request_dimensions","method_result:set_model#/methods/set_model/returns/$defs/EmbeddingConfig/properties/request_dimensions","method_result:update_config#/methods/update_config/returns/$defs/EmbeddingConfig/properties/request_dimensions"]},
"group#88ec77bea483bd25ba1175fa4e738a547243b5645d593067b54da38990e5ce58":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"application_component","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"88ec77bea483bd25ba1175fa4e738a547243b5645d593067b54da38990e5ce58","unstructured":"no","targets":["method_input:update_config#/methods/update_config/args/$defs/EmbeddingConfig/properties/timeout_ms","method_result:get_config#/methods/get_config/returns/$defs/EmbeddingConfig/properties/timeout_ms","method_result:set_model#/methods/set_model/returns/$defs/EmbeddingConfig/properties/timeout_ms","method_result:update_config#/methods/update_config/returns/$defs/EmbeddingConfig/properties/timeout_ms"]},
"group#39004857ade6faad02611b562b6c8ac5fc4522a3420bda5ec16aba67eec5972a":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"application_component","ip":[20,980],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"39004857ade6faad02611b562b6c8ac5fc4522a3420bda5ec16aba67eec5972a","unstructured":"unresolved","targets":["method_input:embed#/methods/embed/args/properties/input_type"]},
"group#60f523e8046fde4d2590632b9249eb8662c96ec5f22c87b953360efad06f6700":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"application_component","ip":[20,980],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"60f523e8046fde4d2590632b9249eb8662c96ec5f22c87b953360efad06f6700","unstructured":"yes","targets":["method_result:embed#/methods/embed/returns/properties/model"]},
"group#3011a9ad58256197cfec9d63fa47d80846e906a25ab5d93b97ce3e708cb6f867":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3011a9ad58256197cfec9d63fa47d80846e906a25ab5d93b97ce3e708cb6f867","unstructured":"yes","targets":["method_result:list_models#/methods/list_models/returns/properties/source"]},
"group#3e13876d26439196855f96ea85be44e94d227e612dac4d9255628cd5ba06ca1b":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"application_component","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3e13876d26439196855f96ea85be44e94d227e612dac4d9255628cd5ba06ca1b","unstructured":"no","targets":["method_result:list_models#/methods/list_models/returns/properties/embedding_support_verified"]},
"group#59487339803e90780acb742abca977ffb715e73ef4a6e988c3306a6cdde7552e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_53","chunk_sha256":"1299269ea94776efcdfb12941fbc444a687e582262e03760569ec1d192d19217","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":610,"context":"compliance_audit","pii":[1160,570]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"59487339803e90780acb742abca977ffb715e73ef4a6e988c3306a6cdde7552e","unstructured":"yes","targets":["state#/fields/actor_id"]},
"group#e23d6b0923cd787b98e67a32743467433f73bdbb3e83785b8bf886082ea6e2dc":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"application_component","ip":[30,970],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e23d6b0923cd787b98e67a32743467433f73bdbb3e83785b8bf886082ea6e2dc","unstructured":"yes","targets":["state#/fields/available_models/field_type/array"]},
"group#a78442da523b08c19feb32e68b5022ed16f36e604729639344f1fab683ac29fe":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"identity_access","ip":[10,990],"pii":[140,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"a78442da523b08c19feb32e68b5022ed16f36e604729639344f1fab683ac29fe","unstructured":"yes","targets":["state#/fields/capability_id"]},
"group#d0abda51231d57aa511f1cf6dd67093aee34b82c41a94bfe502b5531d351064e":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"code_schema","ip":[120,880],"pii":[510,510]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d0abda51231d57aa511f1cf6dd67093aee34b82c41a94bfe502b5531d351064e","unstructured":"yes","targets":["method_input:embed#/methods/embed/args"]},
"group#fba686053793a540f9692813f382deb65d33479e7c3a8479ec5d5aa32859f182":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"code_schema","ip":[30,970],"pii":[40,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fba686053793a540f9692813f382deb65d33479e7c3a8479ec5d5aa32859f182","unstructured":"yes","targets":["method_input:embed#/methods/embed/args/$defs/EmbeddingInputType"]},
"group#c964dd42240dc8cb996d106063d21301626df77eab3125d61efc9f416306b0d4":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"code_schema","ip":[40,960],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c964dd42240dc8cb996d106063d21301626df77eab3125d61efc9f416306b0d4","unstructured":"no","targets":["method_input:embed#/methods/embed/args/additionalProperties"]},
"group#3989883f9bd6e833cc1150f7d22a903be6d7a97b6f2e04f91706d135a6797dc0":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"code_schema","ip":[40,960],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3989883f9bd6e833cc1150f7d22a903be6d7a97b6f2e04f91706d135a6797dc0","unstructured":"unresolved","targets":["method_input:embed#/methods/embed/args/properties/input_type/anyOf/0"]},
"group#10cd51d47471d78f7967fac685a189dc80ca97b3a65ab70835a591e67c1d69f8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"code_schema","ip":[20,980],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"10cd51d47471d78f7967fac685a189dc80ca97b3a65ab70835a591e67c1d69f8","unstructured":"no","targets":["method_input:embed#/methods/embed/args/properties/input_type/anyOf/1"]},
"group#04cd0a9b8ffbe6f7917afcda932b67e0d2d86793f5956d556294451ae1eaa498":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"arbitrary_content","ip":[130,870],"pii":[690,680]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"04cd0a9b8ffbe6f7917afcda932b67e0d2d86793f5956d556294451ae1eaa498","unstructured":"yes","targets":["method_input:embed#/methods/embed/args/properties/texts"]},
"group#44c1cf0af19700ee569bc53a66946e6d4e46ca41367dd0544774ba1cdd7800dc":{"direct_pii":"no","domain":"ai_agent","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_109","chunk_sha256":"736cf7a3fcb55526529cc068d418893c8f867b19068543a50984c110f5eb584b","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"content","source_fingerprint":"44c1cf0af19700ee569bc53a66946e6d4e46ca41367dd0544774ba1cdd7800dc","unstructured":"yes","targets":["method_input:embed#/methods/embed/args/properties/texts/items"]},
"group#24aff6c36dfc07d0e655d0852b9e98c8e0c8f7bc00eb6abb2bbba392fa8a1710":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"code_schema","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"24aff6c36dfc07d0e655d0852b9e98c8e0c8f7bc00eb6abb2bbba392fa8a1710","unstructured":"no","targets":["method_input:embed#/methods/embed/args/properties/truncate"]},
"group#8a601ad86036a074f679b7a491944e8df9e66e5624ed1a7d33484e60bc075acf":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"code_schema","ip":[70,930],"pii":[360,640]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8a601ad86036a074f679b7a491944e8df9e66e5624ed1a7d33484e60bc075acf","unstructured":"yes","targets":["method_result:embed#/methods/embed/returns"]},
"group#6d4ba09fb77f6515bac6a96441b2c4ddc365203706170bcb53920294b44e2402":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"structural_metadata","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6d4ba09fb77f6515bac6a96441b2c4ddc365203706170bcb53920294b44e2402","unstructured":"yes","targets":["method_input:update_config#/methods/update_config/args/$defs/EmbeddingProvider","method_result:embed#/methods/embed/returns/$defs/EmbeddingProvider","method_result:get_config#/methods/get_config/returns/$defs/EmbeddingProvider","method_result:list_models#/methods/list_models/returns/$defs/EmbeddingProvider","method_result:set_model#/methods/set_model/returns/$defs/EmbeddingProvider","method_result:update_config#/methods/update_config/returns/$defs/EmbeddingProvider"]},
"group#eee7bc7856954ff47366db5157c58bd8a672fe91a35f06cdb473c9fdd6122b52":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"structural_metadata","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"eee7bc7856954ff47366db5157c58bd8a672fe91a35f06cdb473c9fdd6122b52","unstructured":"no","targets":["method_result:embed#/methods/embed/returns/properties/config_revision"]},
"group#f5bf8b324bbb08229c839b4219f0266004628e3608d34a021a53f8011d175485":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"application_component","ip":[10,990],"pii":[30,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"f5bf8b324bbb08229c839b4219f0266004628e3608d34a021a53f8011d175485","unstructured":"no","targets":["method_result:embed#/methods/embed/returns/properties/dimensions"]},
"group#bf8f1b01a184941bc94a5b23aae2dcf03849171613893aeeeee1689c92f5267e":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bf8f1b01a184941bc94a5b23aae2dcf03849171613893aeeeee1689c92f5267e","unstructured":"unresolved","targets":["method_result:embed#/methods/embed/returns/properties/provider"]},
"group#c09e10b2e710172bbfab22d1cef661c8843ed3e408651ab51bf1cb189c4dce76":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"application_component","ip":[30,970],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c09e10b2e710172bbfab22d1cef661c8843ed3e408651ab51bf1cb189c4dce76","unstructured":"yes","targets":["method_result:embed#/methods/embed/returns/properties/provider_model"]},
"group#28cd5bc13ea2b2ec0a04574c9d8dee72fcdffcb7586aa2c25a0931177c1281e6":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"application_component","ip":[50,960],"pii":[140,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"28cd5bc13ea2b2ec0a04574c9d8dee72fcdffcb7586aa2c25a0931177c1281e6","unstructured":"yes","targets":["method_result:embed#/methods/embed/returns/properties/vectors"]},
"group#66ab9ecd7a6b0ef2f85e1dcbda780b9ff7b5c36f537b20082fe86d59ba1f3ca9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"structural_metadata","ip":[20,980],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"66ab9ecd7a6b0ef2f85e1dcbda780b9ff7b5c36f537b20082fe86d59ba1f3ca9","unstructured":"yes","targets":["method_result:embed#/methods/embed/returns/properties/vectors/items"]},
"group#99ef7052bf9272b614355ee1e7df418a161e787c88f009d3f2ad9890a9db728b":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"application_component","ip":[20,980],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"99ef7052bf9272b614355ee1e7df418a161e787c88f009d3f2ad9890a9db728b","unstructured":"unresolved","targets":["method_result:embed#/methods/embed/returns/properties/vectors/items/items"]},
"group#708dd5e25a062d92e244f8c531b33cd62ab3d9fd7109c90029ca43684a9ca6c1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"structural_metadata","ip":[20,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"708dd5e25a062d92e244f8c531b33cd62ab3d9fd7109c90029ca43684a9ca6c1","unstructured":"yes","targets":["method_input:get_config#/methods/get_config/args"]},
"group#41c7d5bfd6bc848eaccf86a53be8486e0f2e2ebc09ae6c91156c7ff7f9af8e94":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"code_schema","ip":[20,980],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"41c7d5bfd6bc848eaccf86a53be8486e0f2e2ebc09ae6c91156c7ff7f9af8e94","unstructured":"no","targets":["method_input:get_config#/methods/get_config/args/additionalProperties"]},
"group#e0e7fde54123268056354158cea4af74111e3e39824d5797d7afed458131b699":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"structural_metadata","ip":[40,970],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e0e7fde54123268056354158cea4af74111e3e39824d5797d7afed458131b699","unstructured":"yes","targets":["method_result:get_config#/methods/get_config/returns"]},
"group#845e62a3d87c197909bfdc35e6b414dcc2574909ddc346cb91e2f0384a841a21":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"application_component","ip":[30,970],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"845e62a3d87c197909bfdc35e6b414dcc2574909ddc346cb91e2f0384a841a21","unstructured":"no","targets":["method_input:update_config#/methods/update_config/args/$defs/EmbeddingConfig","method_result:get_config#/methods/get_config/returns/$defs/EmbeddingConfig","method_result:set_model#/methods/set_model/returns/$defs/EmbeddingConfig","method_result:update_config#/methods/update_config/returns/$defs/EmbeddingConfig"]},
"group#7c660cec31166856f47861b133dabd6b0c5d0e4aa88e904d154e2e60e0dd7e4e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"code_schema","ip":[90,920],"pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7c660cec31166856f47861b133dabd6b0c5d0e4aa88e904d154e2e60e0dd7e4e","unstructured":"no","targets":["method_input:update_config#/methods/update_config/args/$defs/EmbeddingConfig/additionalProperties","method_result:get_config#/methods/get_config/returns/$defs/EmbeddingConfig/additionalProperties","method_result:set_model#/methods/set_model/returns/$defs/EmbeddingConfig/additionalProperties","method_result:update_config#/methods/update_config/returns/$defs/EmbeddingConfig/additionalProperties"]},
"group#6f6ba44d3a84b4ae90218c949fe0a70610a1e2a081ae35dd2f4f46783eb71b39":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"application_component","ip":[50,960],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"6f6ba44d3a84b4ae90218c949fe0a70610a1e2a081ae35dd2f4f46783eb71b39","unstructured":"no","targets":["method_result:get_config#/methods/get_config/returns/properties/config"]},
"group#e39b8a721160afec806d43618640f87924e1d0239804001998973fecd45d53e6":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"structural_metadata","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e39b8a721160afec806d43618640f87924e1d0239804001998973fecd45d53e6","unstructured":"no","targets":["method_result:get_config#/methods/get_config/returns/properties/revision"]},
"group#31fcaf04d7238737515ff170d49c849ec680da167ecdd1a13f7f2f9d6f43daf4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"structural_metadata","ip":[20,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"31fcaf04d7238737515ff170d49c849ec680da167ecdd1a13f7f2f9d6f43daf4","unstructured":"no","targets":["method_input:list_models#/methods/list_models/args"]},
"group#589e30d8950a5330a0a234d02faac46f5bfa6e56f3adaebdc3a9f4e31edc7aaf":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"code_schema","ip":[20,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"589e30d8950a5330a0a234d02faac46f5bfa6e56f3adaebdc3a9f4e31edc7aaf","unstructured":"no","targets":["method_input:list_models#/methods/list_models/args/additionalProperties"]},
"group#607790d165052fec8a54de64bef053c5f1a0a89c086de8721edf707b41acccde":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"code_schema","ip":[50,950],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"607790d165052fec8a54de64bef053c5f1a0a89c086de8721edf707b41acccde","unstructured":"unresolved","targets":["method_result:list_models#/methods/list_models/returns"]},
"group#750182ad51e63f3ba128c2eea24b872bb7f2990fe06ea715ebf52196271a2479":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"structural_metadata","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"750182ad51e63f3ba128c2eea24b872bb7f2990fe06ea715ebf52196271a2479","unstructured":"no","targets":["method_result:list_models#/methods/list_models/returns/properties/config_revision"]},
"group#e12c14007a930d6b01a77702120945853069066b2b798525e0fb4a2c8217368d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"application_component","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e12c14007a930d6b01a77702120945853069066b2b798525e0fb4a2c8217368d","unstructured":"no","targets":["method_result:list_models#/methods/list_models/returns/properties/enumerated"]},
"group#ea6013c1e2b606565899db298a6d0235ad36ce870a617ac73f76e273aefe8753":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"application_component","ip":[20,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ea6013c1e2b606565899db298a6d0235ad36ce870a617ac73f76e273aefe8753","unstructured":"yes","targets":["method_result:list_models#/methods/list_models/returns/properties/models"]},
"group#730c135dd450d326dfd2cf95d1e3f662edbe07c2f9660dc049335f4f2f4593e6":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"structural_metadata","ip":[20,980],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"730c135dd450d326dfd2cf95d1e3f662edbe07c2f9660dc049335f4f2f4593e6","unstructured":"yes","targets":["method_result:list_models#/methods/list_models/returns/properties/models/items"]},
"group#b33959a6e52e1efb7089c0c2a803a4b9a33057c892cf3f80e678a8d114ea4591":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"application_component","ip":[20,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b33959a6e52e1efb7089c0c2a803a4b9a33057c892cf3f80e678a8d114ea4591","unstructured":"unresolved","targets":["method_result:list_models#/methods/list_models/returns/properties/provider"]},
"group#05b2bf2d4e11a086043bafda35b2bc85c4c906c764b7320fbf811d12d7dcf2a6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"code_schema","ip":[40,970],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"05b2bf2d4e11a086043bafda35b2bc85c4c906c764b7320fbf811d12d7dcf2a6","unstructured":"unresolved","targets":["method_input:set_model#/methods/set_model/args"]},
"group#57e7360411bc7fd7c8062bf9f749f0437be242988c2ecd40a1f93a9f252025af":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"code_schema","ip":[30,980],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"57e7360411bc7fd7c8062bf9f749f0437be242988c2ecd40a1f93a9f252025af","unstructured":"no","targets":["method_input:set_model#/methods/set_model/args/additionalProperties"]},
"group#a88aca2ccee7bf2d456f2a99db0c9a6af557ff6925bfe3dd83160248939b5470":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"application_component","ip":[20,980],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a88aca2ccee7bf2d456f2a99db0c9a6af557ff6925bfe3dd83160248939b5470","unstructured":"yes","targets":["method_input:set_model#/methods/set_model/args/properties/model_id"]},
"group#21518be6712ad36cbade5f6a068093fa09ed01cf594c7daa678d6ee6f7ca19ba":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"structural_metadata","ip":[30,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"21518be6712ad36cbade5f6a068093fa09ed01cf594c7daa678d6ee6f7ca19ba","unstructured":"yes","targets":["method_result:set_model#/methods/set_model/returns"]},
"group#9383005a8469bc9ba53e9bfaffb7dc28ece76c80b5800aff4b77ee77925eee8c":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"application_component","ip":[80,930],"pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"9383005a8469bc9ba53e9bfaffb7dc28ece76c80b5800aff4b77ee77925eee8c","unstructured":"unresolved","targets":["method_result:set_model#/methods/set_model/returns/properties/config"]},
"group#4407b26d4fcb5251d15e1992ef1d4a3eb4b8ab89627d8b43fff8034b216aa136":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"structural_metadata","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4407b26d4fcb5251d15e1992ef1d4a3eb4b8ab89627d8b43fff8034b216aa136","unstructured":"no","targets":["method_result:set_model#/methods/set_model/returns/properties/revision"]},
"group#d9d4b97f33f6efb0d7dc5e468850a987fb3614461549b64013380aa2757b708a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":230,"context":"structural_metadata","ip":[50,960],"pii":[130,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d9d4b97f33f6efb0d7dc5e468850a987fb3614461549b64013380aa2757b708a","unstructured":"unresolved","targets":["method_input:update_config#/methods/update_config/args"]},
"group#10666ecc3c0ec7a1b426696dad1998148eabcc2debaf212fd6768e07cde3d214":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"code_schema","ip":[20,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"10666ecc3c0ec7a1b426696dad1998148eabcc2debaf212fd6768e07cde3d214","unstructured":"no","targets":["method_input:update_config#/methods/update_config/args/additionalProperties"]},
"group#417ca4f897a774faa8abf992ec27accd7a2e82d999c352272042cb99bb7f3bfd":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"application_component","ip":[70,940],"pii":[140,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"417ca4f897a774faa8abf992ec27accd7a2e82d999c352272042cb99bb7f3bfd","unstructured":"unresolved","targets":["method_input:update_config#/methods/update_config/args/properties/config"]},
"group#8fd96e47cf08c417aca576bb7c85e151f008604e28dd261de843337922bc067e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":280,"context":"structural_metadata","ip":[20,980],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8fd96e47cf08c417aca576bb7c85e151f008604e28dd261de843337922bc067e","unstructured":"yes","targets":["method_result:update_config#/methods/update_config/returns"]},
"group#f7574b28631d9daf111bb025bdc22365bfe6801cc26f220786d185c35d8e7bc4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"application_component","ip":[40,960],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"f7574b28631d9daf111bb025bdc22365bfe6801cc26f220786d185c35d8e7bc4","unstructured":"yes","targets":["method_result:update_config#/methods/update_config/returns/properties/config"]},
"group#13a7cd1cca48f6fa6d19cfe3c0ec844c4841f2463e172efcf1c8b6d94c88a401":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_648dd804ba66bded1ca50c03_structured-v3_20","chunk_sha256":"fa50ad333dbdf7f7cb1497ceb8e30f7c13bb55fe2318258ca7334b4786a0b600","source_sha256":"ed28b68c8e56cc7d39f0c6076a5d7da3e8100fbe25abf5bb731120bd34f8817e","source_uri":"https://github.com/usnistgov/OSCAL/releases/download/v1.2.3/oscal_mapping_schema.json","version_id":"ver_648dd804ba66bded1ca50c03"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":500,"context":"structural_metadata"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"13a7cd1cca48f6fa6d19cfe3c0ec844c4841f2463e172efcf1c8b6d94c88a401","unstructured":"no","targets":["method_result:update_config#/methods/update_config/returns/properties/revision"]}
}"####,
    }
}
// End source-owned Jev field context.
