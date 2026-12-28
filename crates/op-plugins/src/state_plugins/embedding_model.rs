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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"application_component","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"51246d78f18bdd576adf8c4c9936d171e0d1ec4d5616a6f2f8acd306d46af116","st":[76,840,3],"unstructured":"no","semantic_type_hint":"version"} */ /// Durable configuration revision; zero means environment bootstrap.
    #[serde(default)]
    pub config_revision: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"application_component","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c786ad433ed1005ee51c25c9b2fb6f0395eeb13a4554d1592228ec64f4405939","st":[57,410,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// Embedding provider / runtime — the only provider-aware field
    /// ("voyage", "ollama", …).
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.service.embedding-model.provider@v1"))]
    pub provider: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"application_component","ip":[20,980],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"09edaf95573a3e9b53ac9afe578e57176c43e0c77972140efb963dcc2c574bee","st":[57,910,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// Active embedding model identifier, e.g. "voyage-4", "voyage-4-lite".
    /// Swappable; resolved from config / provider, never hardcoded.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.service.embedding-model.model-id@v1"))]
    pub model_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"application_component","ip":[30,980],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"73b1858999727766bb802509e1bf3a49746248ec6853ed00163bb194c7cedc5a","st":[71,1000,3],"unstructured":"yes","semantic_type_hint":"uri"} */ /// Provider endpoint URL.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.service.embedding-model.endpoint@v1"))]
    pub endpoint: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"application_component","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"df6bb728c4ad1b1bf8f50fac076e6f8e61c299704ea1a5ab8096df4382e7e500","st":[8,520,3],"unstructured":"no","semantic_type_hint":"unknown"} */ /// Shared output dimensionality of the embedding space. The voyage-4 trio
    /// all emit 1024-dim vectors into one Qdrant collection; one dim per space.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.service.embedding-model.dimensions@v1"))]
    pub dimensions: u32,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"03edde5519f3789b5ebbb17616136e425345b3ca37a8ab62fc5b06000eb10d71","st":[64,960,1],"unstructured":"yes","semantic_type_hint":"status"} */ /// Configuration snapshots are "unprobed". Credential presence is not
    /// evidence that the remote embedding provider is reachable.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.embedding-model.status@v1"))]
    pub status: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"application_component","ip":[20,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"6f5f860f9acd465fe3a79594efc240ec5b2dfeb8db465a19982a14962314ed97","st":[3,950,3],"unstructured":"yes","semantic_type_hint":"collection"} */ /// Models reported available by the provider (observed live where the
    /// provider supports enumeration; empty for cloud providers that don't).
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.embedding-model.available-models@v1"))]
    pub available_models: Vec<String>,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"audit","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_390","chunk_sha256":"43fd0a98b017b50cd20cf5eb6ec2051b644c4af791b461714f7338120dc67649","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"evidence","source_fingerprint":"14bc142876f03546443c164a5c91caa68decd68084ec0c5f205096869e9142c6","st":[26,1000,3],"unstructured":"yes","semantic_type_hint":"hash_digest"} */ /// Content digest of the active model as reported by the provider (observed).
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
"group#51246d78f18bdd576adf8c4c9936d171e0d1ec4d5616a6f2f8acd306d46af116":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"application_component","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"51246d78f18bdd576adf8c4c9936d171e0d1ec4d5616a6f2f8acd306d46af116","st":[76,840,3],"unstructured":"no","targets":["state#/fields/config_revision"]},
"group#c786ad433ed1005ee51c25c9b2fb6f0395eeb13a4554d1592228ec64f4405939":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"application_component","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c786ad433ed1005ee51c25c9b2fb6f0395eeb13a4554d1592228ec64f4405939","st":[57,410,3],"unstructured":"yes","targets":["state#/fields/provider"]},
"group#09edaf95573a3e9b53ac9afe578e57176c43e0c77972140efb963dcc2c574bee":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"application_component","ip":[20,980],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"09edaf95573a3e9b53ac9afe578e57176c43e0c77972140efb963dcc2c574bee","st":[57,910,3],"unstructured":"yes","targets":["state#/fields/model_id"]},
"group#73b1858999727766bb802509e1bf3a49746248ec6853ed00163bb194c7cedc5a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"application_component","ip":[30,980],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"73b1858999727766bb802509e1bf3a49746248ec6853ed00163bb194c7cedc5a","st":[71,1000,3],"unstructured":"yes","targets":["state#/fields/endpoint"]},
"group#df6bb728c4ad1b1bf8f50fac076e6f8e61c299704ea1a5ab8096df4382e7e500":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"application_component","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"df6bb728c4ad1b1bf8f50fac076e6f8e61c299704ea1a5ab8096df4382e7e500","st":[8,520,3],"unstructured":"no","targets":["state#/fields/dimensions"]},
"group#03edde5519f3789b5ebbb17616136e425345b3ca37a8ab62fc5b06000eb10d71":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"03edde5519f3789b5ebbb17616136e425345b3ca37a8ab62fc5b06000eb10d71","st":[64,960,1],"unstructured":"yes","targets":["state#/fields/status"]},
"group#6f5f860f9acd465fe3a79594efc240ec5b2dfeb8db465a19982a14962314ed97":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"application_component","ip":[20,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"6f5f860f9acd465fe3a79594efc240ec5b2dfeb8db465a19982a14962314ed97","st":[3,950,3],"unstructured":"yes","targets":["state#/fields/available_models"]},
"group#14bc142876f03546443c164a5c91caa68decd68084ec0c5f205096869e9142c6":{"direct_pii":"no","domain":"audit","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_390","chunk_sha256":"43fd0a98b017b50cd20cf5eb6ec2051b644c4af791b461714f7338120dc67649","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"evidence","source_fingerprint":"14bc142876f03546443c164a5c91caa68decd68084ec0c5f205096869e9142c6","st":[26,1000,3],"unstructured":"yes","targets":["state#/fields/model_digest"]},
"group#715376b5376e743764124f1c9800b051f4db46daf58e0dc658e2c122b24c30d6":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"application_component","ip":[20,980],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"715376b5376e743764124f1c9800b051f4db46daf58e0dc658e2c122b24c30d6","st":[59,860,3],"unstructured":"unresolved","targets":["method_input:update_config#/methods/update_config/args/$defs/EmbeddingConfig/properties/provider","method_result:get_config#/methods/get_config/returns/$defs/EmbeddingConfig/properties/provider","method_result:set_model#/methods/set_model/returns/$defs/EmbeddingConfig/properties/provider","method_result:update_config#/methods/update_config/returns/$defs/EmbeddingConfig/properties/provider"]},
"group#b938eec10a143b555fc8182b708ec601e1e3ac65d6d18fe0acd8f5d9a670419b":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"application_component","ip":[30,970],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b938eec10a143b555fc8182b708ec601e1e3ac65d6d18fe0acd8f5d9a670419b","st":[57,930,3],"unstructured":"yes","targets":["method_input:update_config#/methods/update_config/args/$defs/EmbeddingConfig/properties/model_id","method_result:get_config#/methods/get_config/returns/$defs/EmbeddingConfig/properties/model_id","method_result:set_model#/methods/set_model/returns/$defs/EmbeddingConfig/properties/model_id","method_result:update_config#/methods/update_config/returns/$defs/EmbeddingConfig/properties/model_id"]},
"group#45af84512d9d934cd55968633f4a52e951237f9d78626e74876e289fb175c879":{"direct_pii":"no","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"application_component","decisions":{"direct_pii":[960,2110],"linkable_pii":[960,2110],"secret":[800,2710]},"ip":[20,980],"pii":[60,950]},"rubric":"field-context-v5-semantic-choice","secret":"no","semantic_role":"configuration","source_fingerprint":"45af84512d9d934cd55968633f4a52e951237f9d78626e74876e289fb175c879","st":[71,1000,3],"unstructured":"yes","targets":["method_input:update_config#/methods/update_config/args/$defs/EmbeddingConfig/properties/endpoint","method_result:get_config#/methods/get_config/returns/$defs/EmbeddingConfig/properties/endpoint","method_result:set_model#/methods/set_model/returns/$defs/EmbeddingConfig/properties/endpoint","method_result:update_config#/methods/update_config/returns/$defs/EmbeddingConfig/properties/endpoint"]},
"group#612ac77756769ecd0720c9ce347cc56252d54626af802548b010f439f048a79d":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"application_component","ip":[0,1000],"pii":[10,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"612ac77756769ecd0720c9ce347cc56252d54626af802548b010f439f048a79d","st":[62,540,3],"unstructured":"no","targets":["method_input:update_config#/methods/update_config/args/$defs/EmbeddingConfig/properties/dimensions","method_result:get_config#/methods/get_config/returns/$defs/EmbeddingConfig/properties/dimensions","method_result:set_model#/methods/set_model/returns/$defs/EmbeddingConfig/properties/dimensions","method_result:update_config#/methods/update_config/returns/$defs/EmbeddingConfig/properties/dimensions"]},
"group#64291b2c15a8c76a177b56f820cc19e771ed8811dba95ec7ed445e6ce470c7d6":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"application_component","ip":[10,990],"pii":[10,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"64291b2c15a8c76a177b56f820cc19e771ed8811dba95ec7ed445e6ce470c7d6","st":[1,1000,3],"unstructured":"no","targets":["method_input:update_config#/methods/update_config/args/$defs/EmbeddingConfig/properties/request_dimensions","method_result:get_config#/methods/get_config/returns/$defs/EmbeddingConfig/properties/request_dimensions","method_result:set_model#/methods/set_model/returns/$defs/EmbeddingConfig/properties/request_dimensions","method_result:update_config#/methods/update_config/returns/$defs/EmbeddingConfig/properties/request_dimensions"]},
"group#0e9e3369b159142d2a16f49e170867fd812a38a3e6614922853bea6aa8ba457b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"application_component","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"0e9e3369b159142d2a16f49e170867fd812a38a3e6614922853bea6aa8ba457b","st":[17,970,3],"unstructured":"no","targets":["method_input:update_config#/methods/update_config/args/$defs/EmbeddingConfig/properties/timeout_ms","method_result:get_config#/methods/get_config/returns/$defs/EmbeddingConfig/properties/timeout_ms","method_result:set_model#/methods/set_model/returns/$defs/EmbeddingConfig/properties/timeout_ms","method_result:update_config#/methods/update_config/returns/$defs/EmbeddingConfig/properties/timeout_ms"]},
"group#dea75e948d0e2b64addee91fcd710c0721ee899ab2b7fa973e998e80f1ddf221":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"application_component","ip":[20,980],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dea75e948d0e2b64addee91fcd710c0721ee899ab2b7fa973e998e80f1ddf221","st":[19,520,3],"unstructured":"unresolved","targets":["method_input:embed#/methods/embed/args/properties/input_type"]},
"group#5abc1c89786ddd9df8b387bd55d21d8c118348a4c1d635d4dba2e2c470a66670":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"application_component","ip":[20,980],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5abc1c89786ddd9df8b387bd55d21d8c118348a4c1d635d4dba2e2c470a66670","st":[57,860,3],"unstructured":"yes","targets":["method_result:embed#/methods/embed/returns/properties/model"]},
"group#40992e0bf6d68c1f5fb4b6716a80bab4430a13d318885a1fa6df41b435b4d8da":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"40992e0bf6d68c1f5fb4b6716a80bab4430a13d318885a1fa6df41b435b4d8da","st":[19,790,3],"unstructured":"yes","targets":["method_result:list_models#/methods/list_models/returns/properties/source"]},
"group#a5259b9b9709212dcf8eb2ca295b5ac785382d4ecd63d5ac2d330a0e8603a21b":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"application_component","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a5259b9b9709212dcf8eb2ca295b5ac785382d4ecd63d5ac2d330a0e8603a21b","st":[1,1000,3],"unstructured":"no","targets":["method_result:list_models#/methods/list_models/returns/properties/embedding_support_verified"]},
"group#2ee610ac1146b9a0f4271f210ca39f19102ddc2a4fda3cf27e655b2bacdf89fb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_53","chunk_sha256":"1299269ea94776efcdfb12941fbc444a687e582262e03760569ec1d192d19217","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":610,"context":"compliance_audit","pii":[1160,570]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"2ee610ac1146b9a0f4271f210ca39f19102ddc2a4fda3cf27e655b2bacdf89fb","st":[72,580,3],"unstructured":"yes","targets":["state#/fields/actor_id"]},
"group#d688642aa8599a92be74fb52fd41f2e2fe179f6015c87113b41559d9db528148":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"application_component","ip":[30,970],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d688642aa8599a92be74fb52fd41f2e2fe179f6015c87113b41559d9db528148","st":[66,290,3],"unstructured":"yes","targets":["state#/fields/available_models/field_type/array"]},
"group#4b81594a07e55bd29daad3bc204230e96c509429ef4196bad812ae8cd4f14df9":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"identity_access","ip":[10,990],"pii":[140,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"4b81594a07e55bd29daad3bc204230e96c509429ef4196bad812ae8cd4f14df9","st":[47,640,3],"unstructured":"yes","targets":["state#/fields/capability_id"]},
"group#4cde030a02c264d50b826bbf058f8a9c51b97cbbd08ae668cbcee10ea776ad03":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"code_schema","ip":[120,880],"pii":[510,510]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4cde030a02c264d50b826bbf058f8a9c51b97cbbd08ae668cbcee10ea776ad03","st":[65,1000,2],"unstructured":"yes","targets":["method_input:embed#/methods/embed/args"]},
"group#1cf366cee8c0f7ebe36880a1bb60a7caa9dd85aaf03698951909813e21c7cbbb":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"code_schema","ip":[30,970],"pii":[40,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1cf366cee8c0f7ebe36880a1bb60a7caa9dd85aaf03698951909813e21c7cbbb","st":[19,450,3],"unstructured":"yes","targets":["method_input:embed#/methods/embed/args/$defs/EmbeddingInputType"]},
"group#4910fed0d351e55ed57400c7bc76e9b0e14f6d1c0688a64e6da2ab52343d3210":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"code_schema","ip":[40,960],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4910fed0d351e55ed57400c7bc76e9b0e14f6d1c0688a64e6da2ab52343d3210","st":[58,1000,2],"unstructured":"no","targets":["method_input:embed#/methods/embed/args/additionalProperties"]},
"group#b91c060f1f71f6353e25c133a076e724209c9cea928ee5a328f75cba42d1b2e0":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"code_schema","ip":[40,960],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b91c060f1f71f6353e25c133a076e724209c9cea928ee5a328f75cba42d1b2e0","st":[59,1000,2],"unstructured":"unresolved","targets":["method_input:embed#/methods/embed/args/properties/input_type/anyOf/0"]},
"group#59ee4b80e7b063361cf71df2af1080bf7dc802223923b9a2992b0890893dd9dc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"code_schema","ip":[20,980],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"59ee4b80e7b063361cf71df2af1080bf7dc802223923b9a2992b0890893dd9dc","st":[40,1000,2],"unstructured":"no","targets":["method_input:embed#/methods/embed/args/properties/input_type/anyOf/1"]},
"group#f636e963cc89dac1f37bdf083276e09dd183c6f7af6637a723e806268e7f76ca":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"arbitrary_content","ip":[130,870],"pii":[690,680]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"f636e963cc89dac1f37bdf083276e09dd183c6f7af6637a723e806268e7f76ca","st":[3,880,3],"unstructured":"yes","targets":["method_input:embed#/methods/embed/args/properties/texts"]},
"group#82204383cc00aa634c456717bc8bdd5e0371dde4a11c95dbfe6e8ca948302552":{"direct_pii":"no","domain":"ai_agent","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_109","chunk_sha256":"736cf7a3fcb55526529cc068d418893c8f867b19068543a50984c110f5eb584b","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"content","source_fingerprint":"82204383cc00aa634c456717bc8bdd5e0371dde4a11c95dbfe6e8ca948302552","st":[66,540,3],"unstructured":"yes","targets":["method_input:embed#/methods/embed/args/properties/texts/items"]},
"group#3419214c5da847275143021302aa8f07c71a4a9cd687374ede2a5f8f50ba4b4c":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"code_schema","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"3419214c5da847275143021302aa8f07c71a4a9cd687374ede2a5f8f50ba4b4c","st":[1,1000,3],"unstructured":"no","targets":["method_input:embed#/methods/embed/args/properties/truncate"]},
"group#a08b9a99fab887109f65eb14c2c584d892c9159e517429505e9f4aa2ea6ae1c3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"code_schema","ip":[70,930],"pii":[360,640]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a08b9a99fab887109f65eb14c2c584d892c9159e517429505e9f4aa2ea6ae1c3","st":[65,1000,2],"unstructured":"yes","targets":["method_result:embed#/methods/embed/returns"]},
"group#a600cbb445a696e2b84bc7ba47dbe89c85be7117e392bd4125574d3412306120":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"structural_metadata","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a600cbb445a696e2b84bc7ba47dbe89c85be7117e392bd4125574d3412306120","st":[59,400,3],"unstructured":"yes","targets":["method_input:update_config#/methods/update_config/args/$defs/EmbeddingProvider","method_result:embed#/methods/embed/returns/$defs/EmbeddingProvider","method_result:get_config#/methods/get_config/returns/$defs/EmbeddingProvider","method_result:list_models#/methods/list_models/returns/$defs/EmbeddingProvider","method_result:set_model#/methods/set_model/returns/$defs/EmbeddingProvider","method_result:update_config#/methods/update_config/returns/$defs/EmbeddingProvider"]},
"group#f678db80cf9544677c82da6972edc34933b4b6750ece2a31d11a79c465dda60d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"structural_metadata","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"f678db80cf9544677c82da6972edc34933b4b6750ece2a31d11a79c465dda60d","st":[76,860,3],"unstructured":"no","targets":["method_result:embed#/methods/embed/returns/properties/config_revision"]},
"group#73a2360f9b1a857600c2703c5c88f757282934a84a64e2aa6510373a72a83978":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"application_component","ip":[10,990],"pii":[30,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"73a2360f9b1a857600c2703c5c88f757282934a84a64e2aa6510373a72a83978","st":[36,710,3],"unstructured":"no","targets":["method_result:embed#/methods/embed/returns/properties/dimensions"]},
"group#8a2714612d4e4d39b642f344d244a41507eafbecbd88555a183fbb7ab6850561":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8a2714612d4e4d39b642f344d244a41507eafbecbd88555a183fbb7ab6850561","st":[59,660,3],"unstructured":"unresolved","targets":["method_result:embed#/methods/embed/returns/properties/provider"]},
"group#4dda3ab432a741ee8fbbfd945efe39f731fe19a50cb4384df05716b84006434d":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"application_component","ip":[30,970],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4dda3ab432a741ee8fbbfd945efe39f731fe19a50cb4384df05716b84006434d","st":[57,730,3],"unstructured":"yes","targets":["method_result:embed#/methods/embed/returns/properties/provider_model"]},
"group#2fc71dff217be18f91c907b30b6234e56e84178485c4f3b4bdc8b3623bf4f250":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"application_component","ip":[50,960],"pii":[140,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2fc71dff217be18f91c907b30b6234e56e84178485c4f3b4bdc8b3623bf4f250","st":[3,1000,3],"unstructured":"yes","targets":["method_result:embed#/methods/embed/returns/properties/vectors"]},
"group#5efba8ec80b3f0256ff49535bce122c41f61ff56c489ce96a2378c92fcb062d9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"structural_metadata","ip":[20,980],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5efba8ec80b3f0256ff49535bce122c41f61ff56c489ce96a2378c92fcb062d9","st":[3,1000,2],"unstructured":"yes","targets":["method_result:embed#/methods/embed/returns/properties/vectors/items"]},
"group#5a9917f38343d600dd2d41c49550b960af7e54d2e0af93ba4758d108958ba8f5":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"application_component","ip":[20,980],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5a9917f38343d600dd2d41c49550b960af7e54d2e0af93ba4758d108958ba8f5","st":[41,970,3],"unstructured":"unresolved","targets":["method_result:embed#/methods/embed/returns/properties/vectors/items/items"]},
"group#0a93690add7850ea6724cb0e33fa722f0a91fbcc072537309cb6296ac8278861":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"structural_metadata","ip":[20,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0a93690add7850ea6724cb0e33fa722f0a91fbcc072537309cb6296ac8278861","st":[65,1000,2],"unstructured":"yes","targets":["method_input:get_config#/methods/get_config/args"]},
"group#7fd426b4a290e852a125e5f36631299a498d9cf06f19a7fb10b63a6c7e3254ce":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"code_schema","ip":[20,980],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7fd426b4a290e852a125e5f36631299a498d9cf06f19a7fb10b63a6c7e3254ce","st":[58,1000,2],"unstructured":"no","targets":["method_input:get_config#/methods/get_config/args/additionalProperties"]},
"group#c3a6920e1fa82effb08dabc0bc9a25a42991248bd4fd7dccd5637a82395e9ce8":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"structural_metadata","ip":[40,970],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c3a6920e1fa82effb08dabc0bc9a25a42991248bd4fd7dccd5637a82395e9ce8","st":[65,1000,2],"unstructured":"yes","targets":["method_result:get_config#/methods/get_config/returns"]},
"group#6c1d6c72a03d4aca6fb36041467eef36b0e51a8a51d6132c724343769ff5f874":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"application_component","ip":[30,970],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"6c1d6c72a03d4aca6fb36041467eef36b0e51a8a51d6132c724343769ff5f874","st":[65,970,3],"unstructured":"no","targets":["method_input:update_config#/methods/update_config/args/$defs/EmbeddingConfig","method_result:get_config#/methods/get_config/returns/$defs/EmbeddingConfig","method_result:set_model#/methods/set_model/returns/$defs/EmbeddingConfig","method_result:update_config#/methods/update_config/returns/$defs/EmbeddingConfig"]},
"group#725b84e8346d4d359085aa23f589adf2a706a2730d53d4a0a30455a531f690c9":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"code_schema","ip":[90,920],"pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"725b84e8346d4d359085aa23f589adf2a706a2730d53d4a0a30455a531f690c9","st":[58,1000,2],"unstructured":"no","targets":["method_input:update_config#/methods/update_config/args/$defs/EmbeddingConfig/additionalProperties","method_result:get_config#/methods/get_config/returns/$defs/EmbeddingConfig/additionalProperties","method_result:set_model#/methods/set_model/returns/$defs/EmbeddingConfig/additionalProperties","method_result:update_config#/methods/update_config/returns/$defs/EmbeddingConfig/additionalProperties"]},
"group#25d501b5d00b68a3cf94f0beb56eded89fb6972f7cfde232c9911c2f282e54d2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"application_component","ip":[50,960],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"25d501b5d00b68a3cf94f0beb56eded89fb6972f7cfde232c9911c2f282e54d2","st":[65,780,3],"unstructured":"no","targets":["method_result:get_config#/methods/get_config/returns/properties/config"]},
"group#efe17bcf24b37a08e77d399db6a2b004e66acf815aa1ab61903edc80d51069f9":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"structural_metadata","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"efe17bcf24b37a08e77d399db6a2b004e66acf815aa1ab61903edc80d51069f9","st":[76,830,3],"unstructured":"no","targets":["method_result:get_config#/methods/get_config/returns/properties/revision"]},
"group#98181363db5d0a25fb7b72aeba1bad9e276066e94c11713a7d860b9ff0565400":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"structural_metadata","ip":[20,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"98181363db5d0a25fb7b72aeba1bad9e276066e94c11713a7d860b9ff0565400","st":[65,1000,2],"unstructured":"no","targets":["method_input:list_models#/methods/list_models/args"]},
"group#dc34b7952d86e51dc50c643e6116eaabb37d2b785974b9c44372c7852fcc4599":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"code_schema","ip":[20,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dc34b7952d86e51dc50c643e6116eaabb37d2b785974b9c44372c7852fcc4599","st":[58,1000,2],"unstructured":"no","targets":["method_input:list_models#/methods/list_models/args/additionalProperties"]},
"group#111629a2d32e0d105026f22625bc95d8e2cbd5729dbbc9f7801e0b3c7942b9f8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"code_schema","ip":[50,950],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"111629a2d32e0d105026f22625bc95d8e2cbd5729dbbc9f7801e0b3c7942b9f8","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:list_models#/methods/list_models/returns"]},
"group#9fa4c2630785005936e5169485f6990a17329f48724277668945ad73bde469eb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"structural_metadata","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"9fa4c2630785005936e5169485f6990a17329f48724277668945ad73bde469eb","st":[76,870,3],"unstructured":"no","targets":["method_result:list_models#/methods/list_models/returns/properties/config_revision"]},
"group#69659e40b3ea8709653a842101e6e90f8f07ec799f773327795c073967d7464c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"application_component","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"69659e40b3ea8709653a842101e6e90f8f07ec799f773327795c073967d7464c","st":[1,990,3],"unstructured":"no","targets":["method_result:list_models#/methods/list_models/returns/properties/enumerated"]},
"group#d3ccd369b246ad4774441b15a8a6b1920669c3190c4ddea992b148166f4386a9":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"application_component","ip":[20,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d3ccd369b246ad4774441b15a8a6b1920669c3190c4ddea992b148166f4386a9","st":[3,1000,3],"unstructured":"yes","targets":["method_result:list_models#/methods/list_models/returns/properties/models"]},
"group#d4a38def40267c5618756d336ebbd33ec26311a8d08d95e5d1c137ff388d720a":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"structural_metadata","ip":[20,980],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d4a38def40267c5618756d336ebbd33ec26311a8d08d95e5d1c137ff388d720a","st":[57,580,3],"unstructured":"yes","targets":["method_result:list_models#/methods/list_models/returns/properties/models/items"]},
"group#d98789f87b8af96a456d45c66f798331ebf2b2a531abc341fb98623111836f01":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"application_component","ip":[20,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d98789f87b8af96a456d45c66f798331ebf2b2a531abc341fb98623111836f01","st":[59,710,3],"unstructured":"unresolved","targets":["method_result:list_models#/methods/list_models/returns/properties/provider"]},
"group#4a6e21b38b0e3c9e71dc732b0ea5123b53d41e76e91ecfdf73e10d419f0d143a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"code_schema","ip":[40,970],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4a6e21b38b0e3c9e71dc732b0ea5123b53d41e76e91ecfdf73e10d419f0d143a","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:set_model#/methods/set_model/args"]},
"group#5fe216c370a5319e6412600e647a29318c1d6b25cd15fe448bd37897752658e7":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"code_schema","ip":[30,980],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5fe216c370a5319e6412600e647a29318c1d6b25cd15fe448bd37897752658e7","st":[58,1000,2],"unstructured":"no","targets":["method_input:set_model#/methods/set_model/args/additionalProperties"]},
"group#19df113065924a5828758c1ff4249bb75cd024a71f2bc1393ca6a3079feaadd0":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"application_component","ip":[20,980],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"19df113065924a5828758c1ff4249bb75cd024a71f2bc1393ca6a3079feaadd0","st":[57,910,3],"unstructured":"yes","targets":["method_input:set_model#/methods/set_model/args/properties/model_id"]},
"group#4f4e38fe5d5f36b55c9b09028fb18b8ab91c545e0966fcfc68a692046f053334":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"structural_metadata","ip":[30,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4f4e38fe5d5f36b55c9b09028fb18b8ab91c545e0966fcfc68a692046f053334","st":[65,1000,2],"unstructured":"yes","targets":["method_result:set_model#/methods/set_model/returns"]},
"group#e7d821f7c781a8da3069e982e5f1f5b205eb2e37ff058b2695c681e0219f1426":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"application_component","ip":[80,930],"pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"e7d821f7c781a8da3069e982e5f1f5b205eb2e37ff058b2695c681e0219f1426","st":[65,790,3],"unstructured":"unresolved","targets":["method_result:set_model#/methods/set_model/returns/properties/config"]},
"group#40862ae49ff83c09171e51b005a9e1994c299e2ebe98cd7e9a921b9fef4b4657":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"structural_metadata","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"40862ae49ff83c09171e51b005a9e1994c299e2ebe98cd7e9a921b9fef4b4657","st":[76,810,3],"unstructured":"no","targets":["method_result:set_model#/methods/set_model/returns/properties/revision"]},
"group#4051bbf88bf5010d6a7ee6d921c89690b8ac994a9b4af664c58c2716e4be46ff":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":230,"context":"structural_metadata","ip":[50,960],"pii":[130,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4051bbf88bf5010d6a7ee6d921c89690b8ac994a9b4af664c58c2716e4be46ff","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:update_config#/methods/update_config/args"]},
"group#1fc76d0e06d34fe00b003a2eaccfe53f7ddae056e26b720379a8d905e23b0b2a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"code_schema","ip":[20,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1fc76d0e06d34fe00b003a2eaccfe53f7ddae056e26b720379a8d905e23b0b2a","st":[58,1000,2],"unstructured":"no","targets":["method_input:update_config#/methods/update_config/args/additionalProperties"]},
"group#c2f358be07f9573b31d908ce36d4fda729b05085b193ee7f8b8cfa732b199696":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"application_component","ip":[70,940],"pii":[140,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"c2f358be07f9573b31d908ce36d4fda729b05085b193ee7f8b8cfa732b199696","st":[65,770,3],"unstructured":"unresolved","targets":["method_input:update_config#/methods/update_config/args/properties/config"]},
"group#2891bd4e1971e641001abc9d4a1d355ec1587d3d1cdcd2c5330ca1c3c27cd69c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":280,"context":"structural_metadata","ip":[20,980],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2891bd4e1971e641001abc9d4a1d355ec1587d3d1cdcd2c5330ca1c3c27cd69c","st":[65,1000,2],"unstructured":"yes","targets":["method_result:update_config#/methods/update_config/returns"]},
"group#c82d1e367552f2f80b678f88024e8ba014dbfc377e011af8548c8bf6dfcf3b78":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"application_component","ip":[40,960],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"c82d1e367552f2f80b678f88024e8ba014dbfc377e011af8548c8bf6dfcf3b78","st":[65,810,3],"unstructured":"yes","targets":["method_result:update_config#/methods/update_config/returns/properties/config"]},
"group#f05ff4fa48b05fd22accc2447d7f9476626acb7bac6abd0d876eb263e802cae9":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_648dd804ba66bded1ca50c03_structured-v3_20","chunk_sha256":"fa50ad333dbdf7f7cb1497ceb8e30f7c13bb55fe2318258ca7334b4786a0b600","source_sha256":"ed28b68c8e56cc7d39f0c6076a5d7da3e8100fbe25abf5bb731120bd34f8817e","source_uri":"https://github.com/usnistgov/OSCAL/releases/download/v1.2.3/oscal_mapping_schema.json","version_id":"ver_648dd804ba66bded1ca50c03"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":500,"context":"structural_metadata"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"f05ff4fa48b05fd22accc2447d7f9476626acb7bac6abd0d876eb263e802cae9","st":[76,870,3],"unstructured":"no","targets":["method_result:update_config#/methods/update_config/returns/properties/revision"]}
}"####,
    }
}
// End source-owned Jev field context.
