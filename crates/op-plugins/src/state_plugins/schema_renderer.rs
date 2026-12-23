//! Deterministic schema summaries rendered through the pinned runnable Canvas profile.

use anyhow::Result;
use async_trait::async_trait;
use op_state::{ApplyResult, Checkpoint, DiffMetadata, PluginCapabilities, StateDiff, StatePlugin};
use op_state_store::{CapabilityDecl, PluginSchema, SideEffect};
use serde::{Deserialize, Serialize};
use simd_json::OwnedValue as Value;

#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.software.plugin.schema-renderer.schema@v3"))]
pub struct SchemaRendererState {}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TargetPluginInput {
    pub plugin_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EmptyInput {}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GalleryLookupInput {
    pub gallery_id: String,
    pub rendering_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RenderSchemaOutput {
    pub plugin_id: String,
    pub schema_version: String,
    pub schema_hash: String,
    pub renderer_schema_hash: String,
    pub canvas_profile_id: String,
    pub rendering: serde_json::Value,
    pub field_count: u64,
    pub method_count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ValidateSchemaOutput {
    pub plugin_id: String,
    pub schema_version: String,
    pub schema_hash: String,
    pub renderer_schema_hash: String,
    pub valid: bool,
    pub errors: Vec<String>,
    pub checked_fields: u64,
    pub checked_methods: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GalleryDescription {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"d96d4cf5a00becf79a83b65ff521f65ec0d6bd5ffe97bfb7a36e5c6869e2c0b9","unstructured":"yes"} */ /// `workspace` always selects the verified caller's Gemma workspace.
    pub gallery_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8f66928bf4a43d9e56f461a271ed5efa37526695a5b85c2acaa12984d3bd1d9d","unstructured":"no"} */ pub document_revision: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"ff610f356bd824a39170b692d046174c1bab4fabfb3b073ed2887d4579870ecd","unstructured":"yes"} */ pub renderer_schema_hash: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"0e968b7b903f3e5b2cf5a6bbd0bef9bb3dbf634407d96675431772888923750d","unstructured":"no"} */ pub rendering_count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListGalleriesOutput {
    pub galleries: Vec<GalleryDescription>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetRenderingOutput {
    pub gallery_id: String,
    pub rendering: Option<super::gemma_brain::workspace::UiSpecRecord>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"80ec74d1b394cefa157fbd75e350892a4773ec6d2c4baae5504c0e2bbe406493","unstructured":"no"} */ /// Stale artifacts can be inspected but cannot be rendered or promoted.
    pub render_admitted: bool,
}

pub struct SchemaRendererPlugin;

impl Default for SchemaRendererPlugin {
    fn default() -> Self {
        Self
    }
}

impl SchemaRendererPlugin {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl StatePlugin for SchemaRendererPlugin {
    fn name(&self) -> &str {
        "schema_renderer"
    }
    fn version(&self) -> &str {
        "3.0.0"
    }
    fn schema(&self) -> Option<PluginSchema> {
        Some(
            schema_renderer_schema()
                .subsidiary(|capability| matches!(capability, "schema_renderer.read")),
        )
    }
    async fn calculate_diff(&self, _current: &Value, _desired: &Value) -> Result<StateDiff> {
        Ok(StateDiff {
            plugin: self.name().into(),
            actions: vec![],
            metadata: DiffMetadata {
                timestamp: chrono::Utc::now().timestamp(),
                current_hash: "stateless".into(),
                desired_hash: "stateless".into(),
            },
        })
    }
    async fn apply_state(&self, diff: &StateDiff) -> Result<ApplyResult> {
        anyhow::ensure!(
            diff.actions.is_empty(),
            "schema_renderer has no state mutation surface"
        );
        Ok(ApplyResult {
            success: true,
            changes_applied: vec![],
            errors: vec![],
            checkpoint: None,
        })
    }
    async fn verify_state(&self, desired: &Value) -> Result<bool> {
        Ok(desired == &simd_json::serde::to_owned_value(SchemaRendererState::default())?)
    }
    async fn create_checkpoint(&self) -> Result<Checkpoint> {
        Ok(Checkpoint {
            id: uuid::Uuid::new_v4().to_string(),
            plugin: self.name().into(),
            timestamp: chrono::Utc::now().timestamp(),
            state_snapshot: simd_json::serde::to_owned_value(SchemaRendererState::default())?,
            backend_checkpoint: None,
        })
    }
    async fn rollback(&self, _checkpoint: &Checkpoint) -> Result<()> {
        anyhow::bail!("schema_renderer has no rollback surface")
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

pub(crate) fn schema_renderer_schema() -> PluginSchema {
    let root = serde_json::to_value(schemars::schema_for!(SchemaRendererState))
        .expect("schema serializes");
    let mut schema = super::schemars_adapter::plugin_schema_from_json(
        "schema_renderer",
        "3.0.0",
        "Pinned PluginSchema rendering and caller-owned Gemma workspace gallery reads",
        &root,
    );
    use super::plugin_scaffold_helpers::method_decl_from_schemars_with_output;
    schema.methods.insert(
        "render_schema".into(),
        method_decl_from_schemars_with_output::<TargetPluginInput, RenderSchemaOutput>(
            "render_schema",
            SideEffect::Read,
            true,
            "schema_renderer.read",
            "obs.service.schema.renderer.render@v2",
        ),
    );
    schema.methods.insert(
        "validate_schema".into(),
        method_decl_from_schemars_with_output::<TargetPluginInput, ValidateSchemaOutput>(
            "validate_schema",
            SideEffect::Read,
            true,
            "schema_renderer.read",
            "obs.service.schema.validate@v2",
        ),
    );
    schema.methods.insert(
        "list_galleries".into(),
        method_decl_from_schemars_with_output::<EmptyInput, ListGalleriesOutput>(
            "list_galleries",
            SideEffect::Read,
            true,
            "schema_renderer.read",
            "obs.service.schema.gallery.list@v3",
        ),
    );
    schema.methods.insert(
        "get_rendering".into(),
        method_decl_from_schemars_with_output::<GalleryLookupInput, GetRenderingOutput>(
            "get_rendering",
            SideEffect::Read,
            true,
            "schema_renderer.read",
            "obs.service.schema.rendering.get@v3",
        ),
    );
    schema.capabilities.insert("schema_renderer.read".into(), CapabilityDecl { id: "schema_renderer.read".into(), description: "Grants deterministic schema reads and caller-owned gallery facades; gallery reads additionally require the exact Gemma workspace grant.".into() });
    schema.dependencies = vec!["json_render".to_owned(), "gemma_brain".to_owned()];
    schema
}

inventory::submit! {
    crate::default_registry::PluginReg::new("schema_renderer", |_ctx| std::sync::Arc::new(SchemaRendererPlugin::new()))
}

// Source-owned Jev field context. Candidate classifications require review.
inventory::submit! {
    op_blob::field_context::PluginFieldContexts {
        plugin_id: "schema_renderer",
        contract_sha256: "3199d01587c98d752a6c41703d1e2878673389b058034ad7215aaf915bb0e848",
        annotations_json: r####"{
"group#d96d4cf5a00becf79a83b65ff521f65ec0d6bd5ffe97bfb7a36e5c6869e2c0b9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"d96d4cf5a00becf79a83b65ff521f65ec0d6bd5ffe97bfb7a36e5c6869e2c0b9","unstructured":"yes","targets":["method_result:list_galleries#/methods/list_galleries/returns/$defs/GalleryDescription/properties/gallery_id"]},
"group#8f66928bf4a43d9e56f461a271ed5efa37526695a5b85c2acaa12984d3bd1d9d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8f66928bf4a43d9e56f461a271ed5efa37526695a5b85c2acaa12984d3bd1d9d","unstructured":"no","targets":["method_result:list_galleries#/methods/list_galleries/returns/$defs/GalleryDescription/properties/document_revision"]},
"group#ff610f356bd824a39170b692d046174c1bab4fabfb3b073ed2887d4579870ecd":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"ff610f356bd824a39170b692d046174c1bab4fabfb3b073ed2887d4579870ecd","unstructured":"yes","targets":["method_result:list_galleries#/methods/list_galleries/returns/$defs/GalleryDescription/properties/renderer_schema_hash"]},
"group#0e968b7b903f3e5b2cf5a6bbd0bef9bb3dbf634407d96675431772888923750d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"0e968b7b903f3e5b2cf5a6bbd0bef9bb3dbf634407d96675431772888923750d","unstructured":"no","targets":["method_result:list_galleries#/methods/list_galleries/returns/$defs/GalleryDescription/properties/rendering_count"]},
"group#80ec74d1b394cefa157fbd75e350892a4773ec6d2c4baae5504c0e2bbe406493":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"80ec74d1b394cefa157fbd75e350892a4773ec6d2c4baae5504c0e2bbe406493","unstructured":"no","targets":["method_result:get_rendering#/methods/get_rendering/returns/properties/render_admitted"]},
"group#3bfc1fb8c3ad09cd5419b687114bae6317048808b72874c1d3d434019cd38071":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3bfc1fb8c3ad09cd5419b687114bae6317048808b72874c1d3d434019cd38071","unstructured":"unresolved","targets":["method_input:get_rendering#/methods/get_rendering/args"]},
"group#30a4a9860bd63cc165b131885f021760acecf383c55a4cdd91b7af695cfb0b1a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"30a4a9860bd63cc165b131885f021760acecf383c55a4cdd91b7af695cfb0b1a","unstructured":"no","targets":["method_input:get_rendering#/methods/get_rendering/args/additionalProperties"]},
"group#69d59973c478cbdf04bca54c2afebb40b474e6fc19fa4453d2638c6cbe2f7301":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"69d59973c478cbdf04bca54c2afebb40b474e6fc19fa4453d2638c6cbe2f7301","unstructured":"yes","targets":["method_input:get_rendering#/methods/get_rendering/args/properties/gallery_id"]},
"group#7b0d6ca8338330bf06423c4cb3a8156f4e65ad290ebea2c0b9bc1cabfca70c8e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7b0d6ca8338330bf06423c4cb3a8156f4e65ad290ebea2c0b9bc1cabfca70c8e","unstructured":"yes","targets":["method_input:get_rendering#/methods/get_rendering/args/properties/rendering_id"]},
"group#b59341d87457f24e6984481f3bb40cc01678747cdbb6bfe1cfbef91ed41e4d2c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b59341d87457f24e6984481f3bb40cc01678747cdbb6bfe1cfbef91ed41e4d2c","unstructured":"yes","targets":["method_result:get_rendering#/methods/get_rendering/returns"]},
"group#166f4384e1e646f7d0d3614604bc76a0f9e2d165735ea69e1698cf583b3ba255":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"166f4384e1e646f7d0d3614604bc76a0f9e2d165735ea69e1698cf583b3ba255","unstructured":"unresolved","targets":["method_result:get_rendering#/methods/get_rendering/returns/$defs/UiSpecRecord"]},
"group#ba8332eb446ecb43b5e2507c1e408c30983342973dac035ef6c66ee061c0c56a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ba8332eb446ecb43b5e2507c1e408c30983342973dac035ef6c66ee061c0c56a","unstructured":"no","targets":["method_result:get_rendering#/methods/get_rendering/returns/$defs/UiSpecRecord/additionalProperties"]},
"group#e60b1f310932718046ca31bf61590f4b0bad2da40152166d41148141163045e3":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_ffff43f05a7a24624fecd1f3_structured-v3_10","chunk_sha256":"e83fbf5a04497d025345729de41ae6a6068405f459f5ffa786a28f3bd9df8fae","source_sha256":"ce95b3b3ea8de87c020ad4a91075241f6f863a77afe212ee828009830d6042d1","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_component_schema.json","version_id":"ver_ffff43f05a7a24624fecd1f3"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"evidence","source_fingerprint":"e60b1f310932718046ca31bf61590f4b0bad2da40152166d41148141163045e3","unstructured":"yes","targets":["method_result:get_rendering#/methods/get_rendering/returns/$defs/UiSpecRecord/properties/catalog_hash"]},
"group#1b6fbbb78aa963203c017239744ad9a2be300514bc91d2ee410d75738e1e4f18":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"1b6fbbb78aa963203c017239744ad9a2be300514bc91d2ee410d75738e1e4f18","unstructured":"no","targets":["method_result:get_rendering#/methods/get_rendering/returns/$defs/UiSpecRecord/properties/created_at"]},
"group#11e6033ec0a31ff0a4693e98ba08fe5c58cb52a88b45fd7b848eeb6bfdd41db4":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"11e6033ec0a31ff0a4693e98ba08fe5c58cb52a88b45fd7b848eeb6bfdd41db4","unstructured":"yes","targets":["method_result:get_rendering#/methods/get_rendering/returns/$defs/UiSpecRecord/properties/id"]},
"group#b3d7b9092a0a54c44ea25db3bea79656c0bab60b43dcaef6aa8aff9db86982d8":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b3d7b9092a0a54c44ea25db3bea79656c0bab60b43dcaef6aa8aff9db86982d8","unstructured":"no","targets":["method_result:get_rendering#/methods/get_rendering/returns/$defs/UiSpecRecord/properties/revision"]},
"group#73b2e4568e2ee1b328dc1bdee8fda4048c9eb6f9db89a79bf6560cceaa4fa4f7":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"73b2e4568e2ee1b328dc1bdee8fda4048c9eb6f9db89a79bf6560cceaa4fa4f7","unstructured":"yes","targets":["method_result:get_rendering#/methods/get_rendering/returns/$defs/UiSpecRecord/properties/spec"]},
"group#8c3c26cb46397fc6b6ec87535fa251836e1fb6222d6846f4243096857d80ac53":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8c3c26cb46397fc6b6ec87535fa251836e1fb6222d6846f4243096857d80ac53","unstructured":"yes","targets":["method_result:get_rendering#/methods/get_rendering/returns/$defs/UiSpecRecord/properties/tags"]},
"group#7fa15dab12fca9086fe98b0999f8ab8cbadef7208bb634b084da022853af2549":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7fa15dab12fca9086fe98b0999f8ab8cbadef7208bb634b084da022853af2549","unstructured":"yes","targets":["method_result:get_rendering#/methods/get_rendering/returns/$defs/UiSpecRecord/properties/tags/items"]},
"group#16a7a8ed5519edf219111c7124933ab33e5fc928a872f02910671752c6438c09":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"16a7a8ed5519edf219111c7124933ab33e5fc928a872f02910671752c6438c09","unstructured":"no","targets":["method_result:get_rendering#/methods/get_rendering/returns/$defs/UiSpecRecord/properties/updated_at"]},
"group#a067d8a6d84eb0b03e25942d6875ba076368af142e59a94c108a09981486d679":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a067d8a6d84eb0b03e25942d6875ba076368af142e59a94c108a09981486d679","unstructured":"no","targets":["method_result:get_rendering#/methods/get_rendering/returns/additionalProperties"]},
"group#5d2f58cc061d3f1894c981c29fb2fc5938f4fa030990a22668397d2bc6e015a2":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"5d2f58cc061d3f1894c981c29fb2fc5938f4fa030990a22668397d2bc6e015a2","unstructured":"yes","targets":["method_result:get_rendering#/methods/get_rendering/returns/properties/gallery_id"]},
"group#039c997255d90fc85b8f4059b35eed40c4adfb5bb72306bac081318032655bd9":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"039c997255d90fc85b8f4059b35eed40c4adfb5bb72306bac081318032655bd9","unstructured":"yes","targets":["method_result:get_rendering#/methods/get_rendering/returns/properties/rendering"]},
"group#936acfe07f05fcf8bca3fc66e5f346e10ecfdb5f18a3ec211c7462cd7d098201":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"936acfe07f05fcf8bca3fc66e5f346e10ecfdb5f18a3ec211c7462cd7d098201","unstructured":"yes","targets":["method_result:get_rendering#/methods/get_rendering/returns/properties/rendering/anyOf/0"]},
"group#73386b731c4da09e63cbf6525db1162e8a019a2b1e6a511f30739f5e2a5d1c71":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"73386b731c4da09e63cbf6525db1162e8a019a2b1e6a511f30739f5e2a5d1c71","unstructured":"no","targets":["method_result:get_rendering#/methods/get_rendering/returns/properties/rendering/anyOf/1"]},
"group#679871f1648bfd5c5574a6770fd253b67b11b614dfe8ec9c5f0b9cecf7019fd0":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"679871f1648bfd5c5574a6770fd253b67b11b614dfe8ec9c5f0b9cecf7019fd0","unstructured":"yes","targets":["method_input:list_galleries#/methods/list_galleries/args"]},
"group#9e63b64ff593cd22787f0a101447bb23998cab91e6b3c40435af03b705ea9274":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9e63b64ff593cd22787f0a101447bb23998cab91e6b3c40435af03b705ea9274","unstructured":"no","targets":["method_input:list_galleries#/methods/list_galleries/args/additionalProperties"]},
"group#4c24d18521d6dd15557f318f442b55b875cbdf43ba51b33dfe23351e26654a70":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4c24d18521d6dd15557f318f442b55b875cbdf43ba51b33dfe23351e26654a70","unstructured":"unresolved","targets":["method_result:list_galleries#/methods/list_galleries/returns"]},
"group#0cb67d33d60fbee6d1c16ea8088d5bafb3a670acf63ea846708fdecc9e3aa112":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0cb67d33d60fbee6d1c16ea8088d5bafb3a670acf63ea846708fdecc9e3aa112","unstructured":"unresolved","targets":["method_result:list_galleries#/methods/list_galleries/returns/$defs/GalleryDescription"]},
"group#af8dc0c850b27edaf946c3ff13e7b85b6574a68d978fd57751f73d1ebab6fd30":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"af8dc0c850b27edaf946c3ff13e7b85b6574a68d978fd57751f73d1ebab6fd30","unstructured":"no","targets":["method_result:list_galleries#/methods/list_galleries/returns/$defs/GalleryDescription/additionalProperties"]},
"group#21e7eebcd9fcb565f0d55e83f0196767544649202db81382e3e3137e24d1c10c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"21e7eebcd9fcb565f0d55e83f0196767544649202db81382e3e3137e24d1c10c","unstructured":"no","targets":["method_result:list_galleries#/methods/list_galleries/returns/additionalProperties"]},
"group#df1ac5eac521836d93f0c0ce8934b45193d184631a0ca7861c963139b2eb45f0":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"df1ac5eac521836d93f0c0ce8934b45193d184631a0ca7861c963139b2eb45f0","unstructured":"unresolved","targets":["method_result:list_galleries#/methods/list_galleries/returns/properties/galleries"]},
"group#e00eb52a8790b0e718510122e33cf48a7683557784e272bb274ea59046fb9217":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e00eb52a8790b0e718510122e33cf48a7683557784e272bb274ea59046fb9217","unstructured":"unresolved","targets":["method_result:list_galleries#/methods/list_galleries/returns/properties/galleries/items"]},
"group#381c699b0a74b339d266bbdb39f67d43459fe38bd1cd4547cde1bc4e81d5fbec":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"381c699b0a74b339d266bbdb39f67d43459fe38bd1cd4547cde1bc4e81d5fbec","unstructured":"no","targets":["method_input:render_schema#/methods/render_schema/args"]},
"group#c51b0e576c3ba07a6046dd094db64a297cab998da5b3f7efc8ae08cca5e5f38c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c51b0e576c3ba07a6046dd094db64a297cab998da5b3f7efc8ae08cca5e5f38c","unstructured":"no","targets":["method_input:render_schema#/methods/render_schema/args/additionalProperties"]},
"group#b784a1b649cd8c6cad0dee922c3e4bec9f8381974ef3023dbf4d108ac96b39a3":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b784a1b649cd8c6cad0dee922c3e4bec9f8381974ef3023dbf4d108ac96b39a3","unstructured":"yes","targets":["method_input:render_schema#/methods/render_schema/args/properties/plugin_id"]},
"group#6cd0e21de9fc9b4b24ef46e824ac72fc530b2236474deb10fe4f4a09ea66d1e7":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6cd0e21de9fc9b4b24ef46e824ac72fc530b2236474deb10fe4f4a09ea66d1e7","unstructured":"unresolved","targets":["method_result:render_schema#/methods/render_schema/returns"]},
"group#7157eed1bae9a80cafba071ae4e5fafcbde108ff94851816bc455b957762e027":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7157eed1bae9a80cafba071ae4e5fafcbde108ff94851816bc455b957762e027","unstructured":"no","targets":["method_result:render_schema#/methods/render_schema/returns/additionalProperties"]},
"group#37630f7c17fc435e924e7ddfe43b7f99089c0f57a48daefe5a53b3c472f384c8":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"37630f7c17fc435e924e7ddfe43b7f99089c0f57a48daefe5a53b3c472f384c8","unstructured":"yes","targets":["method_result:render_schema#/methods/render_schema/returns/properties/canvas_profile_id"]},
"group#ad2a0ea5f1c7992de224afe87fdf3fa17640c1223a12deb6afb8f525e279b089":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"ad2a0ea5f1c7992de224afe87fdf3fa17640c1223a12deb6afb8f525e279b089","unstructured":"no","targets":["method_result:render_schema#/methods/render_schema/returns/properties/field_count"]},
"group#8f07029ff12b520713258a1c7298d0f39665d8501cdf71ef7e428b66ab6c4350":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"8f07029ff12b520713258a1c7298d0f39665d8501cdf71ef7e428b66ab6c4350","unstructured":"no","targets":["method_result:render_schema#/methods/render_schema/returns/properties/method_count"]},
"group#25fa24cf9a592df8c448efd557eefbbda20b3d35d127b0399ec8562f9de1dfdd":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"25fa24cf9a592df8c448efd557eefbbda20b3d35d127b0399ec8562f9de1dfdd","unstructured":"yes","targets":["method_result:render_schema#/methods/render_schema/returns/properties/plugin_id"]},
"group#b793bee9b4ce582a6aea4157bfd5ca2b439ceec7ed50057121ce3275beaa99ac":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"b793bee9b4ce582a6aea4157bfd5ca2b439ceec7ed50057121ce3275beaa99ac","unstructured":"yes","targets":["method_result:render_schema#/methods/render_schema/returns/properties/renderer_schema_hash"]},
"group#e9f21d0f1a0f48f46af9167c9b54a0779afb2ff645dd9ebee5d31f99b2eb10f6":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e9f21d0f1a0f48f46af9167c9b54a0779afb2ff645dd9ebee5d31f99b2eb10f6","unstructured":"yes","targets":["method_result:render_schema#/methods/render_schema/returns/properties/rendering"]},
"group#c5df22c4862489bac06c03c5e9e44b66f8e23f0b93c1398b45849da28b6e2e8d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"c5df22c4862489bac06c03c5e9e44b66f8e23f0b93c1398b45849da28b6e2e8d","unstructured":"yes","targets":["method_result:render_schema#/methods/render_schema/returns/properties/schema_hash"]},
"group#7abbbb3eafcbc07d0fd5b41e0f66c2842bcf6dde28d3fd488f926a804df762d4":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_8a7c1cd4af7964e33b9b6e46_structured-v3_20","chunk_sha256":"fa50ad333dbdf7f7cb1497ceb8e30f7c13bb55fe2318258ca7334b4786a0b600","source_sha256":"5b8f6f9b8117bb42ad8466d11d1695f0be9cc31350c2a3aea770614d96d70d3f","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_mapping_schema.json","version_id":"ver_8a7c1cd4af7964e33b9b6e46"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"7abbbb3eafcbc07d0fd5b41e0f66c2842bcf6dde28d3fd488f926a804df762d4","unstructured":"yes","targets":["method_result:render_schema#/methods/render_schema/returns/properties/schema_version"]},
"group#36647b6531bd9e8c12e8a7f688dd35f7db0730d02fc6a735ae03793648a7e17b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"36647b6531bd9e8c12e8a7f688dd35f7db0730d02fc6a735ae03793648a7e17b","unstructured":"unresolved","targets":["method_input:validate_schema#/methods/validate_schema/args"]},
"group#99159a4b39d75cb9acecd1e6fae77b3b856da98b6dfaced9e2589d4f5fd72ff9":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"99159a4b39d75cb9acecd1e6fae77b3b856da98b6dfaced9e2589d4f5fd72ff9","unstructured":"no","targets":["method_input:validate_schema#/methods/validate_schema/args/additionalProperties"]},
"group#c323c457a993ff657e3a5bcf84fa44c48696c6ac69ff581e5c0a369814df01af":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c323c457a993ff657e3a5bcf84fa44c48696c6ac69ff581e5c0a369814df01af","unstructured":"yes","targets":["method_input:validate_schema#/methods/validate_schema/args/properties/plugin_id"]},
"group#9dc2b1e29281d6bbecef18e8faaaa11b0ff70d83345c4f604ee57231cfe11076":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9dc2b1e29281d6bbecef18e8faaaa11b0ff70d83345c4f604ee57231cfe11076","unstructured":"yes","targets":["method_result:validate_schema#/methods/validate_schema/returns"]},
"group#e813479a41fcb645e033fab9f8630177e1ba89bfaf1c79ce94e6f3c4aa77cde9":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e813479a41fcb645e033fab9f8630177e1ba89bfaf1c79ce94e6f3c4aa77cde9","unstructured":"no","targets":["method_result:validate_schema#/methods/validate_schema/returns/additionalProperties"]},
"group#6df21641558368c9edb44539ab5f13a378c92ed8993c77a5de3bfb0f3b229446":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"6df21641558368c9edb44539ab5f13a378c92ed8993c77a5de3bfb0f3b229446","unstructured":"no","targets":["method_result:validate_schema#/methods/validate_schema/returns/properties/checked_fields"]},
"group#e771a812be60b6990f0e1a9ee69757507f64d7d9de5ef733c6ad14d54cac1672":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"e771a812be60b6990f0e1a9ee69757507f64d7d9de5ef733c6ad14d54cac1672","unstructured":"no","targets":["method_result:validate_schema#/methods/validate_schema/returns/properties/checked_methods"]},
"group#db3730e65c0d26d6cc62117627b8a9cff9be5f7984968532443f4b9fe84d0343":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"db3730e65c0d26d6cc62117627b8a9cff9be5f7984968532443f4b9fe84d0343","unstructured":"yes","targets":["method_result:validate_schema#/methods/validate_schema/returns/properties/errors"]},
"group#d2a9df2754476bffb710c4abc2f47a8a7878bd10a62ec5a9057a8802d81da41c":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_c89d692e57afc36884d5554d_structured-v3_7","chunk_sha256":"437994273eed4858fee0638e754e220b40b019ced3799978c7f3fa8ed1f02a53","source_sha256":"1f1e8aa6b39c9078bf4f08360e798479dc1404fdbb4c9f0413795d8aae0bd911","source_uri":"https://raw.githubusercontent.com/usnistgov/OSCAL/2b6c31a9c9f825d1c021689f4941df0d07458239/README_validations.md","version_id":"ver_c89d692e57afc36884d5554d"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"d2a9df2754476bffb710c4abc2f47a8a7878bd10a62ec5a9057a8802d81da41c","unstructured":"yes","targets":["method_result:validate_schema#/methods/validate_schema/returns/properties/errors/items"]},
"group#d602cc8e44ca1dba78240aac4508316c32133c552a3925248e3ee12b1835f468":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d602cc8e44ca1dba78240aac4508316c32133c552a3925248e3ee12b1835f468","unstructured":"yes","targets":["method_result:validate_schema#/methods/validate_schema/returns/properties/plugin_id"]},
"group#bfae7ea85c6fcda9884ab96bd6f3571b1c59380f38f777a3f015cb53c64c29f5":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"bfae7ea85c6fcda9884ab96bd6f3571b1c59380f38f777a3f015cb53c64c29f5","unstructured":"yes","targets":["method_result:validate_schema#/methods/validate_schema/returns/properties/renderer_schema_hash"]},
"group#75d3653959c6dbd680b468899857a7d9cfd47ed272ecb1f6c4224e1b4a8f37a0":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"75d3653959c6dbd680b468899857a7d9cfd47ed272ecb1f6c4224e1b4a8f37a0","unstructured":"yes","targets":["method_result:validate_schema#/methods/validate_schema/returns/properties/schema_hash"]},
"group#98a7197588fad48f448569a3d5092d64febf349b27198df4c2bf0609e3b0f0f8":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_2cce6fbde62d2997efd282ad_structured-v3_8","chunk_sha256":"747467d7788db1e9eb15cc6f754f765c12cbd28f0dc2a032b11e71cbb53a0153","source_sha256":"4f9e277a177adbcca9527612ce450a33dc6096773fa229d413d801d196c61985","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_assessment-results_schema.json","version_id":"ver_2cce6fbde62d2997efd282ad"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"98a7197588fad48f448569a3d5092d64febf349b27198df4c2bf0609e3b0f0f8","unstructured":"yes","targets":["method_result:validate_schema#/methods/validate_schema/returns/properties/schema_version"]},
"group#c5c5b6141aea73ce550d80fc638848e2f0fec6c48655c8d6918e3e915c565a47":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"c5c5b6141aea73ce550d80fc638848e2f0fec6c48655c8d6918e3e915c565a47","unstructured":"no","targets":["method_result:validate_schema#/methods/validate_schema/returns/properties/valid"]}
}"####,
    }
}
// End source-owned Jev field context.
