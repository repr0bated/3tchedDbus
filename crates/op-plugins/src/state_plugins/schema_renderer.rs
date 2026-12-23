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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"structural_metadata","ip":[30,970],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"253564490edff025ba302be314439ec884483a202f076533ebeeb14cc5b535c4","unstructured":"yes"} */ /// `workspace` always selects the verified caller's Gemma workspace.
    pub gallery_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"code_schema","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"489d17d2bd2103f46e341971fc6af3673ca876284c3c3d47fae004f462df5b8b","unstructured":"no"} */ pub document_revision: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"code_schema","ip":[40,960],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"4f899b22b6af5bec491c9732c3bb8fdea831a42348770e48ed9f85a0c0cacb38","unstructured":"yes"} */ pub renderer_schema_hash: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"structural_metadata","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"59801bc34b5a15119589932c752659c1c2a743a3382be10b437bf1ab057cd2eb","unstructured":"no"} */ pub rendering_count: u64,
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"code_schema","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0ad2058f6f440edf94ea581ac45136acb7c730cf84a03bcd04bf260f5f056c9f","unstructured":"no"} */ /// Stale artifacts can be inspected but cannot be rendered or promoted.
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
"group#253564490edff025ba302be314439ec884483a202f076533ebeeb14cc5b535c4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"structural_metadata","ip":[30,970],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"253564490edff025ba302be314439ec884483a202f076533ebeeb14cc5b535c4","unstructured":"yes","targets":["method_result:list_galleries#/methods/list_galleries/returns/$defs/GalleryDescription/properties/gallery_id"]},
"group#489d17d2bd2103f46e341971fc6af3673ca876284c3c3d47fae004f462df5b8b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"code_schema","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"489d17d2bd2103f46e341971fc6af3673ca876284c3c3d47fae004f462df5b8b","unstructured":"no","targets":["method_result:list_galleries#/methods/list_galleries/returns/$defs/GalleryDescription/properties/document_revision"]},
"group#4f899b22b6af5bec491c9732c3bb8fdea831a42348770e48ed9f85a0c0cacb38":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"code_schema","ip":[40,960],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"4f899b22b6af5bec491c9732c3bb8fdea831a42348770e48ed9f85a0c0cacb38","unstructured":"yes","targets":["method_result:list_galleries#/methods/list_galleries/returns/$defs/GalleryDescription/properties/renderer_schema_hash"]},
"group#59801bc34b5a15119589932c752659c1c2a743a3382be10b437bf1ab057cd2eb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"structural_metadata","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"59801bc34b5a15119589932c752659c1c2a743a3382be10b437bf1ab057cd2eb","unstructured":"no","targets":["method_result:list_galleries#/methods/list_galleries/returns/$defs/GalleryDescription/properties/rendering_count"]},
"group#0ad2058f6f440edf94ea581ac45136acb7c730cf84a03bcd04bf260f5f056c9f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"code_schema","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0ad2058f6f440edf94ea581ac45136acb7c730cf84a03bcd04bf260f5f056c9f","unstructured":"no","targets":["method_result:get_rendering#/methods/get_rendering/returns/properties/render_admitted"]},
"group#39aec2849b3114b86c9607f486eda971fa54602528a0eb93b7db058b75107242":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"code_schema","ip":[130,870],"pii":[120,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"39aec2849b3114b86c9607f486eda971fa54602528a0eb93b7db058b75107242","unstructured":"unresolved","targets":["method_input:get_rendering#/methods/get_rendering/args"]},
"group#d7d78d63f33109be109deaabf4ec717d1bb166dd9f926187e18f57e38281f625":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"code_schema","ip":[170,840],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d7d78d63f33109be109deaabf4ec717d1bb166dd9f926187e18f57e38281f625","unstructured":"no","targets":["method_input:get_rendering#/methods/get_rendering/args/additionalProperties"]},
"group#64196b394cb228733724fbfc655a6973b614f0b41bded9def8103300506744ef":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"structural_metadata","ip":[50,950],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"64196b394cb228733724fbfc655a6973b614f0b41bded9def8103300506744ef","unstructured":"yes","targets":["method_input:get_rendering#/methods/get_rendering/args/properties/gallery_id"]},
"group#ae5e53e66d5f8571c81d20e9a3835039c464a0d724bfdd8a878c2b044b4f6eff":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"structural_metadata","ip":[40,970],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ae5e53e66d5f8571c81d20e9a3835039c464a0d724bfdd8a878c2b044b4f6eff","unstructured":"yes","targets":["method_input:get_rendering#/methods/get_rendering/args/properties/rendering_id"]},
"group#1b462c122396bea25fd8473fe70a3429dfd8a80f1cd36182f5f2a68169ec94f6":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"code_schema","ip":[240,770],"pii":[170,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1b462c122396bea25fd8473fe70a3429dfd8a80f1cd36182f5f2a68169ec94f6","unstructured":"yes","targets":["method_result:get_rendering#/methods/get_rendering/returns"]},
"group#b47e1a5dac121b1ffc67caa551fb6e60864dc5b72c998a72f91065aa89159ee8":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"code_schema","ip":[190,810],"pii":[160,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b47e1a5dac121b1ffc67caa551fb6e60864dc5b72c998a72f91065aa89159ee8","unstructured":"unresolved","targets":["method_result:get_rendering#/methods/get_rendering/returns/$defs/UiSpecRecord"]},
"group#109e7442e8af47fe97b18657d5f6cda130cb88a2fe8118701f9c641f16f7f5d0":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"code_schema","ip":[70,940],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"109e7442e8af47fe97b18657d5f6cda130cb88a2fe8118701f9c641f16f7f5d0","unstructured":"no","targets":["method_result:get_rendering#/methods/get_rendering/returns/$defs/UiSpecRecord/additionalProperties"]},
"group#e60b1f310932718046ca31bf61590f4b0bad2da40152166d41148141163045e3":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_ffff43f05a7a24624fecd1f3_structured-v3_10","chunk_sha256":"e83fbf5a04497d025345729de41ae6a6068405f459f5ffa786a28f3bd9df8fae","source_sha256":"ce95b3b3ea8de87c020ad4a91075241f6f863a77afe212ee828009830d6042d1","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_component_schema.json","version_id":"ver_ffff43f05a7a24624fecd1f3"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"evidence","source_fingerprint":"e60b1f310932718046ca31bf61590f4b0bad2da40152166d41148141163045e3","unstructured":"yes","targets":["method_result:get_rendering#/methods/get_rendering/returns/$defs/UiSpecRecord/properties/catalog_hash"]},
"group#66487a3a7d579f72773688ecbf1c06ba9b5a366d5ad18a804d6df02476d9819c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"structural_metadata","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"66487a3a7d579f72773688ecbf1c06ba9b5a366d5ad18a804d6df02476d9819c","unstructured":"no","targets":["method_result:get_rendering#/methods/get_rendering/returns/$defs/UiSpecRecord/properties/created_at"]},
"group#6e67836857d9db0136923db77d22834438b97de9d8b26a9bbe5e178597ecf7f6":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"structural_metadata","ip":[20,980],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"6e67836857d9db0136923db77d22834438b97de9d8b26a9bbe5e178597ecf7f6","unstructured":"yes","targets":["method_result:get_rendering#/methods/get_rendering/returns/$defs/UiSpecRecord/properties/id"]},
"group#eb9e4131b3f13b10f4c6eac3ca5729168cb4cdbf5c44bfd2d05b0f71cd49b7a0":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"structural_metadata","ip":[20,980],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"eb9e4131b3f13b10f4c6eac3ca5729168cb4cdbf5c44bfd2d05b0f71cd49b7a0","unstructured":"no","targets":["method_result:get_rendering#/methods/get_rendering/returns/$defs/UiSpecRecord/properties/revision"]},
"group#7f103aefb6499b68769b41d9025607980aca7055f202c932aef80b55093da08d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"code_schema","ip":[180,830],"pii":[210,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7f103aefb6499b68769b41d9025607980aca7055f202c932aef80b55093da08d","unstructured":"yes","targets":["method_result:get_rendering#/methods/get_rendering/returns/$defs/UiSpecRecord/properties/spec"]},
"group#78168c7ed4c68754da71ee7119bc283f9671a5263a90aa83290a1a9bd7f4699b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"code_schema","ip":[40,960],"pii":[150,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"78168c7ed4c68754da71ee7119bc283f9671a5263a90aa83290a1a9bd7f4699b","unstructured":"yes","targets":["method_result:get_rendering#/methods/get_rendering/returns/$defs/UiSpecRecord/properties/tags"]},
"group#9509a5973259beada0fc5b261b838dcd4d34d7c76013001685536763c5141246":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"code_schema","ip":[30,970],"pii":[120,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9509a5973259beada0fc5b261b838dcd4d34d7c76013001685536763c5141246","unstructured":"yes","targets":["method_result:get_rendering#/methods/get_rendering/returns/$defs/UiSpecRecord/properties/tags/items"]},
"group#9ea1ec0e9e7bbe6eb8d72b77184fab15b9114436a2b0d0473d1140a6ec36be15":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"structural_metadata","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"9ea1ec0e9e7bbe6eb8d72b77184fab15b9114436a2b0d0473d1140a6ec36be15","unstructured":"no","targets":["method_result:get_rendering#/methods/get_rendering/returns/$defs/UiSpecRecord/properties/updated_at"]},
"group#703037f650678e6cae43fdaf5ffe2238af22d87b577df590f522b6225b884a8a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"code_schema","ip":[30,970],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"703037f650678e6cae43fdaf5ffe2238af22d87b577df590f522b6225b884a8a","unstructured":"no","targets":["method_result:get_rendering#/methods/get_rendering/returns/additionalProperties"]},
"group#c8d47bbd1ada10c4e27646b927fcfcce4710b2c5cd98f33f52b8524fc06a472c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"structural_metadata","ip":[20,980],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"c8d47bbd1ada10c4e27646b927fcfcce4710b2c5cd98f33f52b8524fc06a472c","unstructured":"yes","targets":["method_result:get_rendering#/methods/get_rendering/returns/properties/gallery_id"]},
"group#473a020bd377d1907b17afdabbcc086f87ae7962baf9ec2b58201b1ee2ce8b2d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"code_schema","ip":[190,810],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"473a020bd377d1907b17afdabbcc086f87ae7962baf9ec2b58201b1ee2ce8b2d","unstructured":"yes","targets":["method_result:get_rendering#/methods/get_rendering/returns/properties/rendering"]},
"group#f6c3bf6f8c6d6210f99e7d1eadc6cbe283af3c20922ea9b9fc65abb32004f3d6":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"code_schema","ip":[200,810],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f6c3bf6f8c6d6210f99e7d1eadc6cbe283af3c20922ea9b9fc65abb32004f3d6","unstructured":"yes","targets":["method_result:get_rendering#/methods/get_rendering/returns/properties/rendering/anyOf/0"]},
"group#22a3cf268a4d4fee32e3497f711d02c715c07f6c0c2753a735fa214f2847daec":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"structural_metadata","ip":[30,970],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"22a3cf268a4d4fee32e3497f711d02c715c07f6c0c2753a735fa214f2847daec","unstructured":"no","targets":["method_result:get_rendering#/methods/get_rendering/returns/properties/rendering/anyOf/1"]},
"group#4c408bf6bf6de6db25c9c80b67c896c7ac0804f70eda9acc2d8a251f0500cc27":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"code_schema","ip":[30,970],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4c408bf6bf6de6db25c9c80b67c896c7ac0804f70eda9acc2d8a251f0500cc27","unstructured":"yes","targets":["method_input:list_galleries#/methods/list_galleries/args"]},
"group#3bf1cec2278196a974098d952d5b4e10958325c0356ec8aa9906c16eac7e51b5":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"code_schema","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3bf1cec2278196a974098d952d5b4e10958325c0356ec8aa9906c16eac7e51b5","unstructured":"no","targets":["method_input:list_galleries#/methods/list_galleries/args/additionalProperties"]},
"group#315a7d69ea140807e38f70120d5c715b4e3489c7ea7d2f2a3db66ab3b2102798":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"code_schema","ip":[90,920],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"315a7d69ea140807e38f70120d5c715b4e3489c7ea7d2f2a3db66ab3b2102798","unstructured":"unresolved","targets":["method_result:list_galleries#/methods/list_galleries/returns"]},
"group#89c828a9a05d7d7c3e6eca89e113d5259531e86581882278517c9c55dcb10546":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"code_schema","ip":[120,890],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"89c828a9a05d7d7c3e6eca89e113d5259531e86581882278517c9c55dcb10546","unstructured":"unresolved","targets":["method_result:list_galleries#/methods/list_galleries/returns/$defs/GalleryDescription"]},
"group#c95cf69c214326298129e4534046718601153e07448ef197d6574443bc7148b7":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"code_schema","ip":[40,960],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c95cf69c214326298129e4534046718601153e07448ef197d6574443bc7148b7","unstructured":"no","targets":["method_result:list_galleries#/methods/list_galleries/returns/$defs/GalleryDescription/additionalProperties"]},
"group#7d3bf3dc961b5a6bca217379b4f245de5db84ca89a3668b341d405a9308aca31":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"code_schema","ip":[30,970],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7d3bf3dc961b5a6bca217379b4f245de5db84ca89a3668b341d405a9308aca31","unstructured":"no","targets":["method_result:list_galleries#/methods/list_galleries/returns/additionalProperties"]},
"group#3ff128f9a106db1e78fab4081b81c63b74aa9ae1621906effdf95037dcb619a1":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"code_schema","ip":[90,920],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3ff128f9a106db1e78fab4081b81c63b74aa9ae1621906effdf95037dcb619a1","unstructured":"unresolved","targets":["method_result:list_galleries#/methods/list_galleries/returns/properties/galleries"]},
"group#c74f382fb53a818ba13f6c61ccb9f1fa53d98cff52ac0ab58e370cef9443f4e0":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"structural_metadata","ip":[50,960],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c74f382fb53a818ba13f6c61ccb9f1fa53d98cff52ac0ab58e370cef9443f4e0","unstructured":"unresolved","targets":["method_result:list_galleries#/methods/list_galleries/returns/properties/galleries/items"]},
"group#6568785ca7f5ea54140e7e9eb588604cc99112415c1ead2d2dfb7368d5378d12":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"code_schema","ip":[50,960],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6568785ca7f5ea54140e7e9eb588604cc99112415c1ead2d2dfb7368d5378d12","unstructured":"no","targets":["method_input:render_schema#/methods/render_schema/args"]},
"group#d46452616d12661efa5c86b26a37b0f687015851516df2acf0c5b67e57e5f44c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"code_schema","ip":[30,980],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d46452616d12661efa5c86b26a37b0f687015851516df2acf0c5b67e57e5f44c","unstructured":"no","targets":["method_input:render_schema#/methods/render_schema/args/additionalProperties"]},
"group#5c0ed076a94e3341ee408c233170934bd55fc3dcd30be187ce6eed540a577095":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"code_schema","ip":[30,970],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5c0ed076a94e3341ee408c233170934bd55fc3dcd30be187ce6eed540a577095","unstructured":"yes","targets":["method_input:render_schema#/methods/render_schema/args/properties/plugin_id"]},
"group#1d211cc96a6d8899d9576258d8e005f01dc8969d81558e5ab3935590f0688b56":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"code_schema","ip":[50,960],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1d211cc96a6d8899d9576258d8e005f01dc8969d81558e5ab3935590f0688b56","unstructured":"unresolved","targets":["method_result:render_schema#/methods/render_schema/returns"]},
"group#9884958bded7f834ae9f095c2c2cae4e5a24a41110b72fd19799204973a32b18":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"code_schema","ip":[20,980],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9884958bded7f834ae9f095c2c2cae4e5a24a41110b72fd19799204973a32b18","unstructured":"no","targets":["method_result:render_schema#/methods/render_schema/returns/additionalProperties"]},
"group#949732ca7f587343b3ef65e277e5b9afd7b52392215eac5f5910d3723c9aa284":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"code_schema","ip":[40,970],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"949732ca7f587343b3ef65e277e5b9afd7b52392215eac5f5910d3723c9aa284","unstructured":"yes","targets":["method_result:render_schema#/methods/render_schema/returns/properties/canvas_profile_id"]},
"group#e89b8434d11eb946c1808c07673f84f762e464d8b791f2fa9c2ef2cfab622ee0":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"code_schema","ip":[10,990],"pii":[10,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"e89b8434d11eb946c1808c07673f84f762e464d8b791f2fa9c2ef2cfab622ee0","unstructured":"no","targets":["method_result:render_schema#/methods/render_schema/returns/properties/field_count"]},
"group#7fb6b77467a12142cc178435e7416c9b56c47c16d52052847c0b0811cfa7c59a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"code_schema","ip":[10,990],"pii":[10,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"7fb6b77467a12142cc178435e7416c9b56c47c16d52052847c0b0811cfa7c59a","unstructured":"no","targets":["method_result:render_schema#/methods/render_schema/returns/properties/method_count"]},
"group#bde9b9e40b9a42873bcd3d1a925b2c4f71ad9db89f65f8bd85ae3cd6c9faafab":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"code_schema","ip":[30,980],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bde9b9e40b9a42873bcd3d1a925b2c4f71ad9db89f65f8bd85ae3cd6c9faafab","unstructured":"yes","targets":["method_result:render_schema#/methods/render_schema/returns/properties/plugin_id"]},
"group#42ce425c5874c212ab856825769c6aa8134b1a18e4a0c713751653800b7e5543":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"code_schema","ip":[30,970],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"42ce425c5874c212ab856825769c6aa8134b1a18e4a0c713751653800b7e5543","unstructured":"yes","targets":["method_result:render_schema#/methods/render_schema/returns/properties/renderer_schema_hash"]},
"group#b2ef104de888c55eb0581797278e47bdccd25c387220aecd880a3241b9d0f410":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"code_schema","ip":[120,890],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b2ef104de888c55eb0581797278e47bdccd25c387220aecd880a3241b9d0f410","unstructured":"yes","targets":["method_result:render_schema#/methods/render_schema/returns/properties/rendering"]},
"group#5547f998eadc2ba065b29663e247dc194d598e88358a1433f3d00fc0ce30b32f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"code_schema","ip":[30,980],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"5547f998eadc2ba065b29663e247dc194d598e88358a1433f3d00fc0ce30b32f","unstructured":"yes","targets":["method_result:render_schema#/methods/render_schema/returns/properties/schema_hash"]},
"group#b3a32a3e5bb6062c0bf0f47636a75ff359456e54e199a31ff993932c7044ab38":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_8a7c1cd4af7964e33b9b6e46_structured-v3_20","chunk_sha256":"fa50ad333dbdf7f7cb1497ceb8e30f7c13bb55fe2318258ca7334b4786a0b600","source_sha256":"5b8f6f9b8117bb42ad8466d11d1695f0be9cc31350c2a3aea770614d96d70d3f","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_mapping_schema.json","version_id":"ver_8a7c1cd4af7964e33b9b6e46"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":860,"context":"code_schema"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"b3a32a3e5bb6062c0bf0f47636a75ff359456e54e199a31ff993932c7044ab38","unstructured":"yes","targets":["method_result:render_schema#/methods/render_schema/returns/properties/schema_version"]},
"group#ee5b6d2fa933ac78b62f9bb5eb712257f24f215064719005e9fe3bfc003693b7":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"code_schema","ip":[100,910],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ee5b6d2fa933ac78b62f9bb5eb712257f24f215064719005e9fe3bfc003693b7","unstructured":"unresolved","targets":["method_input:validate_schema#/methods/validate_schema/args"]},
"group#8e2ae0158a59400a771a295c0d0b24f7ed1cfee2da5af7eb723a71ff9e041896":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"code_schema","ip":[40,960],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8e2ae0158a59400a771a295c0d0b24f7ed1cfee2da5af7eb723a71ff9e041896","unstructured":"no","targets":["method_input:validate_schema#/methods/validate_schema/args/additionalProperties"]},
"group#64ae46f15d0341f68e0d7b71a7bae53aa11e8d3236a0026a5cc82c4bf4c9affa":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"code_schema","ip":[40,970],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"64ae46f15d0341f68e0d7b71a7bae53aa11e8d3236a0026a5cc82c4bf4c9affa","unstructured":"yes","targets":["method_input:validate_schema#/methods/validate_schema/args/properties/plugin_id"]},
"group#4b3d3033d38d78e075437b1a5ac6e473b1e267163496d6544d0abf68732ee0eb":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"code_schema","ip":[50,960],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4b3d3033d38d78e075437b1a5ac6e473b1e267163496d6544d0abf68732ee0eb","unstructured":"yes","targets":["method_result:validate_schema#/methods/validate_schema/returns"]},
"group#a2fd5ee5a9a2e692cba8344aadd92805850834f092b6989cf3879d7fe36688be":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"code_schema","ip":[20,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a2fd5ee5a9a2e692cba8344aadd92805850834f092b6989cf3879d7fe36688be","unstructured":"no","targets":["method_result:validate_schema#/methods/validate_schema/returns/additionalProperties"]},
"group#c17570cb3cad8da2250ff7c63dbe47536f6f593ccebdc00012e942b6d51cad8a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"code_schema","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"c17570cb3cad8da2250ff7c63dbe47536f6f593ccebdc00012e942b6d51cad8a","unstructured":"no","targets":["method_result:validate_schema#/methods/validate_schema/returns/properties/checked_fields"]},
"group#bd38f5457810b479839d7a7cf2f1e0da220a8e9140f36621d90c4c5791529448":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"code_schema","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"bd38f5457810b479839d7a7cf2f1e0da220a8e9140f36621d90c4c5791529448","unstructured":"no","targets":["method_result:validate_schema#/methods/validate_schema/returns/properties/checked_methods"]},
"group#a70287c473f116bd645c378c9b42454512db6c3c36699d343c2f0c3135d70fb9":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"code_schema","ip":[30,970],"pii":[240,770]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a70287c473f116bd645c378c9b42454512db6c3c36699d343c2f0c3135d70fb9","unstructured":"yes","targets":["method_result:validate_schema#/methods/validate_schema/returns/properties/errors"]},
"group#74123dc3f25c56d61a79c8d89bcf6555b3d227699f2ad68eb402d67ff0fb4bcf":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_c89d692e57afc36884d5554d_structured-v3_7","chunk_sha256":"437994273eed4858fee0638e754e220b40b019ced3799978c7f3fa8ed1f02a53","source_sha256":"1f1e8aa6b39c9078bf4f08360e798479dc1404fdbb4c9f0413795d8aae0bd911","source_uri":"https://raw.githubusercontent.com/usnistgov/OSCAL/2b6c31a9c9f825d1c021689f4941df0d07458239/README_validations.md","version_id":"ver_c89d692e57afc36884d5554d"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":630,"context":"code_schema"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"74123dc3f25c56d61a79c8d89bcf6555b3d227699f2ad68eb402d67ff0fb4bcf","unstructured":"yes","targets":["method_result:validate_schema#/methods/validate_schema/returns/properties/errors/items"]},
"group#4a75eff38051c8c0f2ca3a8bcd6aea21011ecca24a3b76f3c53b2f0ab44954f8":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"code_schema","ip":[40,970],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4a75eff38051c8c0f2ca3a8bcd6aea21011ecca24a3b76f3c53b2f0ab44954f8","unstructured":"yes","targets":["method_result:validate_schema#/methods/validate_schema/returns/properties/plugin_id"]},
"group#b350e7d497b7926197214112047368ecdeabbc09876f249d57ce624cb1bd90b6":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"code_schema","ip":[30,980],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"b350e7d497b7926197214112047368ecdeabbc09876f249d57ce624cb1bd90b6","unstructured":"yes","targets":["method_result:validate_schema#/methods/validate_schema/returns/properties/renderer_schema_hash"]},
"group#8ab32d536e69a6a7962d24f5cf37afa59ae72a53ea1cf054a70927c12b95e915":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"code_schema","ip":[20,980],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"8ab32d536e69a6a7962d24f5cf37afa59ae72a53ea1cf054a70927c12b95e915","unstructured":"yes","targets":["method_result:validate_schema#/methods/validate_schema/returns/properties/schema_hash"]},
"group#c50929ee2397ce99f5b638328b7c5309b3c61d053532e4841015a175306d97cf":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_2cce6fbde62d2997efd282ad_structured-v3_8","chunk_sha256":"747467d7788db1e9eb15cc6f754f765c12cbd28f0dc2a032b11e71cbb53a0153","source_sha256":"4f9e277a177adbcca9527612ce450a33dc6096773fa229d413d801d196c61985","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_assessment-results_schema.json","version_id":"ver_2cce6fbde62d2997efd282ad"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":900,"context":"code_schema"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"c50929ee2397ce99f5b638328b7c5309b3c61d053532e4841015a175306d97cf","unstructured":"yes","targets":["method_result:validate_schema#/methods/validate_schema/returns/properties/schema_version"]},
"group#1e5fb9950e021624d051d2d220a76c69f3057693bf18ef0dae46152fb1983381":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"code_schema","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"1e5fb9950e021624d051d2d220a76c69f3057693bf18ef0dae46152fb1983381","unstructured":"no","targets":["method_result:validate_schema#/methods/validate_schema/returns/properties/valid"]}
}"####,
    }
}
// End source-owned Jev field context.
