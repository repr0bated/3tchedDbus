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
    /// `workspace` always selects the verified caller's Gemma workspace.
    pub gallery_id: String,
    pub document_revision: u64,
    pub renderer_schema_hash: String,
    pub rendering_count: u64,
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
    /// Stale artifacts can be inspected but cannot be rendered or promoted.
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
        annotations_json: r####"{"version":2,"runs":[{"model":"jev-1.16.0","questions_sha256":"0a5160d4589820c736adc0a1d03bdc002aac6628ec8160ae26670c6a4ffa90a4","date":"2026-12-28","skill_sha256":"9172f9daf500d2d6a5e80401a7477bbb7112d7bab11dccc2169d16e2597a1f58"}],"categories":["identifiers_references","temporal_date_time","enumerations_sets_choice","text_markup_structured_content","quantities","compliance_privacy_grc"],"types":["record_ref","plugin_ref","digest","timestamp","version","tag_list","count"],"restricted_reasons":[],"labels":[
{"run":0,"secret":["no",30,"contents"],"personal":["no",50,"contents"],"restricted":"no","targets":["method_input:get_rendering#/methods/get_rendering/args"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_input:get_rendering#/methods/get_rendering/args/additionalProperties"]},
{"run":0,"category":0,"type":[0,910],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:get_rendering#/methods/get_rendering/args/properties/gallery_id"]},
{"run":0,"category":0,"type":[0,820],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:get_rendering#/methods/get_rendering/args/properties/rendering_id"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_input:list_galleries#/methods/list_galleries/args"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_input:list_galleries#/methods/list_galleries/args/additionalProperties"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",40,"contents"],"restricted":"no","targets":["method_input:render_schema#/methods/render_schema/args"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_input:render_schema#/methods/render_schema/args/additionalProperties"]},
{"run":0,"category":0,"type":[1,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:render_schema#/methods/render_schema/args/properties/plugin_id"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_input:validate_schema#/methods/validate_schema/args"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_input:validate_schema#/methods/validate_schema/args/additionalProperties"]},
{"run":0,"category":0,"type":[1,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:validate_schema#/methods/validate_schema/args/properties/plugin_id"]},
{"run":0,"secret":["unresolved",30,"contents"],"personal":["unresolved",30,"contents"],"restricted":"unresolved","targets":["method_result:get_rendering#/methods/get_rendering/returns"]},
{"run":0,"secret":["unresolved",20,"contents"],"personal":["unresolved",20,"contents"],"restricted":"unresolved","targets":["method_result:get_rendering#/methods/get_rendering/returns/$defs/UiSpecRecord"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:get_rendering#/methods/get_rendering/returns/$defs/UiSpecRecord/additionalProperties"]},
{"run":0,"category":0,"type":[2,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_rendering#/methods/get_rendering/returns/$defs/UiSpecRecord/properties/catalog_hash"]},
{"run":0,"category":1,"type":[3,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_rendering#/methods/get_rendering/returns/$defs/UiSpecRecord/properties/created_at"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_rendering#/methods/get_rendering/returns/$defs/UiSpecRecord/properties/id"]},
{"run":0,"category":0,"type":[4,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_rendering#/methods/get_rendering/returns/$defs/UiSpecRecord/properties/revision"]},
{"run":0,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"unresolved","targets":["method_result:get_rendering#/methods/get_rendering/returns/$defs/UiSpecRecord/properties/spec"]},
{"run":0,"category":2,"type":[5,1000],"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:get_rendering#/methods/get_rendering/returns/$defs/UiSpecRecord/properties/tags"]},
{"run":0,"category":2,"type":[5,900],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:get_rendering#/methods/get_rendering/returns/$defs/UiSpecRecord/properties/tags/items"]},
{"run":0,"category":1,"type":[3,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_rendering#/methods/get_rendering/returns/$defs/UiSpecRecord/properties/updated_at"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:get_rendering#/methods/get_rendering/returns/additionalProperties"]},
{"run":0,"category":0,"type":[0,820],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_rendering#/methods/get_rendering/returns/properties/gallery_id"]},
{"run":0,"category":2,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:get_rendering#/methods/get_rendering/returns/properties/render_admitted"]},
{"run":0,"secret":["unresolved",20,"contents"],"personal":["unresolved",20,"contents"],"restricted":"unresolved","targets":["method_result:get_rendering#/methods/get_rendering/returns/properties/rendering"]},
{"run":0,"secret":["unresolved",20,"contents"],"personal":["unresolved",20,"contents"],"restricted":"unresolved","targets":["method_result:get_rendering#/methods/get_rendering/returns/properties/rendering/anyOf/0"]},
{"run":0,"category":3,"secret":["no",10,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:get_rendering#/methods/get_rendering/returns/properties/rendering/anyOf/1"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:list_galleries#/methods/list_galleries/returns"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:list_galleries#/methods/list_galleries/returns/$defs/GalleryDescription"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:list_galleries#/methods/list_galleries/returns/$defs/GalleryDescription/additionalProperties"]},
{"run":0,"category":0,"type":[4,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:list_galleries#/methods/list_galleries/returns/$defs/GalleryDescription/properties/document_revision"]},
{"run":0,"category":0,"type":[0,860],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:list_galleries#/methods/list_galleries/returns/$defs/GalleryDescription/properties/gallery_id"]},
{"run":0,"category":0,"type":[2,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:list_galleries#/methods/list_galleries/returns/$defs/GalleryDescription/properties/renderer_schema_hash"]},
{"run":0,"category":4,"type":[6,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:list_galleries#/methods/list_galleries/returns/$defs/GalleryDescription/properties/rendering_count"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:list_galleries#/methods/list_galleries/returns/additionalProperties"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:list_galleries#/methods/list_galleries/returns/properties/galleries"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:list_galleries#/methods/list_galleries/returns/properties/galleries/items"]},
{"run":0,"secret":["unresolved",20,"contents"],"personal":["unresolved",20,"contents"],"restricted":"unresolved","targets":["method_result:render_schema#/methods/render_schema/returns"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:render_schema#/methods/render_schema/returns/additionalProperties"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:render_schema#/methods/render_schema/returns/properties/canvas_profile_id"]},
{"run":0,"category":4,"type":[6,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:render_schema#/methods/render_schema/returns/properties/field_count"]},
{"run":0,"category":4,"type":[6,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:render_schema#/methods/render_schema/returns/properties/method_count"]},
{"run":0,"category":0,"type":[1,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:render_schema#/methods/render_schema/returns/properties/plugin_id"]},
{"run":0,"category":0,"type":[2,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:render_schema#/methods/render_schema/returns/properties/renderer_schema_hash"]},
{"run":0,"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"unresolved","targets":["method_result:render_schema#/methods/render_schema/returns/properties/rendering"]},
{"run":0,"category":0,"type":[2,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:render_schema#/methods/render_schema/returns/properties/schema_hash"]},
{"run":0,"category":0,"type":[4,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:render_schema#/methods/render_schema/returns/properties/schema_version"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:validate_schema#/methods/validate_schema/returns"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:validate_schema#/methods/validate_schema/returns/additionalProperties"]},
{"run":0,"category":4,"type":[6,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:validate_schema#/methods/validate_schema/returns/properties/checked_fields"]},
{"run":0,"category":4,"type":[6,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:validate_schema#/methods/validate_schema/returns/properties/checked_methods"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:validate_schema#/methods/validate_schema/returns/properties/errors"]},
{"run":0,"category":3,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:validate_schema#/methods/validate_schema/returns/properties/errors/items"]},
{"run":0,"category":0,"type":[1,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:validate_schema#/methods/validate_schema/returns/properties/plugin_id"]},
{"run":0,"category":0,"type":[2,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:validate_schema#/methods/validate_schema/returns/properties/renderer_schema_hash"]},
{"run":0,"category":0,"type":[2,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:validate_schema#/methods/validate_schema/returns/properties/schema_hash"]},
{"run":0,"category":0,"type":[4,990],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:validate_schema#/methods/validate_schema/returns/properties/schema_version"]},
{"run":0,"category":5,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:validate_schema#/methods/validate_schema/returns/properties/valid"]}
]}"####,
    }
}
// End source-owned Jev field context.
