//! json_render plugin — GB.JsonRender.
//!
//! Runtime projection for the json-render generative UI framework.

use anyhow::Result;
use async_trait::async_trait;
use op_state::{ApplyResult, Checkpoint, DiffMetadata, PluginCapabilities, StateDiff, StatePlugin};
use op_state_store::{PluginSchema, SideEffect};
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use simd_json::OwnedValue as Value;

use super::plugin_scaffold_helpers::method_decl_from_schemars_with_output;

#[path = "json_render_application.rs"]
pub mod application;
#[path = "json_render_authoring.rs"]
pub mod authoring;
#[path = "json_render_canvas_profile.rs"]
pub mod canvas_profile;
// Import source for the generator, not the live component allowlist.
#[cfg(test)]
#[path = "json_render_catalog_v019.rs"]
mod catalog_v019;
#[path = "json_render_chat_canvas.rs"]
pub mod chat_canvas;
#[path = "json_render_gallery.rs"]
pub mod gallery;
#[path = "generated/mod.rs"]
pub mod generated;
#[path = "json_render_generation.rs"]
pub mod generation;
#[path = "json_render_methods.rs"]
pub mod methods;
#[path = "json_render_pending.rs"]
pub mod pending;
#[path = "json_render_runtime_contract.rs"]
mod runtime_contract;
#[path = "json_render_validation_bounds.rs"]
pub mod validation_bounds;

// =============================================================================
// PLUGIN ENTRY: identity and typed schema seed
// =============================================================================

const PLUGIN_NAME: &str = "json_render";
const PLUGIN_VERSION: &str = "3.3.0";
const PLUGIN_CATEGORY: &str = "software";
const PLUGIN_DESCRIPTION: &str = "json-render catalog projection — schema, specs, catalogs, renderers, actions, validation, and upstream API inventory";
const PLUGIN_DISPLAY_NAME: &str = "GB.JsonRender";
const JSON_RENDER_SOURCE_COMMIT: &str = "e2d00faeaabe2871ca18a4594a9ec39a245f9b6c";

/// Aggregate layout evidence only. No account ids, element ids, prop values,
/// state contents, timestamps, prompts or raw tool results.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct RenderMetrics {
    pub drawings: u64,
    pub elements: u64,
    pub interactive: u64,
    pub with_state: u64,
    pub single_group: u64,
    #[schemars(extend("x-opdbus-exact-json-schema" = true))]
    pub usage: std::collections::BTreeMap<String, u64>,
}

#[derive(Debug, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GeneratorReadInput {
    #[serde(default)]
    pub include_surfaces: bool,
}

/// A per-request projection of sealed surface metadata. Never written to SHM,
/// used as authority, or mixed with the gallery's reusable component definitions.
#[derive(Debug, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CanvasSurface {
    pub name: String,
    pub schema: String,
    pub goal: String,
    pub structure: Vec<String>,
    pub reads: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GeneratorRead {
    pub context: GeneratorContext,
    pub surfaces: Vec<CanvasSurface>,
}

/// SHM-owned selection, design guidance and aggregate usage.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct GeneratorContext {
    pub reference_version: String,
    pub reference_ids: Vec<String>,
    pub advice: String,
    pub reviewed_at: i64,
    pub metrics: RenderMetrics,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GeneratorUpdate {
    pub reference_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reference_ids: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub advice: Option<String>,
}

/// Runtime projection for the json-render generative UI framework.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.software.plugin.json-render.schema@v2"))]
#[schemars(extend("x-oscal-category" = "software"))]
pub struct JsonRenderState {
    /// Public, versioned UI-authoring instructions and upstream references.
    /// Immutable schema defaults; never caller state or an execution grant.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "src.software.plugin.json-render.ui-authoring@v1"))]
    pub ui_authoring: authoring::UiAuthoring,
    /// Plugin-owned generated Canvas contract checked against the active UI
    /// source. Distinct from the upstream reference inventory; no deployment claim.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "exp.software.plugin.json-render.canvas-profile@v3"))]
    pub canvas_profile: canvas_profile::CanvasProfile,
    /// The generated 3tched chat Canvas contract:
    /// what chat canvases, gallery candidates and promoted catalog entries
    /// are composed from. Local state and explicit actions; no deployment claim.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "exp.software.plugin.json-render.chat-canvas-profile@v1"))]
    pub chat_canvas_profile: chat_canvas::ChatCanvasProfile,
    /// Whole-application generator profile (UiRender / response_mode=application).
    /// Same components as chat_canvas_profile with target-pinned application actions.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "exp.software.plugin.json-render.application-profile@v1"))]
    pub application_profile: application::ApplicationProfile,
    /// Operational status of the catalog projection.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.json-render.status@v2"))]
    pub status: String,
    /// Source authority used to define this projection.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "src.software.plugin.json-render.source@v2"))]
    pub source: JsonRenderSource,
    /// Local policy for exposing json-render through D-Bus projections.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "sch.software.plugin.json-render.config@v2"))]
    pub config: JsonRenderConfig,
    /// Flat UI tree contract used by json-render specs.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "sch.software.plugin.json-render.spec-contract@v2"))]
    pub spec_contract: SpecContract,
    /// Package inventory observed from the upstream workspace.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.json-render.packages@v2"))]
    pub packages: Vec<JsonRenderPackage>,
    /// Core exported functions and schemas available to hosts.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.json-render.core-exports@v2"))]
    pub core_exports: Vec<ApiExport>,
    /// Renderer packages and their host integration surfaces.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "exp.software.plugin.json-render.renderers@v2"))]
    pub renderers: Vec<RendererSurface>,
    /// Discoverable component declarations from the sealed chat Canvas.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "exp.software.plugin.json-render.components@v2"))]
    pub components: Vec<ComponentDecl>,
    /// Actions exposed by the SvelteKit chat Canvas.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "exp.software.plugin.json-render.actions@v2"))]
    pub actions: Vec<ActionDecl>,
    /// Validation checks built into the core validation module.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.json-render.validation-checks@v2"))]
    pub validation_checks: Vec<NamedCapability>,
    /// Built-in and custom directive vocabulary.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.json-render.directives@v2"))]
    pub directives: Vec<NamedCapability>,
    /// Durable active-catalog revision from Cozo gallery (OD-93). Zero until
    /// the bridge projects promoted entries into this state.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.json-render.catalog-revision@v1"))]
    pub catalog_revision: u64,
    /// Names of promoted active-catalog entries for normal chat composition.
    #[serde(default)]
    #[schemars(
        extend("x-oscal-subid" = "obs.software.plugin.json-render.active-catalog-names@v1")
    )]
    pub active_catalog_entry_names: Vec<String>,
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.json-render.generator-context@v1"))]
    pub generator_context: GeneratorContext,
}

/// Source provenance for this plugin's curated json-render model.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "src.software.plugin.json-render.source.schema@v2"))]
pub struct JsonRenderSource {
    /// Documentation home page.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "src.software.plugin.json-render.source-docs@v2"))]
    pub docs_url: String,
    /// Upstream repository URL.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "src.software.plugin.json-render.source-repository@v2"))]
    pub repository_url: String,
    /// Upstream commit inspected for package and API inventory.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "src.software.plugin.json-render.source-commit@v2"))]
    pub commit: String,
    /// Short source summary.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.json-render.source-summary@v2"))]
    pub summary: String,
}

impl Default for JsonRenderSource {
    fn default() -> Self {
        Self {
            docs_url: "https://json-render.dev/docs".to_string(),
            repository_url: "https://github.com/vercel-labs/json-render".to_string(),
            commit: JSON_RENDER_SOURCE_COMMIT.to_string(),
            summary: "Manifest-pinned upstream reference catalog. Catalog presence does not claim that a component is implemented by the deployed UI.".to_string(),
        }
    }
}

/// Local D-Bus projection policy for json-render.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.software.plugin.json-render.config.schema@v2"))]
#[serde(deny_unknown_fields)]
pub struct JsonRenderConfig {
    /// Allow catalog metadata to be exposed through D-Bus.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.plugin.json-render.config-catalog-exposure@v2"))]
    pub expose_catalog: bool,
    /// Allow prompt-building metadata to be exposed through D-Bus.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.plugin.json-render.config-prompt-exposure@v2"))]
    pub expose_prompt_surface: bool,
    /// Default schema export mode.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.plugin.json-render.config-schema-mode@v2"))]
    pub schema_mode: JsonSchemaMode,
    /// Default renderer target for UI projection previews.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.plugin.json-render.config-renderer@v2"))]
    pub default_renderer: RendererTarget,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum JsonSchemaMode {
    Standard,
    Strict,
}

impl Default for JsonSchemaMode {
    fn default() -> Self {
        Self::Strict
    }
}

/// Sole framework target for the catalog-driven UI generator.
/// Specs are rendered by `@json-render/svelte` inside a SvelteKit (Svelte 5) app.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum RendererTarget {
    // kebab-case would spell this "svelte-kit"; the renderer id, config value
    // and tests are "sveltekit". A mismatch fails every bridge start with
    // "action references an absent renderer".
    #[serde(rename = "sveltekit")]
    SvelteKit,
}

impl Default for RendererTarget {
    fn default() -> Self {
        Self::SvelteKit
    }
}

impl Default for JsonRenderConfig {
    fn default() -> Self {
        Self {
            expose_catalog: true,
            expose_prompt_surface: true,
            schema_mode: JsonSchemaMode::Strict,
            default_renderer: RendererTarget::SvelteKit,
        }
    }
}

/// json-render spec grammar at the shape level.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.software.plugin.json-render.spec.schema@v2"))]
pub struct SpecContract {
    /// Required root element key.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "sch.software.plugin.json-render.spec-root@v2"))]
    pub root_field: String,
    /// Required elements map.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "sch.software.plugin.json-render.spec-elements@v2"))]
    pub elements_field: String,
    /// Optional initial state field.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "sch.software.plugin.json-render.spec-state@v2"))]
    pub state_field: String,
    /// UI element fields recognized by core.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "sch.software.plugin.json-render.element-fields@v2"))]
    pub element_fields: Vec<String>,
    /// Supported JSON Patch operations for streaming edits.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "sch.software.plugin.json-render.patch-ops@v2"))]
    pub patch_ops: Vec<String>,
}

impl Default for SpecContract {
    fn default() -> Self {
        Self {
            root_field: "root".to_string(),
            elements_field: "elements".to_string(),
            state_field: "state".to_string(),
            element_fields: vec![
                "type".to_string(),
                "props".to_string(),
                "children".to_string(),
                "visible".to_string(),
                "on".to_string(),
                "repeat".to_string(),
            ],
            patch_ops: vec![
                "add".to_string(),
                "remove".to_string(),
                "replace".to_string(),
                "move".to_string(),
                "copy".to_string(),
                "test".to_string(),
            ],
        }
    }
}

/// Upstream package inventory item.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "obs.software.plugin.json-render.package.schema@v2"))]
pub struct JsonRenderPackage {
    /// Workspace folder name.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.json-render.package-folder@v2"))]
    pub folder: String,
    /// npm package name.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.json-render.package-name@v2"))]
    pub package_name: String,
    /// Package version observed upstream.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.json-render.package-version@v2"))]
    pub version: String,
    /// Package role in the json-render system.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.json-render.package-role@v2"))]
    pub role: String,
}

/// Public API export or host method.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "obs.software.plugin.json-render.api-export.schema@v2"))]
pub struct ApiExport {
    /// Exported symbol.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.json-render.api-export-name@v2"))]
    pub name: String,
    /// Package or module that owns this symbol.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.json-render.api-export-package@v2"))]
    pub package: String,
    /// Export kind.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.json-render.api-export-kind@v2"))]
    pub kind: String,
    /// Operational category.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.json-render.api-export-category@v2"))]
    pub category: String,
}

/// Renderer package surface.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "exp.software.plugin.json-render.renderer.schema@v2"))]
pub struct RendererSurface {
    /// Renderer identifier.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "exp.software.plugin.json-render.renderer-id@v2"))]
    pub id: String,
    /// Package providing this renderer.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "exp.software.plugin.json-render.renderer-package@v2"))]
    pub package_name: String,
    /// Render target.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "exp.software.plugin.json-render.renderer-target@v2"))]
    pub target: String,
    /// Important exported host methods.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "exp.software.plugin.json-render.renderer-exports@v2"))]
    pub exports: Vec<String>,
}

/// Catalog component declaration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "exp.software.plugin.json-render.component.schema@v2"))]
pub struct ComponentDecl {
    /// Component name.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "exp.software.plugin.json-render.component-name@v2"))]
    pub name: String,
    /// Component category.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "exp.software.plugin.json-render.component-category@v2"))]
    pub category: String,
    /// Required or commonly used props.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "exp.software.plugin.json-render.component-props@v2"))]
    pub props: Vec<String>,
    /// Exact Draft 7 schema generated from the component
    /// declaration. This structured value is the validation/export authority.
    pub props_schema: JsonValue,
    /// Named child slots accepted by the component.
    #[serde(default)]
    pub slots: Vec<String>,
    /// Supported event names.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "exp.software.plugin.json-render.component-events@v2"))]
    pub events: Vec<String>,
    /// Human-readable description.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "exp.software.plugin.json-render.component-description@v2"))]
    pub description: String,
}

/// Runtime action declaration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "exp.software.plugin.json-render.action.schema@v2"))]
pub struct ActionDecl {
    /// Action name.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "exp.software.plugin.json-render.action-name@v2"))]
    pub name: String,
    /// Action parameter names.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "exp.software.plugin.json-render.action-params@v2"))]
    pub params: Vec<String>,
    /// Exact parameter schema for this built-in action.
    pub params_schema: JsonValue,
    /// Renderer targets whose pinned provider implements this action.
    pub renderers: Vec<RendererTarget>,
    /// Whether the action mutates state.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "exp.software.plugin.json-render.action-mutates-state@v2"))]
    pub mutates_state: bool,
    /// Human-readable description.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "exp.software.plugin.json-render.action-description@v2"))]
    pub description: String,
}

/// Named capability for validation, directives, and feature inventories.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "obs.software.plugin.json-render.capability.schema@v2"))]
pub struct NamedCapability {
    /// Capability name.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.json-render.capability-name@v2"))]
    pub name: String,
    /// Capability category.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.json-render.capability-category@v2"))]
    pub category: String,
    /// Short description.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.json-render.capability-description@v2"))]
    pub description: String,
}

/// D-Bus method surface exposed by this state plugin.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "exp.software.plugin.json-render.method.schema@v2"))]
pub struct MethodSurface {
    /// D-Bus method name.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "exp.software.plugin.json-render.method-name@v2"))]
    pub name: String,
    /// Read or mutation side effect.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "exp.software.plugin.json-render.method-side-effect@v2"))]
    pub side_effect: String,
    /// Required capability.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "exp.software.plugin.json-render.method-capability@v2"))]
    pub required_capability: String,
    /// Stable OSCAL subid for the method.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "exp.software.plugin.json-render.method-subid@v2"))]
    pub subid: String,
    /// Whether current persisted policy permits this method's metadata surface.
    pub available: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EmptyJsonRenderInput {}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SetJsonRenderConfigInput {
    pub config: JsonRenderConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ComponentLookupInput {
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PackageLookupInput {
    pub package_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SpecValidationInput {
    pub spec: JsonValue,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SchemaExportInput {
    #[serde(default)]
    pub mode: Option<JsonSchemaMode>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PromptMode {
    Standalone,
    Inline,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PromptSurfaceInput {
    #[serde(default)]
    pub mode: Option<PromptMode>,
    #[serde(default)]
    pub custom_rules: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct HealthOutput {
    pub status: String,
    pub package_count: usize,
    pub component_count: usize,
    pub action_count: usize,
    pub source_commit: String,
    pub catalog_kind: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ConfigOutput {
    pub config: JsonRenderConfig,
    pub revision: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SetConfigOutput {
    pub config: JsonRenderConfig,
    pub changed: bool,
    pub revision: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ToolsOutput {
    pub tools: Vec<MethodSurface>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct PackagesOutput {
    pub packages: Vec<JsonRenderPackage>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct PackageOutput {
    pub package: Option<JsonRenderPackage>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ComponentsOutput {
    pub components: Vec<ComponentDecl>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ComponentOutput {
    pub component: Option<ComponentDecl>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ActionsOutput {
    pub actions: Vec<ActionDecl>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct CoreExportsOutput {
    pub exports: Vec<ApiExport>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct RenderersOutput {
    pub renderers: Vec<RendererSurface>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SpecContractOutput {
    pub spec_contract: SpecContract,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ValidationResultOutput {
    pub valid: bool,
    pub issues: Vec<String>,
    pub checked_elements: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SchemaExportOutput {
    pub mode: JsonSchemaMode,
    pub schema: JsonValue,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct PromptSurfaceOutput {
    pub mode: PromptMode,
    pub renderer: RendererTarget,
    pub prompt: String,
}

impl Default for JsonRenderState {
    fn default() -> Self {
        let chat_canvas_profile = chat_canvas::ChatCanvasProfile::default();
        Self {
            ui_authoring: authoring::UiAuthoring::default(),
            canvas_profile: canvas_profile::CanvasProfile::default(),
            components: chat_canvas_profile.components.clone(),
            actions: chat_canvas_profile.actions.clone(),
            chat_canvas_profile,
            application_profile: application::ApplicationProfile::default(),
            status: "catalog_snapshot".to_string(),
            source: JsonRenderSource::default(),
            config: JsonRenderConfig::default(),
            spec_contract: SpecContract::default(),
            packages: default_packages(),
            core_exports: default_core_exports(),
            renderers: default_renderers(),
            validation_checks: default_validation_checks(),
            directives: default_directives(),
            catalog_revision: 0,
            active_catalog_entry_names: Vec::new(),
            generator_context: GeneratorContext::default(),
        }
    }
}

// =============================================================================
// PLUGIN BODY: D-Bus-backed behavior only
// =============================================================================

pub struct JsonRenderPlugin;

impl Default for JsonRenderPlugin {
    fn default() -> Self {
        Self
    }
}

impl JsonRenderPlugin {
    pub fn new() -> Self {
        Self
    }

    pub(crate) fn current_state() -> JsonRenderState {
        JsonRenderState::default()
    }
}

#[async_trait]
impl StatePlugin for JsonRenderPlugin {
    fn name(&self) -> &str {
        PLUGIN_NAME
    }

    fn version(&self) -> &str {
        PLUGIN_VERSION
    }

    fn schema(&self) -> Option<PluginSchema> {
        Some(json_render_schema().subsidiary(|capability| matches!(capability, "json_render.read")))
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
            state_snapshot: simd_json::serde::to_owned_value(Self::current_state())?,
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

/// Derived `json_render` schema from the typed [`JsonRenderState`] struct via schemars.
pub(crate) fn json_render_schema() -> PluginSchema {
    let root = serde_json::to_value(schemars::schema_for!(JsonRenderState))
        .expect("schemars schema serializes to JSON");
    let mut schema = super::schemars_adapter::plugin_schema_from_json(
        PLUGIN_NAME,
        PLUGIN_VERSION,
        PLUGIN_DESCRIPTION,
        &root,
    );
    schema.category = PLUGIN_CATEGORY.to_string();
    schema.display_name = Some(PLUGIN_DISPLAY_NAME.to_string());
    let state = simd_json::serde::to_owned_value(&JsonRenderState::default())
        .expect("JsonRenderState default serializes");
    super::schemars_adapter::apply_state_defaults(&mut schema, &state);
    for field in ["ui_authoring", "chat_canvas_profile", "application_profile", "components", "actions", "generator_context"] {
        schema.fields.get_mut(field).expect("declared rendering contract").read_only = true;
    }

    // Add methods
    schema.methods.insert(
        "get_config".to_string(),
        method_decl_from_schemars_with_output::<EmptyJsonRenderInput, ConfigOutput>(
            "get_config",
            SideEffect::Read,
            true,
            "json_render.read",
            "obs.software.plugin.json-render.config.get@v2",
        ),
    );
    schema.methods.insert(
        "set_config".to_string(),
        method_decl_from_schemars_with_output::<SetJsonRenderConfigInput, SetConfigOutput>(
            "set_config",
            SideEffect::Mutation,
            false,
            "json_render.invoke",
            "mut.software.plugin.json-render.config.set@v2",
        ),
    );
    schema.methods.insert(
        "get_health".to_string(),
        method_decl_from_schemars_with_output::<EmptyJsonRenderInput, HealthOutput>(
            "get_health",
            SideEffect::Read,
            true,
            "json_render.read",
            "obs.software.plugin.json-render.health@v2",
        ),
    );
    schema.methods.insert(
        "list_tools".to_string(),
        method_decl_from_schemars_with_output::<EmptyJsonRenderInput, ToolsOutput>(
            "list_tools",
            SideEffect::Read,
            true,
            "json_render.read",
            "obs.software.plugin.json-render.tool.list@v2",
        ),
    );
    schema.methods.insert(
        "list_packages".to_string(),
        method_decl_from_schemars_with_output::<EmptyJsonRenderInput, PackagesOutput>(
            "list_packages",
            SideEffect::Read,
            true,
            "json_render.read",
            "obs.software.plugin.json-render.package.list@v2",
        ),
    );
    schema.methods.insert(
        "get_package".to_string(),
        method_decl_from_schemars_with_output::<PackageLookupInput, PackageOutput>(
            "get_package",
            SideEffect::Read,
            true,
            "json_render.read",
            "obs.software.plugin.json-render.package.get@v2",
        ),
    );
    schema.methods.insert(
        "list_components".to_string(),
        method_decl_from_schemars_with_output::<EmptyJsonRenderInput, ComponentsOutput>(
            "list_components",
            SideEffect::Read,
            true,
            "json_render.read",
            "obs.software.plugin.json-render.component.list@v2",
        ),
    );
    schema.methods.insert(
        "get_component_schema".to_string(),
        method_decl_from_schemars_with_output::<ComponentLookupInput, ComponentOutput>(
            "get_component_schema",
            SideEffect::Read,
            true,
            "json_render.read",
            "obs.software.plugin.json-render.component.get@v2",
        ),
    );
    schema.methods.insert(
        "list_actions".to_string(),
        method_decl_from_schemars_with_output::<EmptyJsonRenderInput, ActionsOutput>(
            "list_actions",
            SideEffect::Read,
            true,
            "json_render.read",
            "obs.software.plugin.json-render.action.list@v2",
        ),
    );
    schema.methods.insert(
        "list_core_exports".to_string(),
        method_decl_from_schemars_with_output::<EmptyJsonRenderInput, CoreExportsOutput>(
            "list_core_exports",
            SideEffect::Read,
            true,
            "json_render.read",
            "obs.software.plugin.json-render.core-export.list@v2",
        ),
    );
    schema.methods.insert(
        "list_renderers".to_string(),
        method_decl_from_schemars_with_output::<EmptyJsonRenderInput, RenderersOutput>(
            "list_renderers",
            SideEffect::Read,
            true,
            "json_render.read",
            "obs.software.plugin.json-render.renderer.list@v2",
        ),
    );
    schema.methods.insert(
        "get_spec_schema".to_string(),
        method_decl_from_schemars_with_output::<EmptyJsonRenderInput, SchemaExportOutput>(
            "get_spec_schema",
            SideEffect::Read,
            true,
            "json_render.read",
            "obs.software.plugin.json-render.spec.get@v2",
        ),
    );
    schema.methods.insert(
        "validate_spec".to_string(),
        method_decl_from_schemars_with_output::<SpecValidationInput, ValidationResultOutput>(
            "validate_spec",
            SideEffect::Read,
            true,
            "json_render.read",
            "obs.software.plugin.json-render.spec.validate@v2",
        ),
    );
    schema.methods.insert(
        "export_json_schema".to_string(),
        method_decl_from_schemars_with_output::<SchemaExportInput, SchemaExportOutput>(
            "export_json_schema",
            SideEffect::Read,
            true,
            "json_render.read",
            "obs.software.plugin.json-render.schema.export@v2",
        ),
    );
    schema.methods.insert(
        "build_prompt_surface".to_string(),
        method_decl_from_schemars_with_output::<PromptSurfaceInput, PromptSurfaceOutput>(
            "build_prompt_surface",
            SideEffect::Read,
            true,
            "json_render.read",
            "obs.software.plugin.json-render.prompt.build@v2",
        ),
    );

    schema.methods.insert(
        "get_generator_context".into(),
        method_decl_from_schemars_with_output::<GeneratorReadInput, GeneratorRead>(
            "get_generator_context", SideEffect::Read, true, "json_render.read",
            "obs.software.plugin.json-render.generator.get@v1",
        ),
    );
    schema.methods.insert(
        "set_generator_context".into(),
        method_decl_from_schemars_with_output::<GeneratorUpdate, GeneratorContext>(
            "set_generator_context", SideEffect::Mutation, false, "json_render.invoke",
            "mut.software.plugin.json-render.generator.set@v1",
        ),
    );
    gallery::declare_methods(&mut schema);
    schema.capabilities.insert(
        "json_render.read".to_string(),
        op_state_store::CapabilityDecl {
            id: "json_render.read".to_string(),
            description: "Grants: get_config, get_generator_context, get_health, list_tools, list_packages, get_package, list_components, get_component_schema, list_actions, list_core_exports, list_renderers, get_spec_schema, validate_spec, export_json_schema, build_prompt_surface.".to_string(),
        },
    );
    schema.capabilities.insert(
        "json_render.invoke".to_string(),
        op_state_store::CapabilityDecl {
            id: "json_render.invoke".to_string(),
            description: "Grants: set_config, set_generator_context (bound control-plane service only).".to_string(),
        },
    );

    // The local exposure policy and source pin are themselves public
    // metadata. Catalog and prompt material remains behind the plugin's
    // runtime configuration and method surface rather than being streamed
    // unconditionally.
    schema.public_state.paths = vec![
        "/status".to_string(),
        "/source".to_string(),
        "/config".to_string(),
    ];

    schema
}

fn default_packages() -> Vec<JsonRenderPackage> {
    [
        (
            "core",
            "@json-render/core",
            "0.19.0",
            "schema, catalog, spec, validation, stream, diff, merge, prompt core",
        ),
        (
            "svelte",
            "@json-render/svelte",
            "0.19.0",
            "SvelteKit / Svelte 5 renderer, registry, providers",
        ),
        (
            "shadcn-svelte",
            "@json-render/shadcn-svelte",
            "0.19.0",
            "SvelteKit shadcn catalog",
        ),
        (
            "directives",
            "@json-render/directives",
            "0.19.0",
            "pre-built directive pack",
        ),
        (
            "codegen",
            "@json-render/codegen",
            "0.19.0",
            "code generation utilities",
        ),
        (
            "devtools",
            "@json-render/devtools",
            "0.19.0",
            "framework-agnostic devtools",
        ),
        (
            "devtools-svelte",
            "@json-render/devtools-svelte",
            "0.19.0",
            "SvelteKit / Svelte devtools adapter",
        ),
        (
            "yaml",
            "@json-render/yaml",
            "0.19.0",
            "YAML wire format and streaming edits",
        ),
    ]
    .into_iter()
    .map(|(folder, package_name, version, role)| JsonRenderPackage {
        folder: folder.to_string(),
        package_name: package_name.to_string(),
        version: version.to_string(),
        role: role.to_string(),
    })
    .collect()
}

fn default_core_exports() -> Vec<ApiExport> {
    [
        ("defineSchema", "@json-render/core", "function", "schema"),
        ("defineCatalog", "@json-render/core", "function", "catalog"),
        ("buildUserPrompt", "@json-render/core", "function", "prompt"),
        (
            "resolveDynamicValue",
            "@json-render/core",
            "function",
            "state",
        ),
        ("getByPath", "@json-render/core", "function", "state"),
        ("setByPath", "@json-render/core", "function", "state"),
        ("addByPath", "@json-render/core", "function", "state"),
        ("removeByPath", "@json-render/core", "function", "state"),
        ("createStateStore", "@json-render/core", "function", "state"),
        (
            "evaluateVisibility",
            "@json-render/core",
            "function",
            "visibility",
        ),
        (
            "conditionUsesItemScope",
            "@json-render/core",
            "function",
            "visibility",
        ),
        (
            "splitRepeatVisibility",
            "@json-render/core",
            "function",
            "visibility",
        ),
        ("resolvePropValue", "@json-render/core", "function", "props"),
        (
            "resolveElementProps",
            "@json-render/core",
            "function",
            "props",
        ),
        ("resolveBindings", "@json-render/core", "function", "props"),
        (
            "resolveActionParam",
            "@json-render/core",
            "function",
            "props",
        ),
        (
            "defineDirective",
            "@json-render/core",
            "function",
            "directives",
        ),
        (
            "createDirectiveRegistry",
            "@json-render/core",
            "function",
            "directives",
        ),
        (
            "findDirective",
            "@json-render/core",
            "function",
            "directives",
        ),
        ("resolveAction", "@json-render/core", "function", "actions"),
        ("executeAction", "@json-render/core", "function", "actions"),
        (
            "interpolateString",
            "@json-render/core",
            "function",
            "actions",
        ),
        (
            "runValidationCheck",
            "@json-render/core",
            "function",
            "validation",
        ),
        (
            "runValidation",
            "@json-render/core",
            "function",
            "validation",
        ),
        (
            "validateSpec",
            "@json-render/core",
            "function",
            "spec-validation",
        ),
        (
            "autoFixSpec",
            "@json-render/core",
            "function",
            "spec-validation",
        ),
        (
            "formatSpecIssues",
            "@json-render/core",
            "function",
            "spec-validation",
        ),
        (
            "parseSpecStreamLine",
            "@json-render/core",
            "function",
            "streaming",
        ),
        (
            "applySpecStreamPatch",
            "@json-render/core",
            "function",
            "streaming",
        ),
        (
            "applySpecPatch",
            "@json-render/core",
            "function",
            "streaming",
        ),
        ("nestedToFlat", "@json-render/core", "function", "streaming"),
        (
            "compileSpecStream",
            "@json-render/core",
            "function",
            "streaming",
        ),
        (
            "createSpecStreamCompiler",
            "@json-render/core",
            "function",
            "streaming",
        ),
        (
            "createMixedStreamParser",
            "@json-render/core",
            "function",
            "streaming",
        ),
        (
            "createJsonRenderTransform",
            "@json-render/core",
            "function",
            "streaming",
        ),
        (
            "pipeJsonRender",
            "@json-render/core",
            "function",
            "streaming",
        ),
        ("deepMergeSpec", "@json-render/core", "function", "merge"),
        ("diffToPatches", "@json-render/core", "function", "diff"),
    ]
    .into_iter()
    .map(|(name, package, kind, category)| ApiExport {
        name: name.to_string(),
        package: package.to_string(),
        kind: kind.to_string(),
        category: category.to_string(),
    })
    .collect()
}

fn default_renderers() -> Vec<RendererSurface> {
    [(
        "sveltekit",
        "@json-render/svelte",
        "SvelteKit",
        vec![
            "defineRegistry",
            "JsonUIProvider",
            "Renderer",
            "buildSpecFromParts",
        ],
    )]
    .into_iter()
    .map(|(id, package_name, target, exports)| RendererSurface {
        id: id.to_string(),
        package_name: package_name.to_string(),
        target: target.to_string(),
        exports: exports.into_iter().map(str::to_string).collect(),
    })
    .collect()
}

fn default_validation_checks() -> Vec<NamedCapability> {
    [
        ("required", "validation", "Require non-empty values."),
        ("email", "validation", "Validate email address shape."),
        ("minLength", "validation", "Require minimum string length."),
        ("maxLength", "validation", "Require maximum string length."),
        (
            "pattern",
            "validation",
            "Validate against a regular expression.",
        ),
        ("min", "validation", "Require minimum numeric value."),
        ("max", "validation", "Require maximum numeric value."),
        ("numeric", "validation", "Require numeric input."),
        ("url", "validation", "Validate URL shape."),
        (
            "matches",
            "validation",
            "Require equality with another value.",
        ),
        ("equalTo", "validation", "Alias for cross-field equality."),
        (
            "lessThan",
            "validation",
            "Require value less than another value.",
        ),
        (
            "greaterThan",
            "validation",
            "Require value greater than another value.",
        ),
    ]
    .into_iter()
    .map(|(name, category, description)| NamedCapability {
        name: name.to_string(),
        category: category.to_string(),
        description: description.to_string(),
    })
    .collect()
}

fn default_directives() -> Vec<NamedCapability> {
    [
        ("$state", "built-in-prop", "Resolve a value from state."),
        (
            "$item",
            "built-in-prop",
            "Resolve a value from the current repeat item.",
        ),
        (
            "$bindState",
            "built-in-prop",
            "Create a two-way state binding.",
        ),
    ]
    .into_iter()
    .map(|(name, category, description)| NamedCapability {
        name: name.to_string(),
        category: category.to_string(),
        description: description.to_string(),
    })
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state_plugins::common::oscal::validate_subid;
    use serde_json::Value as JVal;

    fn collect_subids(value: &JVal, out: &mut Vec<String>) {
        if let Some(obj) = value.as_object() {
            if let Some(JVal::String(subid)) = obj.get("x-oscal-subid") {
                out.push(subid.clone());
            }
            for v in obj.values() {
                collect_subids(v, out);
            }
        }
        if let Some(arr) = value.as_array() {
            for v in arr {
                collect_subids(v, out);
            }
        }
    }

    #[test]
    fn all_subids_are_valid() {
        let root = serde_json::to_value(schemars::schema_for!(JsonRenderState))
            .expect("schemars schema serializes to JSON");
        let mut subids = Vec::new();
        collect_subids(&root, &mut subids);
        assert!(!subids.is_empty(), "expected at least one subid");
        for subid in subids {
            validate_subid(&subid).unwrap_or_else(|error| panic!("invalid subid {subid}: {error}"));
        }
    }

    #[test]
    fn schema_declares_expected_methods() {
        let schema = json_render_schema();
        for method in [
            "get_config",
            "set_config",
            "get_generator_context",
            "set_generator_context",
            "get_health",
            "list_tools",
            "list_packages",
            "get_package",
            "list_components",
            "get_component_schema",
            "list_actions",
            "list_core_exports",
            "list_renderers",
            "get_spec_schema",
            "validate_spec",
            "export_json_schema",
            "build_prompt_surface",
        ] {
            assert!(
                schema.methods.contains_key(method),
                "missing method {method}"
            );
        }
    }
}

inventory::submit! {
    crate::default_registry::PluginReg::new(PLUGIN_NAME, |_ctx| std::sync::Arc::new(JsonRenderPlugin::new()))
}

// Source-owned Jev field context. Candidate classifications require review.
inventory::submit! {
    op_blob::field_context::PluginFieldContexts {
        plugin_id: "json_render",
        contract_sha256: "3ac1c21554e7269658411df12260bb09d66084de2318d6263e88dc141bf66017",
        annotations_json: r####"{"version":2,"runs":[{"model":"jev-1.16.0","questions_sha256":"0a5160d4589820c736adc0a1d03bdc002aac6628ec8160ae26670c6a4ffa90a4","date":"2026-12-28","skill_sha256":"9172f9daf500d2d6a5e80401a7477bbb7112d7bab11dccc2169d16e2597a1f58"}],"categories":["enumerations_sets_choice","text_markup_structured_content","identifiers_references","quantities","devops_cloud_sre","ai_search_analytics","temporal_date_time","observability_audit_governance","coding_vcs_software_architecture","workflow_distributed_systems_orchestration","networking_infrastructure_systems"],"types":["enum","record_ref","name","cursor","explanation","code","version","prompt","digest","timestamp","actor_ref","schema_ref","count","git_oid","symbol_ref","method_ref","capability_ref","config_key","display_text","limit","repo_ref","uri","resource_path","file_path"],"restricted_reasons":["recorded_content","personal"],"labels":[
{"run":0,"secret":["unresolved",20,"contents"],"personal":["unresolved",40,"contents"],"restricted":"unresolved","targets":["method_input:build_prompt_surface#/methods/build_prompt_surface/args"]},
{"run":0,"category":0,"type":[0,970],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:build_prompt_surface#/methods/build_prompt_surface/args/$defs/PromptMode","method_result:build_prompt_surface#/methods/build_prompt_surface/returns/$defs/PromptMode"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_input:build_prompt_surface#/methods/build_prompt_surface/args/additionalProperties"]},
{"run":0,"secret":["unresolved",20,"contents"],"personal":["unresolved",30,"contents"],"restricted":"unresolved","targets":["method_input:build_prompt_surface#/methods/build_prompt_surface/args/properties/custom_rules"]},
{"run":0,"category":1,"secret":["no",20,"model"],"personal":["no",30,"model"],"restricted":"unresolved","targets":["method_input:build_prompt_surface#/methods/build_prompt_surface/args/properties/custom_rules/items"]},
{"run":0,"category":0,"type":[0,970],"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:build_prompt_surface#/methods/build_prompt_surface/args/properties/mode"]},
{"run":0,"category":0,"type":[0,960],"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:build_prompt_surface#/methods/build_prompt_surface/args/properties/mode/anyOf/0"]},
{"run":0,"category":0,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:build_prompt_surface#/methods/build_prompt_surface/args/properties/mode/anyOf/1"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",60,"contents"],"restricted":"no","targets":["method_input:delete_candidate#/methods/delete_candidate/args"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_input:delete_candidate#/methods/delete_candidate/args/additionalProperties"]},
{"run":0,"category":2,"type":[1,900],"secret":["no",20,"panel"],"personal":["no",430,"panel"],"restricted":"no","targets":["method_input:delete_candidate#/methods/delete_candidate/args/properties/candidate_id"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_input:export_json_schema#/methods/export_json_schema/args"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:export_json_schema#/methods/export_json_schema/args/$defs/JsonSchemaMode","method_input:set_config#/methods/set_config/args/$defs/JsonSchemaMode","method_result:export_json_schema#/methods/export_json_schema/returns/$defs/JsonSchemaMode","method_result:get_config#/methods/get_config/returns/$defs/JsonSchemaMode","method_result:get_spec_schema#/methods/get_spec_schema/returns/$defs/JsonSchemaMode","method_result:set_config#/methods/set_config/returns/$defs/JsonSchemaMode"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_input:export_json_schema#/methods/export_json_schema/args/additionalProperties"]},
{"run":0,"category":0,"type":[0,990],"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_input:export_json_schema#/methods/export_json_schema/args/properties/mode"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_input:export_json_schema#/methods/export_json_schema/args/properties/mode/anyOf/0"]},
{"run":0,"category":0,"type":[0,740],"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:export_json_schema#/methods/export_json_schema/args/properties/mode/anyOf/1"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",60,"contents"],"restricted":"no","targets":["method_input:get_candidate#/methods/get_candidate/args"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",40,"schema"],"restricted":"no","targets":["method_input:get_candidate#/methods/get_candidate/args/additionalProperties"]},
{"run":0,"category":2,"type":[1,780],"secret":["no",10,"panel"],"personal":["no",700,"panel"],"restricted":"no","targets":["method_input:get_candidate#/methods/get_candidate/args/properties/candidate_id"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_input:get_catalog_entry#/methods/get_catalog_entry/args"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_input:get_catalog_entry#/methods/get_catalog_entry/args/additionalProperties"]},
{"run":0,"category":2,"type":[1,870],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:get_catalog_entry#/methods/get_catalog_entry/args/properties/entry_id"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:get_component_schema#/methods/get_component_schema/args"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_input:get_component_schema#/methods/get_component_schema/args/additionalProperties"]},
{"run":0,"category":2,"type":[2,750],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:get_component_schema#/methods/get_component_schema/args/properties/name"]},
{"run":0,"secret":["no",40,"contents"],"personal":["no",40,"contents"],"restricted":"no","targets":["method_input:get_config#/methods/get_config/args"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_input:get_config#/methods/get_config/args/additionalProperties"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",90,"contents"],"restricted":"no","targets":["method_input:get_generator_context#/methods/get_generator_context/args"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_input:get_generator_context#/methods/get_generator_context/args/additionalProperties"]},
{"run":0,"category":0,"secret":["no",10,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:get_generator_context#/methods/get_generator_context/args/properties/include_surfaces"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_input:get_health#/methods/get_health/args"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_input:get_health#/methods/get_health/args/additionalProperties"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:get_package#/methods/get_package/args"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_input:get_package#/methods/get_package/args/additionalProperties"]},
{"run":0,"category":2,"type":[2,990],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:get_package#/methods/get_package/args/properties/package_name"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_input:get_spec_schema#/methods/get_spec_schema/args"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_input:get_spec_schema#/methods/get_spec_schema/args/additionalProperties"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_input:list_actions#/methods/list_actions/args"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_input:list_actions#/methods/list_actions/args/additionalProperties"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",50,"contents"],"restricted":"no","targets":["method_input:list_candidates#/methods/list_candidates/args"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",40,"schema"],"restricted":"no","targets":["method_input:list_candidates#/methods/list_candidates/args/additionalProperties"]},
{"run":0,"category":2,"type":[3,990],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:list_candidates#/methods/list_candidates/args/properties/before"]},
{"run":0,"category":3,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:list_candidates#/methods/list_candidates/args/properties/limit"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_input:list_catalog#/methods/list_catalog/args"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_input:list_catalog#/methods/list_catalog/args/additionalProperties"]},
{"run":0,"category":2,"type":[3,820],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:list_catalog#/methods/list_catalog/args/properties/before"]},
{"run":0,"category":0,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:list_catalog#/methods/list_catalog/args/properties/include_retired"]},
{"run":0,"category":3,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:list_catalog#/methods/list_catalog/args/properties/limit"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:list_components#/methods/list_components/args"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_input:list_components#/methods/list_components/args/additionalProperties"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:list_core_exports#/methods/list_core_exports/args"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_input:list_core_exports#/methods/list_core_exports/args/additionalProperties"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:list_packages#/methods/list_packages/args"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_input:list_packages#/methods/list_packages/args/additionalProperties"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_input:list_renderers#/methods/list_renderers/args"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_input:list_renderers#/methods/list_renderers/args/additionalProperties"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_input:list_tools#/methods/list_tools/args"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_input:list_tools#/methods/list_tools/args/additionalProperties"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",40,"contents"],"restricted":"no","targets":["method_input:promote_candidate#/methods/promote_candidate/args"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_input:promote_candidate#/methods/promote_candidate/args/additionalProperties"]},
{"run":0,"category":2,"type":[1,770],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:promote_candidate#/methods/promote_candidate/args/properties/candidate_id"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_input:retire_catalog_entry#/methods/retire_catalog_entry/args"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_input:retire_catalog_entry#/methods/retire_catalog_entry/args/additionalProperties"]},
{"run":0,"category":2,"type":[1,920],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:retire_catalog_entry#/methods/retire_catalog_entry/args/properties/entry_id"]},
{"run":0,"category":1,"type":[4,1000],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:retire_catalog_entry#/methods/retire_catalog_entry/args/properties/reason"]},
{"run":0,"secret":["unresolved",30,"contents"],"personal":["unresolved",50,"contents"],"restricted":"unresolved","targets":["method_input:save_candidate#/methods/save_candidate/args"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",40,"schema"],"restricted":"no","targets":["method_input:save_candidate#/methods/save_candidate/args/additionalProperties"]},
{"run":0,"category":1,"type":[5,740],"secret":["no",20,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:save_candidate#/methods/save_candidate/args/properties/compiled_output"]},
{"run":0,"secret":["unresolved",20,"contents"],"personal":["unresolved",70,"contents"],"restricted":"unresolved","targets":["method_input:save_candidate#/methods/save_candidate/args/properties/cozo_relations"]},
{"run":0,"secret":["unresolved",30,"contents"],"personal":["unresolved",240,"contents"],"restricted":"unresolved","targets":["method_input:save_candidate#/methods/save_candidate/args/properties/cozo_relations/additionalProperties"]},
{"run":0,"secret":["no",70,"model"],"personal":["no",190,"model"],"restricted":"unresolved","targets":["method_input:save_candidate#/methods/save_candidate/args/properties/cozo_relations/additionalProperties/items"]},
{"run":0,"category":1,"type":[4,960],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:save_candidate#/methods/save_candidate/args/properties/description"]},
{"run":0,"category":2,"type":[2,970],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:save_candidate#/methods/save_candidate/args/properties/name"]},
{"run":0,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"unresolved","targets":["method_input:save_candidate#/methods/save_candidate/args/properties/spec"]},
{"run":0,"category":1,"type":[5,970],"secret":["no",30,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:save_candidate#/methods/save_candidate/args/properties/svelte_source"]},
{"run":0,"secret":["no",60,"contents"],"personal":["no",40,"contents"],"restricted":"no","targets":["method_input:set_config#/methods/set_config/args"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_input:set_config#/methods/set_config/args/$defs/JsonRenderConfig","method_result:get_config#/methods/get_config/returns/$defs/JsonRenderConfig","method_result:set_config#/methods/set_config/returns/$defs/JsonRenderConfig"]},
{"run":0,"secret":["no",40,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_input:set_config#/methods/set_config/args/$defs/JsonRenderConfig/additionalProperties","method_result:get_config#/methods/get_config/returns/$defs/JsonRenderConfig/additionalProperties","method_result:set_config#/methods/set_config/returns/$defs/JsonRenderConfig/additionalProperties"]},
{"run":0,"category":0,"type":[0,990],"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_input:set_config#/methods/set_config/args/$defs/JsonRenderConfig/properties/default_renderer","method_result:get_config#/methods/get_config/returns/$defs/JsonRenderConfig/properties/default_renderer","method_result:set_config#/methods/set_config/returns/$defs/JsonRenderConfig/properties/default_renderer","state#/fields/config/field_type/object/default_renderer"]},
{"run":0,"category":4,"secret":["no",10,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:set_config#/methods/set_config/args/$defs/JsonRenderConfig/properties/expose_catalog","method_result:get_config#/methods/get_config/returns/$defs/JsonRenderConfig/properties/expose_catalog","method_result:set_config#/methods/set_config/returns/$defs/JsonRenderConfig/properties/expose_catalog","state#/fields/config/field_type/object/expose_catalog"]},
{"run":0,"category":4,"secret":["no",10,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:set_config#/methods/set_config/args/$defs/JsonRenderConfig/properties/expose_prompt_surface","method_result:get_config#/methods/get_config/returns/$defs/JsonRenderConfig/properties/expose_prompt_surface","method_result:set_config#/methods/set_config/returns/$defs/JsonRenderConfig/properties/expose_prompt_surface","state#/fields/config/field_type/object/expose_prompt_surface"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",10,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_input:set_config#/methods/set_config/args/$defs/JsonRenderConfig/properties/schema_mode","method_result:get_config#/methods/get_config/returns/$defs/JsonRenderConfig/properties/schema_mode","method_result:set_config#/methods/set_config/returns/$defs/JsonRenderConfig/properties/schema_mode","state#/fields/config/field_type/object/schema_mode"]},
{"run":0,"category":0,"type":[0,750],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:set_config#/methods/set_config/args/$defs/RendererTarget","method_result:build_prompt_surface#/methods/build_prompt_surface/returns/$defs/RendererTarget","method_result:get_config#/methods/get_config/returns/$defs/RendererTarget","method_result:list_actions#/methods/list_actions/returns/$defs/RendererTarget","method_result:set_config#/methods/set_config/returns/$defs/RendererTarget"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_input:set_config#/methods/set_config/args/additionalProperties"]},
{"run":0,"secret":["no",40,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_input:set_config#/methods/set_config/args/properties/config"]},
{"run":0,"secret":["no",60,"contents"],"personal":["no",90,"contents"],"restricted":"no","targets":["method_input:set_generator_context#/methods/set_generator_context/args"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",40,"schema"],"restricted":"no","targets":["method_input:set_generator_context#/methods/set_generator_context/args/additionalProperties"]},
{"run":0,"category":1,"type":[4,830],"secret":["no",30,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_input:set_generator_context#/methods/set_generator_context/args/properties/advice"]},
{"run":0,"category":2,"type":[1,760],"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_input:set_generator_context#/methods/set_generator_context/args/properties/reference_ids"]},
{"run":0,"category":2,"type":[1,780],"secret":["no",10,"model"],"personal":["no",40,"model"],"restricted":"no","targets":["method_input:set_generator_context#/methods/set_generator_context/args/properties/reference_ids/items"]},
{"run":0,"category":2,"type":[6,990],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:set_generator_context#/methods/set_generator_context/args/properties/reference_version"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",20,"contents"],"restricted":"unresolved","targets":["method_input:validate_spec#/methods/validate_spec/args"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_input:validate_spec#/methods/validate_spec/args/additionalProperties"]},
{"run":0,"secret":["no",20,"model"],"personal":["no",30,"model"],"restricted":"unresolved","targets":["method_input:validate_spec#/methods/validate_spec/args/properties/spec"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:build_prompt_surface#/methods/build_prompt_surface/returns"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",10,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:build_prompt_surface#/methods/build_prompt_surface/returns/properties/mode"]},
{"run":0,"category":5,"type":[7,970],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"yes","reasons":[0],"targets":["method_result:build_prompt_surface#/methods/build_prompt_surface/returns/properties/prompt"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:build_prompt_surface#/methods/build_prompt_surface/returns/properties/renderer"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",80,"contents"],"restricted":"no","targets":["method_result:delete_candidate#/methods/delete_candidate/returns"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:delete_candidate#/methods/delete_candidate/returns/additionalProperties"]},
{"run":0,"category":0,"type":[0,760],"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:delete_candidate#/methods/delete_candidate/returns/properties/deleted"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:export_json_schema#/methods/export_json_schema/returns"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:export_json_schema#/methods/export_json_schema/returns/properties/mode"]},
{"run":0,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"unresolved","targets":["method_result:export_json_schema#/methods/export_json_schema/returns/properties/schema"]},
{"run":0,"secret":["no",30,"contents"],"personal":["yes",40,"contents"],"restricted":"yes","reasons":[1],"targets":["method_result:get_candidate#/methods/get_candidate/returns"]},
{"run":0,"secret":["no",30,"contents"],"personal":["yes",600,"contents"],"restricted":"yes","reasons":[1],"targets":["method_result:get_candidate#/methods/get_candidate/returns/$defs/Candidate","method_result:save_candidate#/methods/save_candidate/returns/$defs/Candidate"]},
{"run":0,"secret":["no",50,"schema"],"personal":["no",90,"schema"],"restricted":"no","targets":["method_result:get_candidate#/methods/get_candidate/returns/$defs/Candidate/additionalProperties","method_result:save_candidate#/methods/save_candidate/returns/$defs/Candidate/additionalProperties"]},
{"run":0,"category":2,"type":[1,810],"secret":["no",10,"model"],"personal":["no",70,"model"],"restricted":"no","targets":["method_result:get_candidate#/methods/get_candidate/returns/$defs/Candidate/properties/candidate_id","method_result:save_candidate#/methods/save_candidate/returns/$defs/Candidate/properties/candidate_id"]},
{"run":0,"category":1,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_candidate#/methods/get_candidate/returns/$defs/Candidate/properties/compiled_output","method_result:save_candidate#/methods/save_candidate/returns/$defs/Candidate/properties/compiled_output"]},
{"run":0,"category":2,"type":[8,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_candidate#/methods/get_candidate/returns/$defs/Candidate/properties/content_hash","method_result:save_candidate#/methods/save_candidate/returns/$defs/Candidate/properties/content_hash"]},
{"run":0,"secret":["unresolved",20,"contents"],"personal":["unresolved",180,"contents"],"restricted":"unresolved","targets":["method_result:get_candidate#/methods/get_candidate/returns/$defs/Candidate/properties/cozo_relations","method_result:save_candidate#/methods/save_candidate/returns/$defs/Candidate/properties/cozo_relations"]},
{"run":0,"secret":["unresolved",30,"contents"],"personal":["unresolved",600,"contents"],"restricted":"unresolved","targets":["method_result:get_candidate#/methods/get_candidate/returns/$defs/Candidate/properties/cozo_relations/additionalProperties","method_result:save_candidate#/methods/save_candidate/returns/$defs/Candidate/properties/cozo_relations/additionalProperties"]},
{"run":0,"secret":["no",40,"panel"],"personal":["no",530,"panel"],"restricted":"unresolved","targets":["method_result:get_candidate#/methods/get_candidate/returns/$defs/Candidate/properties/cozo_relations/additionalProperties/items","method_result:save_candidate#/methods/save_candidate/returns/$defs/Candidate/properties/cozo_relations/additionalProperties/items"]},
{"run":0,"category":6,"type":[9,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_candidate#/methods/get_candidate/returns/$defs/Candidate/properties/created_at","method_result:save_candidate#/methods/save_candidate/returns/$defs/Candidate/properties/created_at"]},
{"run":0,"category":1,"type":[4,930],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:get_candidate#/methods/get_candidate/returns/$defs/Candidate/properties/description","method_result:save_candidate#/methods/save_candidate/returns/$defs/Candidate/properties/description"]},
{"run":0,"category":2,"type":[2,930],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:get_candidate#/methods/get_candidate/returns/$defs/Candidate/properties/name","method_result:save_candidate#/methods/save_candidate/returns/$defs/Candidate/properties/name"]},
{"run":0,"category":7,"secret":["no",10,"panel"],"personal":["yes",500,"panel"],"restricted":"yes","reasons":[1],"targets":["method_result:get_candidate#/methods/get_candidate/returns/$defs/Candidate/properties/principal_id","method_result:save_candidate#/methods/save_candidate/returns/$defs/Candidate/properties/principal_id"]},
{"run":0,"category":2,"type":[8,1000],"secret":["no",0,"model"],"personal":["no",50,"model"],"restricted":"no","targets":["method_result:get_candidate#/methods/get_candidate/returns/$defs/Candidate/properties/profile_sha256","method_result:save_candidate#/methods/save_candidate/returns/$defs/Candidate/properties/profile_sha256"]},
{"run":0,"category":2,"type":[1,950],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_candidate#/methods/get_candidate/returns/$defs/Candidate/properties/promoted_entry_id","method_result:save_candidate#/methods/save_candidate/returns/$defs/Candidate/properties/promoted_entry_id"]},
{"run":0,"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"unresolved","targets":["method_result:get_candidate#/methods/get_candidate/returns/$defs/Candidate/properties/spec","method_result:save_candidate#/methods/save_candidate/returns/$defs/Candidate/properties/spec"]},
{"run":0,"category":2,"type":[8,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_candidate#/methods/get_candidate/returns/$defs/Candidate/properties/spec_hash","method_result:save_candidate#/methods/save_candidate/returns/$defs/Candidate/properties/spec_hash"]},
{"run":0,"category":1,"type":[5,970],"secret":["no",30,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_candidate#/methods/get_candidate/returns/$defs/Candidate/properties/svelte_source","method_result:save_candidate#/methods/save_candidate/returns/$defs/Candidate/properties/svelte_source"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_result:get_candidate#/methods/get_candidate/returns/additionalProperties"]},
{"run":0,"secret":["no",20,"contents"],"personal":["yes",410,"contents"],"restricted":"yes","reasons":[1],"targets":["method_result:get_candidate#/methods/get_candidate/returns/properties/candidate"]},
{"run":0,"secret":["no",10,"contents"],"personal":["yes",20,"contents"],"restricted":"yes","reasons":[1],"targets":["method_result:get_catalog_entry#/methods/get_catalog_entry/returns"]},
{"run":0,"secret":["no",10,"contents"],"personal":["yes",10,"contents"],"restricted":"yes","reasons":[1],"targets":["method_result:get_catalog_entry#/methods/get_catalog_entry/returns/$defs/CatalogEntry","method_result:promote_candidate#/methods/promote_candidate/returns/$defs/CatalogEntry","method_result:retire_catalog_entry#/methods/retire_catalog_entry/returns/$defs/CatalogEntry"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:get_catalog_entry#/methods/get_catalog_entry/returns/$defs/CatalogEntry/additionalProperties","method_result:promote_candidate#/methods/promote_candidate/returns/$defs/CatalogEntry/additionalProperties","method_result:retire_catalog_entry#/methods/retire_catalog_entry/returns/$defs/CatalogEntry/additionalProperties"]},
{"run":0,"category":1,"type":[5,780],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_catalog_entry#/methods/get_catalog_entry/returns/$defs/CatalogEntry/properties/compiled_output","method_result:promote_candidate#/methods/promote_candidate/returns/$defs/CatalogEntry/properties/compiled_output","method_result:retire_catalog_entry#/methods/retire_catalog_entry/returns/$defs/CatalogEntry/properties/compiled_output"]},
{"run":0,"category":2,"type":[8,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_catalog_entry#/methods/get_catalog_entry/returns/$defs/CatalogEntry/properties/content_hash","method_result:promote_candidate#/methods/promote_candidate/returns/$defs/CatalogEntry/properties/content_hash","method_result:retire_catalog_entry#/methods/retire_catalog_entry/returns/$defs/CatalogEntry/properties/content_hash"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",40,"contents"],"restricted":"unresolved","targets":["method_result:get_catalog_entry#/methods/get_catalog_entry/returns/$defs/CatalogEntry/properties/cozo_relations","method_result:promote_candidate#/methods/promote_candidate/returns/$defs/CatalogEntry/properties/cozo_relations","method_result:retire_catalog_entry#/methods/retire_catalog_entry/returns/$defs/CatalogEntry/properties/cozo_relations"]},
{"run":0,"secret":["unresolved",30,"contents"],"personal":["unresolved",130,"contents"],"restricted":"unresolved","targets":["method_result:get_catalog_entry#/methods/get_catalog_entry/returns/$defs/CatalogEntry/properties/cozo_relations/additionalProperties","method_result:promote_candidate#/methods/promote_candidate/returns/$defs/CatalogEntry/properties/cozo_relations/additionalProperties","method_result:retire_catalog_entry#/methods/retire_catalog_entry/returns/$defs/CatalogEntry/properties/cozo_relations/additionalProperties"]},
{"run":0,"secret":["no",50,"model"],"personal":["no",50,"model"],"restricted":"unresolved","targets":["method_result:get_catalog_entry#/methods/get_catalog_entry/returns/$defs/CatalogEntry/properties/cozo_relations/additionalProperties/items","method_result:promote_candidate#/methods/promote_candidate/returns/$defs/CatalogEntry/properties/cozo_relations/additionalProperties/items","method_result:retire_catalog_entry#/methods/retire_catalog_entry/returns/$defs/CatalogEntry/properties/cozo_relations/additionalProperties/items"]},
{"run":0,"category":1,"type":[4,940],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_catalog_entry#/methods/get_catalog_entry/returns/$defs/CatalogEntry/properties/description","method_result:promote_candidate#/methods/promote_candidate/returns/$defs/CatalogEntry/properties/description","method_result:retire_catalog_entry#/methods/retire_catalog_entry/returns/$defs/CatalogEntry/properties/description"]},
{"run":0,"category":2,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_catalog_entry#/methods/get_catalog_entry/returns/$defs/CatalogEntry/properties/entry_id","method_result:promote_candidate#/methods/promote_candidate/returns/$defs/CatalogEntry/properties/entry_id","method_result:retire_catalog_entry#/methods/retire_catalog_entry/returns/$defs/CatalogEntry/properties/entry_id"]},
{"run":0,"category":2,"type":[1,930],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_catalog_entry#/methods/get_catalog_entry/returns/$defs/CatalogEntry/properties/from_candidate_id","method_result:promote_candidate#/methods/promote_candidate/returns/$defs/CatalogEntry/properties/from_candidate_id","method_result:retire_catalog_entry#/methods/retire_catalog_entry/returns/$defs/CatalogEntry/properties/from_candidate_id"]},
{"run":0,"category":2,"type":[2,930],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_catalog_entry#/methods/get_catalog_entry/returns/$defs/CatalogEntry/properties/name","method_result:promote_candidate#/methods/promote_candidate/returns/$defs/CatalogEntry/properties/name","method_result:retire_catalog_entry#/methods/retire_catalog_entry/returns/$defs/CatalogEntry/properties/name"]},
{"run":0,"category":2,"type":[1,920],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_catalog_entry#/methods/get_catalog_entry/returns/$defs/CatalogEntry/properties/previous_entry_id","method_result:promote_candidate#/methods/promote_candidate/returns/$defs/CatalogEntry/properties/previous_entry_id","method_result:retire_catalog_entry#/methods/retire_catalog_entry/returns/$defs/CatalogEntry/properties/previous_entry_id"]},
{"run":0,"category":2,"type":[8,1000],"secret":["no",0,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:get_catalog_entry#/methods/get_catalog_entry/returns/$defs/CatalogEntry/properties/profile_sha256","method_result:promote_candidate#/methods/promote_candidate/returns/$defs/CatalogEntry/properties/profile_sha256","method_result:retire_catalog_entry#/methods/retire_catalog_entry/returns/$defs/CatalogEntry/properties/profile_sha256"]},
{"run":0,"category":6,"type":[9,990],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_catalog_entry#/methods/get_catalog_entry/returns/$defs/CatalogEntry/properties/promoted_at","method_result:promote_candidate#/methods/promote_candidate/returns/$defs/CatalogEntry/properties/promoted_at","method_result:retire_catalog_entry#/methods/retire_catalog_entry/returns/$defs/CatalogEntry/properties/promoted_at"]},
{"run":0,"category":7,"type":[10,970],"secret":["no",10,"panel"],"personal":["yes",940,"panel"],"restricted":"yes","reasons":[1],"targets":["method_result:get_catalog_entry#/methods/get_catalog_entry/returns/$defs/CatalogEntry/properties/promoted_by","method_result:promote_candidate#/methods/promote_candidate/returns/$defs/CatalogEntry/properties/promoted_by","method_result:retire_catalog_entry#/methods/retire_catalog_entry/returns/$defs/CatalogEntry/properties/promoted_by"]},
{"run":0,"category":1,"type":[4,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_catalog_entry#/methods/get_catalog_entry/returns/$defs/CatalogEntry/properties/retire_reason","method_result:promote_candidate#/methods/promote_candidate/returns/$defs/CatalogEntry/properties/retire_reason","method_result:retire_catalog_entry#/methods/retire_catalog_entry/returns/$defs/CatalogEntry/properties/retire_reason"]},
{"run":0,"category":6,"type":[9,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_catalog_entry#/methods/get_catalog_entry/returns/$defs/CatalogEntry/properties/retired_at","method_result:promote_candidate#/methods/promote_candidate/returns/$defs/CatalogEntry/properties/retired_at","method_result:retire_catalog_entry#/methods/retire_catalog_entry/returns/$defs/CatalogEntry/properties/retired_at"]},
{"run":0,"category":2,"secret":["no",10,"panel"],"personal":["yes",510,"panel"],"restricted":"yes","reasons":[1],"targets":["method_result:get_catalog_entry#/methods/get_catalog_entry/returns/$defs/CatalogEntry/properties/retired_by","method_result:promote_candidate#/methods/promote_candidate/returns/$defs/CatalogEntry/properties/retired_by","method_result:retire_catalog_entry#/methods/retire_catalog_entry/returns/$defs/CatalogEntry/properties/retired_by"]},
{"run":0,"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"unresolved","targets":["method_result:get_catalog_entry#/methods/get_catalog_entry/returns/$defs/CatalogEntry/properties/spec","method_result:promote_candidate#/methods/promote_candidate/returns/$defs/CatalogEntry/properties/spec","method_result:retire_catalog_entry#/methods/retire_catalog_entry/returns/$defs/CatalogEntry/properties/spec"]},
{"run":0,"category":2,"type":[8,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_catalog_entry#/methods/get_catalog_entry/returns/$defs/CatalogEntry/properties/spec_hash","method_result:promote_candidate#/methods/promote_candidate/returns/$defs/CatalogEntry/properties/spec_hash","method_result:retire_catalog_entry#/methods/retire_catalog_entry/returns/$defs/CatalogEntry/properties/spec_hash"]},
{"run":0,"category":0,"type":[0,840],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_catalog_entry#/methods/get_catalog_entry/returns/$defs/CatalogEntry/properties/status","method_result:promote_candidate#/methods/promote_candidate/returns/$defs/CatalogEntry/properties/status","method_result:retire_catalog_entry#/methods/retire_catalog_entry/returns/$defs/CatalogEntry/properties/status"]},
{"run":0,"category":1,"type":[5,960],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_catalog_entry#/methods/get_catalog_entry/returns/$defs/CatalogEntry/properties/svelte_source","method_result:promote_candidate#/methods/promote_candidate/returns/$defs/CatalogEntry/properties/svelte_source","method_result:retire_catalog_entry#/methods/retire_catalog_entry/returns/$defs/CatalogEntry/properties/svelte_source"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:get_catalog_entry#/methods/get_catalog_entry/returns/additionalProperties"]},
{"run":0,"secret":["no",10,"contents"],"personal":["yes",10,"contents"],"restricted":"yes","reasons":[1],"targets":["method_result:get_catalog_entry#/methods/get_catalog_entry/returns/properties/entry"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:get_component_schema#/methods/get_component_schema/returns"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",0,"contents"],"restricted":"unresolved","targets":["method_result:get_component_schema#/methods/get_component_schema/returns/$defs/ComponentDecl","method_result:list_components#/methods/list_components/returns/$defs/ComponentDecl"]},
{"run":0,"category":0,"type":[0,880],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_component_schema#/methods/get_component_schema/returns/$defs/ComponentDecl/properties/category","method_result:list_components#/methods/list_components/returns/$defs/ComponentDecl/properties/category","state#/fields/canvas_profile/field_type/object/components/field_type/array/object/category","state#/fields/chat_canvas_profile/field_type/object/components/field_type/array/object/category","state#/fields/components/field_type/array/object/category"]},
{"run":0,"category":1,"type":[4,950],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_component_schema#/methods/get_component_schema/returns/$defs/ComponentDecl/properties/description","method_result:list_components#/methods/list_components/returns/$defs/ComponentDecl/properties/description"]},
{"run":0,"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:get_component_schema#/methods/get_component_schema/returns/$defs/ComponentDecl/properties/events","method_result:list_components#/methods/list_components/returns/$defs/ComponentDecl/properties/events","state#/fields/canvas_profile/field_type/object/components/field_type/array/object/events","state#/fields/chat_canvas_profile/field_type/object/components/field_type/array/object/events","state#/fields/components/field_type/array/object/events"]},
{"run":0,"category":2,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_component_schema#/methods/get_component_schema/returns/$defs/ComponentDecl/properties/events/items","method_result:list_components#/methods/list_components/returns/$defs/ComponentDecl/properties/events/items"]},
{"run":0,"category":2,"type":[2,960],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_component_schema#/methods/get_component_schema/returns/$defs/ComponentDecl/properties/name","method_result:list_components#/methods/list_components/returns/$defs/ComponentDecl/properties/name","state#/fields/canvas_profile/field_type/object/components/field_type/array/object/name","state#/fields/chat_canvas_profile/field_type/object/components/field_type/array/object/name","state#/fields/components/field_type/array/object/name"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:get_component_schema#/methods/get_component_schema/returns/$defs/ComponentDecl/properties/props","method_result:list_components#/methods/list_components/returns/$defs/ComponentDecl/properties/props","state#/fields/canvas_profile/field_type/object/components/field_type/array/object/props","state#/fields/chat_canvas_profile/field_type/object/components/field_type/array/object/props","state#/fields/components/field_type/array/object/props"]},
{"run":0,"category":1,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_component_schema#/methods/get_component_schema/returns/$defs/ComponentDecl/properties/props/items","method_result:list_components#/methods/list_components/returns/$defs/ComponentDecl/properties/props/items"]},
{"run":0,"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"unresolved","targets":["method_result:get_component_schema#/methods/get_component_schema/returns/$defs/ComponentDecl/properties/props_schema","method_result:list_components#/methods/list_components/returns/$defs/ComponentDecl/properties/props_schema","state#/fields/canvas_profile/field_type/object/components/field_type/array/object/props_schema","state#/fields/chat_canvas_profile/field_type/object/components/field_type/array/object/props_schema","state#/fields/components/field_type/array/object/props_schema"]},
{"run":0,"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:get_component_schema#/methods/get_component_schema/returns/$defs/ComponentDecl/properties/slots","method_result:list_components#/methods/list_components/returns/$defs/ComponentDecl/properties/slots","state#/fields/canvas_profile/field_type/object/components/field_type/array/object/slots","state#/fields/chat_canvas_profile/field_type/object/components/field_type/array/object/slots","state#/fields/components/field_type/array/object/slots"]},
{"run":0,"category":2,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_component_schema#/methods/get_component_schema/returns/$defs/ComponentDecl/properties/slots/items","method_result:list_components#/methods/list_components/returns/$defs/ComponentDecl/properties/slots/items"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:get_component_schema#/methods/get_component_schema/returns/properties/component"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",0,"contents"],"restricted":"unresolved","targets":["method_result:get_component_schema#/methods/get_component_schema/returns/properties/component/anyOf/0"]},
{"run":0,"category":0,"secret":["no",10,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:get_component_schema#/methods/get_component_schema/returns/properties/component/anyOf/1"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_result:get_config#/methods/get_config/returns"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:get_config#/methods/get_config/returns/properties/config"]},
{"run":0,"category":2,"type":[6,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_config#/methods/get_config/returns/properties/revision"]},
{"run":0,"secret":["unresolved",20,"contents"],"personal":["unresolved",50,"contents"],"restricted":"unresolved","targets":["method_result:get_generator_context#/methods/get_generator_context/returns"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:get_generator_context#/methods/get_generator_context/returns/$defs/CanvasSurface"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:get_generator_context#/methods/get_generator_context/returns/$defs/CanvasSurface/additionalProperties"]},
{"run":0,"category":1,"type":[4,730],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:get_generator_context#/methods/get_generator_context/returns/$defs/CanvasSurface/properties/goal"]},
{"run":0,"category":2,"type":[2,870],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_generator_context#/methods/get_generator_context/returns/$defs/CanvasSurface/properties/name"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:get_generator_context#/methods/get_generator_context/returns/$defs/CanvasSurface/properties/reads"]},
{"run":0,"category":1,"secret":["no",30,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:get_generator_context#/methods/get_generator_context/returns/$defs/CanvasSurface/properties/reads/items"]},
{"run":0,"category":8,"type":[11,830],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_generator_context#/methods/get_generator_context/returns/$defs/CanvasSurface/properties/schema"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:get_generator_context#/methods/get_generator_context/returns/$defs/CanvasSurface/properties/structure"]},
{"run":0,"category":1,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_generator_context#/methods/get_generator_context/returns/$defs/CanvasSurface/properties/structure/items"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",30,"contents"],"restricted":"unresolved","targets":["method_result:get_generator_context#/methods/get_generator_context/returns/$defs/GeneratorContext"]},
{"run":0,"secret":["no",50,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_result:get_generator_context#/methods/get_generator_context/returns/$defs/GeneratorContext/additionalProperties"]},
{"run":0,"category":1,"type":[4,880],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:get_generator_context#/methods/get_generator_context/returns/$defs/GeneratorContext/properties/advice"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:get_generator_context#/methods/get_generator_context/returns/$defs/GeneratorContext/properties/metrics"]},
{"run":0,"category":2,"type":[1,700],"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:get_generator_context#/methods/get_generator_context/returns/$defs/GeneratorContext/properties/reference_ids"]},
{"run":0,"category":2,"type":[1,750],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:get_generator_context#/methods/get_generator_context/returns/$defs/GeneratorContext/properties/reference_ids/items"]},
{"run":0,"category":2,"type":[6,990],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_generator_context#/methods/get_generator_context/returns/$defs/GeneratorContext/properties/reference_version"]},
{"run":0,"category":6,"type":[9,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_generator_context#/methods/get_generator_context/returns/$defs/GeneratorContext/properties/reviewed_at"]},
{"run":0,"secret":["unresolved",0,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:get_generator_context#/methods/get_generator_context/returns/$defs/RenderMetrics","method_result:set_generator_context#/methods/set_generator_context/returns/$defs/RenderMetrics"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:get_generator_context#/methods/get_generator_context/returns/$defs/RenderMetrics/additionalProperties","method_result:set_generator_context#/methods/set_generator_context/returns/$defs/RenderMetrics/additionalProperties"]},
{"run":0,"category":3,"type":[12,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_generator_context#/methods/get_generator_context/returns/$defs/RenderMetrics/properties/drawings","method_result:set_generator_context#/methods/set_generator_context/returns/$defs/RenderMetrics/properties/drawings"]},
{"run":0,"category":3,"type":[12,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_generator_context#/methods/get_generator_context/returns/$defs/RenderMetrics/properties/elements","method_result:set_generator_context#/methods/set_generator_context/returns/$defs/RenderMetrics/properties/elements"]},
{"run":0,"category":3,"type":[12,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_generator_context#/methods/get_generator_context/returns/$defs/RenderMetrics/properties/interactive","method_result:set_generator_context#/methods/set_generator_context/returns/$defs/RenderMetrics/properties/interactive"]},
{"run":0,"category":3,"type":[12,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_generator_context#/methods/get_generator_context/returns/$defs/RenderMetrics/properties/single_group","method_result:set_generator_context#/methods/set_generator_context/returns/$defs/RenderMetrics/properties/single_group"]},
{"run":0,"secret":["unresolved",0,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:get_generator_context#/methods/get_generator_context/returns/$defs/RenderMetrics/properties/usage","method_result:set_generator_context#/methods/set_generator_context/returns/$defs/RenderMetrics/properties/usage"]},
{"run":0,"category":3,"type":[12,890],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"unresolved","targets":["method_result:get_generator_context#/methods/get_generator_context/returns/$defs/RenderMetrics/properties/usage/additionalProperties","method_result:set_generator_context#/methods/set_generator_context/returns/$defs/RenderMetrics/properties/usage/additionalProperties"]},
{"run":0,"category":3,"type":[12,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_generator_context#/methods/get_generator_context/returns/$defs/RenderMetrics/properties/with_state","method_result:set_generator_context#/methods/set_generator_context/returns/$defs/RenderMetrics/properties/with_state"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:get_generator_context#/methods/get_generator_context/returns/additionalProperties"]},
{"run":0,"secret":["unresolved",30,"contents"],"personal":["unresolved",60,"contents"],"restricted":"unresolved","targets":["method_result:get_generator_context#/methods/get_generator_context/returns/properties/context"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:get_generator_context#/methods/get_generator_context/returns/properties/surfaces"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:get_generator_context#/methods/get_generator_context/returns/properties/surfaces/items"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:get_health#/methods/get_health/returns"]},
{"run":0,"category":3,"type":[12,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_health#/methods/get_health/returns/properties/action_count"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_health#/methods/get_health/returns/properties/catalog_kind"]},
{"run":0,"category":3,"type":[12,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_health#/methods/get_health/returns/properties/component_count"]},
{"run":0,"category":3,"type":[12,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_health#/methods/get_health/returns/properties/package_count"]},
{"run":0,"category":8,"type":[13,990],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_health#/methods/get_health/returns/properties/source_commit"]},
{"run":0,"category":0,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_health#/methods/get_health/returns/properties/status"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:get_package#/methods/get_package/returns"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:get_package#/methods/get_package/returns/$defs/JsonRenderPackage","method_result:list_packages#/methods/list_packages/returns/$defs/JsonRenderPackage"]},
{"run":0,"category":2,"type":[2,950],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_package#/methods/get_package/returns/$defs/JsonRenderPackage/properties/folder","method_result:list_packages#/methods/list_packages/returns/$defs/JsonRenderPackage/properties/folder","state#/fields/packages/field_type/array/object/folder"]},
{"run":0,"category":2,"type":[2,980],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_package#/methods/get_package/returns/$defs/JsonRenderPackage/properties/package_name","method_result:list_packages#/methods/list_packages/returns/$defs/JsonRenderPackage/properties/package_name","state#/fields/packages/field_type/array/object/package_name"]},
{"run":0,"category":0,"type":[0,950],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_package#/methods/get_package/returns/$defs/JsonRenderPackage/properties/role","method_result:list_packages#/methods/list_packages/returns/$defs/JsonRenderPackage/properties/role","state#/fields/packages/field_type/array/object/role"]},
{"run":0,"category":2,"type":[6,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_package#/methods/get_package/returns/$defs/JsonRenderPackage/properties/version","method_result:list_packages#/methods/list_packages/returns/$defs/JsonRenderPackage/properties/version","state#/fields/packages/field_type/array/object/version"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:get_package#/methods/get_package/returns/properties/package"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:get_package#/methods/get_package/returns/properties/package/anyOf/0"]},
{"run":0,"category":8,"secret":["no",0,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:get_package#/methods/get_package/returns/properties/package/anyOf/1"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:get_spec_schema#/methods/get_spec_schema/returns"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:get_spec_schema#/methods/get_spec_schema/returns/properties/mode"]},
{"run":0,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"unresolved","targets":["method_result:get_spec_schema#/methods/get_spec_schema/returns/properties/schema"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:list_actions#/methods/list_actions/returns"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:list_actions#/methods/list_actions/returns/$defs/ActionDecl"]},
{"run":0,"category":1,"type":[4,950],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:list_actions#/methods/list_actions/returns/$defs/ActionDecl/properties/description"]},
{"run":0,"category":0,"type":[0,760],"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:list_actions#/methods/list_actions/returns/$defs/ActionDecl/properties/mutates_state","state#/fields/actions/field_type/array/object/mutates_state","state#/fields/canvas_profile/field_type/object/actions/field_type/array/object/mutates_state","state#/fields/chat_canvas_profile/field_type/object/actions/field_type/array/object/mutates_state"]},
{"run":0,"category":2,"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:list_actions#/methods/list_actions/returns/$defs/ActionDecl/properties/name","state#/fields/actions/field_type/array/object/name","state#/fields/canvas_profile/field_type/object/actions/field_type/array/object/name","state#/fields/chat_canvas_profile/field_type/object/actions/field_type/array/object/name"]},
{"run":0,"category":2,"type":[2,700],"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:list_actions#/methods/list_actions/returns/$defs/ActionDecl/properties/params","state#/fields/actions/field_type/array/object/params","state#/fields/canvas_profile/field_type/object/actions/field_type/array/object/params","state#/fields/chat_canvas_profile/field_type/object/actions/field_type/array/object/params"]},
{"run":0,"category":1,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:list_actions#/methods/list_actions/returns/$defs/ActionDecl/properties/params/items"]},
{"run":0,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"unresolved","targets":["method_result:list_actions#/methods/list_actions/returns/$defs/ActionDecl/properties/params_schema","state#/fields/actions/field_type/array/object/params_schema","state#/fields/canvas_profile/field_type/object/actions/field_type/array/object/params_schema","state#/fields/chat_canvas_profile/field_type/object/actions/field_type/array/object/params_schema"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:list_actions#/methods/list_actions/returns/$defs/ActionDecl/properties/renderers","state#/fields/actions/field_type/array/object/renderers","state#/fields/canvas_profile/field_type/object/actions/field_type/array/object/renderers","state#/fields/chat_canvas_profile/field_type/object/actions/field_type/array/object/renderers"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:list_actions#/methods/list_actions/returns/$defs/ActionDecl/properties/renderers/items"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:list_actions#/methods/list_actions/returns/properties/actions"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:list_actions#/methods/list_actions/returns/properties/actions/items"]},
{"run":0,"secret":["unresolved",20,"contents"],"personal":["unresolved",100,"contents"],"restricted":"unresolved","targets":["method_result:list_candidates#/methods/list_candidates/returns"]},
{"run":0,"secret":["unresolved",20,"contents"],"personal":["unresolved",340,"contents"],"restricted":"unresolved","targets":["method_result:list_candidates#/methods/list_candidates/returns/$defs/CandidateSummary"]},
{"run":0,"secret":["no",40,"schema"],"personal":["no",60,"schema"],"restricted":"no","targets":["method_result:list_candidates#/methods/list_candidates/returns/$defs/CandidateSummary/additionalProperties"]},
{"run":0,"category":2,"type":[1,760],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:list_candidates#/methods/list_candidates/returns/$defs/CandidateSummary/properties/candidate_id"]},
{"run":0,"category":1,"type":[4,890],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:list_candidates#/methods/list_candidates/returns/$defs/CandidateSummary/properties/composite_description"]},
{"run":0,"category":2,"type":[8,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:list_candidates#/methods/list_candidates/returns/$defs/CandidateSummary/properties/content_hash"]},
{"run":0,"category":6,"type":[9,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:list_candidates#/methods/list_candidates/returns/$defs/CandidateSummary/properties/created_at"]},
{"run":0,"category":2,"type":[2,900],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:list_candidates#/methods/list_candidates/returns/$defs/CandidateSummary/properties/name"]},
{"run":0,"category":2,"type":[1,940],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:list_candidates#/methods/list_candidates/returns/$defs/CandidateSummary/properties/promoted_entry_id"]},
{"run":0,"category":2,"type":[8,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:list_candidates#/methods/list_candidates/returns/$defs/CandidateSummary/properties/spec_hash"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",60,"schema"],"restricted":"no","targets":["method_result:list_candidates#/methods/list_candidates/returns/additionalProperties"]},
{"run":0,"secret":["unresolved",20,"contents"],"personal":["unresolved",60,"contents"],"restricted":"unresolved","targets":["method_result:list_candidates#/methods/list_candidates/returns/properties/candidates"]},
{"run":0,"secret":["unresolved",20,"contents"],"personal":["unresolved",360,"contents"],"restricted":"unresolved","targets":["method_result:list_candidates#/methods/list_candidates/returns/properties/candidates/items"]},
{"run":0,"category":2,"type":[3,1000],"secret":["no",10,"model"],"personal":["no",120,"model"],"restricted":"no","targets":["method_result:list_candidates#/methods/list_candidates/returns/properties/next_before"]},
{"run":0,"category":3,"type":[12,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:list_candidates#/methods/list_candidates/returns/properties/total"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:list_catalog#/methods/list_catalog/returns"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:list_catalog#/methods/list_catalog/returns/$defs/CatalogEntrySummary"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:list_catalog#/methods/list_catalog/returns/$defs/CatalogEntrySummary/additionalProperties"]},
{"run":0,"category":1,"type":[4,810],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:list_catalog#/methods/list_catalog/returns/$defs/CatalogEntrySummary/properties/composite_description"]},
{"run":0,"category":1,"type":[4,940],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:list_catalog#/methods/list_catalog/returns/$defs/CatalogEntrySummary/properties/description"]},
{"run":0,"category":2,"type":[1,720],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:list_catalog#/methods/list_catalog/returns/$defs/CatalogEntrySummary/properties/entry_id"]},
{"run":0,"category":2,"type":[2,950],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:list_catalog#/methods/list_catalog/returns/$defs/CatalogEntrySummary/properties/name"]},
{"run":0,"category":6,"type":[9,990],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:list_catalog#/methods/list_catalog/returns/$defs/CatalogEntrySummary/properties/promoted_at"]},
{"run":0,"category":2,"type":[8,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:list_catalog#/methods/list_catalog/returns/$defs/CatalogEntrySummary/properties/spec_hash"]},
{"run":0,"category":0,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:list_catalog#/methods/list_catalog/returns/$defs/CatalogEntrySummary/properties/status"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:list_catalog#/methods/list_catalog/returns/additionalProperties"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:list_catalog#/methods/list_catalog/returns/properties/entries"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:list_catalog#/methods/list_catalog/returns/properties/entries/items"]},
{"run":0,"category":2,"type":[3,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:list_catalog#/methods/list_catalog/returns/properties/next_before"]},
{"run":0,"category":3,"type":[12,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:list_catalog#/methods/list_catalog/returns/properties/total"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:list_components#/methods/list_components/returns"]},
{"run":0,"secret":["unresolved",0,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:list_components#/methods/list_components/returns/properties/components"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",0,"contents"],"restricted":"unresolved","targets":["method_result:list_components#/methods/list_components/returns/properties/components/items"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:list_core_exports#/methods/list_core_exports/returns"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:list_core_exports#/methods/list_core_exports/returns/$defs/ApiExport"]},
{"run":0,"category":0,"type":[0,750],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:list_core_exports#/methods/list_core_exports/returns/$defs/ApiExport/properties/category","state#/fields/core_exports/field_type/array/object/category"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:list_core_exports#/methods/list_core_exports/returns/$defs/ApiExport/properties/kind","state#/fields/core_exports/field_type/array/object/kind"]},
{"run":0,"category":8,"type":[14,750],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:list_core_exports#/methods/list_core_exports/returns/$defs/ApiExport/properties/name","state#/fields/core_exports/field_type/array/object/name"]},
{"run":0,"category":2,"type":[2,850],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:list_core_exports#/methods/list_core_exports/returns/$defs/ApiExport/properties/package","state#/fields/core_exports/field_type/array/object/package"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:list_core_exports#/methods/list_core_exports/returns/properties/exports"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:list_core_exports#/methods/list_core_exports/returns/properties/exports/items"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:list_packages#/methods/list_packages/returns"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:list_packages#/methods/list_packages/returns/properties/packages"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:list_packages#/methods/list_packages/returns/properties/packages/items"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:list_renderers#/methods/list_renderers/returns"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:list_renderers#/methods/list_renderers/returns/$defs/RendererSurface"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:list_renderers#/methods/list_renderers/returns/$defs/RendererSurface/properties/exports","state#/fields/renderers/field_type/array/object/exports"]},
{"run":0,"category":8,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:list_renderers#/methods/list_renderers/returns/$defs/RendererSurface/properties/exports/items"]},
{"run":0,"category":2,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:list_renderers#/methods/list_renderers/returns/$defs/RendererSurface/properties/id","state#/fields/renderers/field_type/array/object/id"]},
{"run":0,"category":2,"type":[2,790],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:list_renderers#/methods/list_renderers/returns/$defs/RendererSurface/properties/package_name","state#/fields/renderers/field_type/array/object/package_name"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:list_renderers#/methods/list_renderers/returns/$defs/RendererSurface/properties/target","state#/fields/renderers/field_type/array/object/target"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:list_renderers#/methods/list_renderers/returns/properties/renderers"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:list_renderers#/methods/list_renderers/returns/properties/renderers/items"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:list_tools#/methods/list_tools/returns"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:list_tools#/methods/list_tools/returns/$defs/MethodSurface"]},
{"run":0,"category":4,"secret":["no",10,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:list_tools#/methods/list_tools/returns/$defs/MethodSurface/properties/available"]},
{"run":0,"category":8,"type":[15,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:list_tools#/methods/list_tools/returns/$defs/MethodSurface/properties/name"]},
{"run":0,"category":9,"type":[16,990],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:list_tools#/methods/list_tools/returns/$defs/MethodSurface/properties/required_capability"]},
{"run":0,"category":0,"type":[0,880],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:list_tools#/methods/list_tools/returns/$defs/MethodSurface/properties/side_effect"]},
{"run":0,"category":2,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:list_tools#/methods/list_tools/returns/$defs/MethodSurface/properties/subid"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:list_tools#/methods/list_tools/returns/properties/tools"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:list_tools#/methods/list_tools/returns/properties/tools/items"]},
{"run":0,"secret":["no",30,"contents"],"personal":["yes",40,"contents"],"restricted":"yes","reasons":[1],"targets":["method_result:promote_candidate#/methods/promote_candidate/returns"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:promote_candidate#/methods/promote_candidate/returns/additionalProperties"]},
{"run":0,"secret":["no",10,"contents"],"personal":["yes",10,"contents"],"restricted":"yes","reasons":[1],"targets":["method_result:promote_candidate#/methods/promote_candidate/returns/properties/entry"]},
{"run":0,"secret":["no",20,"contents"],"personal":["yes",20,"contents"],"restricted":"yes","reasons":[1],"targets":["method_result:retire_catalog_entry#/methods/retire_catalog_entry/returns"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:retire_catalog_entry#/methods/retire_catalog_entry/returns/additionalProperties"]},
{"run":0,"secret":["no",10,"contents"],"personal":["yes",10,"contents"],"restricted":"yes","reasons":[1],"targets":["method_result:retire_catalog_entry#/methods/retire_catalog_entry/returns/properties/entry"]},
{"run":0,"secret":["no",30,"contents"],"personal":["yes",50,"contents"],"restricted":"yes","reasons":[1],"targets":["method_result:save_candidate#/methods/save_candidate/returns"]},
{"run":0,"secret":["no",40,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:save_candidate#/methods/save_candidate/returns/additionalProperties"]},
{"run":0,"secret":["no",20,"contents"],"personal":["yes",30,"contents"],"restricted":"yes","reasons":[1],"targets":["method_result:save_candidate#/methods/save_candidate/returns/properties/candidate"]},
{"run":0,"secret":["no",40,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:set_config#/methods/set_config/returns"]},
{"run":0,"category":0,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:set_config#/methods/set_config/returns/properties/changed"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:set_config#/methods/set_config/returns/properties/config"]},
{"run":0,"category":2,"type":[6,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:set_config#/methods/set_config/returns/properties/revision"]},
{"run":0,"secret":["unresolved",20,"contents"],"personal":["unresolved",60,"contents"],"restricted":"unresolved","targets":["method_result:set_generator_context#/methods/set_generator_context/returns"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:set_generator_context#/methods/set_generator_context/returns/additionalProperties"]},
{"run":0,"category":1,"type":[4,870],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:set_generator_context#/methods/set_generator_context/returns/properties/advice"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:set_generator_context#/methods/set_generator_context/returns/properties/metrics"]},
{"run":0,"category":2,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:set_generator_context#/methods/set_generator_context/returns/properties/reference_ids"]},
{"run":0,"category":2,"type":[1,780],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:set_generator_context#/methods/set_generator_context/returns/properties/reference_ids/items"]},
{"run":0,"category":2,"type":[6,990],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:set_generator_context#/methods/set_generator_context/returns/properties/reference_version"]},
{"run":0,"category":6,"type":[9,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:set_generator_context#/methods/set_generator_context/returns/properties/reviewed_at"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:validate_spec#/methods/validate_spec/returns"]},
{"run":0,"category":3,"type":[12,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:validate_spec#/methods/validate_spec/returns/properties/checked_elements"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:validate_spec#/methods/validate_spec/returns/properties/issues"]},
{"run":0,"category":1,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:validate_spec#/methods/validate_spec/returns/properties/issues/items"]},
{"run":0,"category":0,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:validate_spec#/methods/validate_spec/returns/properties/valid"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["state#/fields/actions"]},
{"run":0,"secret":["unresolved",20,"contents"],"personal":["unresolved",20,"contents"],"restricted":"unresolved","targets":["state#/fields/actions/field_type/array"]},
{"run":0,"category":1,"type":[4,940],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/actions/field_type/array/object/description"]},
{"run":0,"category":1,"secret":["no",20,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["state#/fields/actions/field_type/array/object/params/field_type/array"]},
{"run":0,"category":0,"type":[0,950],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/actions/field_type/array/object/renderers/field_type/array"]},
{"run":0,"category":2,"type":[2,930],"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["state#/fields/active_catalog_entry_names"]},
{"run":0,"category":2,"type":[2,830],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/active_catalog_entry_names/field_type/array"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["state#/fields/application_profile"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["state#/fields/application_profile/field_type/object/actions"]},
{"run":0,"secret":["unresolved",30,"contents"],"personal":["unresolved",30,"contents"],"restricted":"unresolved","targets":["state#/fields/application_profile/field_type/object/actions/field_type/array"]},
{"run":0,"category":1,"type":[4,910],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/application_profile/field_type/object/actions/field_type/array/object/description"]},
{"run":0,"category":2,"type":[2,850],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/application_profile/field_type/object/actions/field_type/array/object/name"]},
{"run":0,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"unresolved","targets":["state#/fields/application_profile/field_type/object/actions/field_type/array/object/params_schema"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["state#/fields/application_profile/field_type/object/components"]},
{"run":0,"secret":["unresolved",20,"contents"],"personal":["unresolved",30,"contents"],"restricted":"unresolved","targets":["state#/fields/application_profile/field_type/object/components/field_type/array"]},
{"run":0,"category":1,"type":[4,910],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/application_profile/field_type/object/components/field_type/array/object/description"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["state#/fields/application_profile/field_type/object/components/field_type/array/object/events"]},
{"run":0,"secret":["no",20,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["state#/fields/application_profile/field_type/object/components/field_type/array/object/events/field_type/array"]},
{"run":0,"category":2,"type":[2,940],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/application_profile/field_type/object/components/field_type/array/object/name"]},
{"run":0,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"unresolved","targets":["state#/fields/application_profile/field_type/object/components/field_type/array/object/props_schema"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["state#/fields/application_profile/field_type/object/components/field_type/array/object/required_bindings"]},
{"run":0,"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["state#/fields/application_profile/field_type/object/components/field_type/array/object/required_bindings/field_type/array"]},
{"run":0,"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["state#/fields/application_profile/field_type/object/components/field_type/array/object/slots"]},
{"run":0,"category":1,"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["state#/fields/application_profile/field_type/object/components/field_type/array/object/slots/field_type/array"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["state#/fields/application_profile/field_type/object/components/field_type/array/object/string_item_fields"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",50,"contents"],"restricted":"no","targets":["state#/fields/application_profile/field_type/object/components/field_type/array/object/string_item_fields/field_type/map"]},
{"run":0,"category":10,"type":[17,790],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["state#/fields/application_profile/field_type/object/components/field_type/array/object/string_item_fields/field_type/map/@key"]},
{"run":0,"category":1,"type":[18,730],"secret":["no",20,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["state#/fields/application_profile/field_type/object/components/field_type/array/object/string_item_fields/field_type/map/array"]},
{"run":0,"category":0,"type":[0,740],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/application_profile/field_type/object/format"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["state#/fields/application_profile/field_type/object/limits"]},
{"run":0,"category":3,"type":[19,970],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/application_profile/field_type/object/limits/field_type/object/max_bytes"]},
{"run":0,"category":3,"type":[19,950],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/application_profile/field_type/object/limits/field_type/object/max_depth"]},
{"run":0,"category":3,"type":[19,880],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/application_profile/field_type/object/limits/field_type/object/max_elements"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["state#/fields/canvas_profile"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",0,"contents"],"restricted":"unresolved","targets":["state#/fields/canvas_profile/field_type/object/actions"]},
{"run":0,"secret":["unresolved",20,"contents"],"personal":["unresolved",20,"contents"],"restricted":"unresolved","targets":["state#/fields/canvas_profile/field_type/object/actions/field_type/array"]},
{"run":0,"category":1,"type":[4,930],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/canvas_profile/field_type/object/actions/field_type/array/object/description"]},
{"run":0,"category":1,"secret":["no",20,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["state#/fields/canvas_profile/field_type/object/actions/field_type/array/object/params/field_type/array"]},
{"run":0,"category":0,"type":[0,900],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/canvas_profile/field_type/object/actions/field_type/array/object/renderers/field_type/array"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["state#/fields/canvas_profile/field_type/object/components"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["state#/fields/canvas_profile/field_type/object/components/field_type/array"]},
{"run":0,"category":1,"type":[4,920],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/canvas_profile/field_type/object/components/field_type/array/object/description"]},
{"run":0,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/canvas_profile/field_type/object/components/field_type/array/object/events/field_type/array"]},
{"run":0,"category":1,"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["state#/fields/canvas_profile/field_type/object/components/field_type/array/object/props/field_type/array"]},
{"run":0,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/canvas_profile/field_type/object/components/field_type/array/object/slots/field_type/array"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["state#/fields/canvas_profile/field_type/object/evidence"]},
{"run":0,"category":0,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/canvas_profile/field_type/object/evidence/field_type/object/assurance"]},
{"run":0,"category":2,"type":[8,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/canvas_profile/field_type/object/evidence/field_type/object/catalog_sha256"]},
{"run":0,"category":2,"type":[6,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/canvas_profile/field_type/object/evidence/field_type/object/core_version"]},
{"run":0,"category":2,"type":[8,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/canvas_profile/field_type/object/evidence/field_type/object/package_lock_sha256"]},
{"run":0,"category":2,"type":[8,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/canvas_profile/field_type/object/evidence/field_type/object/registry_sha256"]},
{"run":0,"category":8,"type":[20,970],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/canvas_profile/field_type/object/evidence/field_type/object/repository"]},
{"run":0,"category":8,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/canvas_profile/field_type/object/evidence/field_type/object/source_revision"]},
{"run":0,"category":2,"type":[6,990],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/canvas_profile/field_type/object/evidence/field_type/object/svelte_version"]},
{"run":0,"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["state#/fields/canvas_profile/field_type/object/graph_limits"]},
{"run":0,"category":3,"type":[19,960],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/canvas_profile/field_type/object/graph_limits/field_type/object/max_depth"]},
{"run":0,"category":3,"type":[19,910],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/canvas_profile/field_type/object/graph_limits/field_type/object/max_edges"]},
{"run":0,"category":3,"type":[19,900],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/canvas_profile/field_type/object/graph_limits/field_type/object/max_elements"]},
{"run":0,"category":3,"type":[19,750],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/canvas_profile/field_type/object/graph_limits/field_type/object/max_expanded_nodes"]},
{"run":0,"category":2,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/canvas_profile/field_type/object/id"]},
{"run":0,"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["state#/fields/canvas_profile/field_type/object/json_limits"]},
{"run":0,"category":3,"type":[19,990],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/canvas_profile/field_type/object/json_limits/field_type/object/max_bytes"]},
{"run":0,"category":3,"type":[19,970],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/canvas_profile/field_type/object/json_limits/field_type/object/max_depth"]},
{"run":0,"category":3,"type":[19,910],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/canvas_profile/field_type/object/json_limits/field_type/object/max_nodes"]},
{"run":0,"category":4,"secret":["no",10,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["state#/fields/canvas_profile/field_type/object/literal_props_only"]},
{"run":0,"category":2,"type":[6,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/catalog_revision"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",20,"contents"],"restricted":"unresolved","targets":["state#/fields/chat_canvas_profile"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["state#/fields/chat_canvas_profile/field_type/object/actions"]},
{"run":0,"secret":["unresolved",20,"contents"],"personal":["unresolved",30,"contents"],"restricted":"unresolved","targets":["state#/fields/chat_canvas_profile/field_type/object/actions/field_type/array"]},
{"run":0,"category":1,"type":[4,960],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/chat_canvas_profile/field_type/object/actions/field_type/array/object/description"]},
{"run":0,"category":1,"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["state#/fields/chat_canvas_profile/field_type/object/actions/field_type/array/object/params/field_type/array"]},
{"run":0,"category":0,"type":[0,870],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/chat_canvas_profile/field_type/object/actions/field_type/array/object/renderers/field_type/array"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["state#/fields/chat_canvas_profile/field_type/object/components"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",20,"contents"],"restricted":"unresolved","targets":["state#/fields/chat_canvas_profile/field_type/object/components/field_type/array"]},
{"run":0,"category":1,"type":[4,940],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/chat_canvas_profile/field_type/object/components/field_type/array/object/description"]},
{"run":0,"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["state#/fields/chat_canvas_profile/field_type/object/components/field_type/array/object/events/field_type/array"]},
{"run":0,"secret":["no",10,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["state#/fields/chat_canvas_profile/field_type/object/components/field_type/array/object/props/field_type/array"]},
{"run":0,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/chat_canvas_profile/field_type/object/components/field_type/array/object/slots/field_type/array"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["state#/fields/chat_canvas_profile/field_type/object/evidence"]},
{"run":0,"category":0,"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/chat_canvas_profile/field_type/object/evidence/field_type/object/assurance"]},
{"run":0,"category":2,"type":[8,1000],"secret":["no",0,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["state#/fields/chat_canvas_profile/field_type/object/evidence/field_type/object/profile_sha256"]},
{"run":0,"category":8,"type":[20,990],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/chat_canvas_profile/field_type/object/evidence/field_type/object/repository"]},
{"run":0,"category":8,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/chat_canvas_profile/field_type/object/evidence/field_type/object/source_revision"]},
{"run":0,"category":2,"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["state#/fields/chat_canvas_profile/field_type/object/id"]},
{"run":0,"category":3,"type":[19,980],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/chat_canvas_profile/field_type/object/max_bytes"]},
{"run":0,"category":3,"type":[19,790],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/chat_canvas_profile/field_type/object/max_depth"]},
{"run":0,"category":3,"type":[19,920],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/chat_canvas_profile/field_type/object/max_elements"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",0,"contents"],"restricted":"unresolved","targets":["state#/fields/components"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",20,"contents"],"restricted":"unresolved","targets":["state#/fields/components/field_type/array"]},
{"run":0,"category":1,"type":[4,920],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/components/field_type/array/object/description"]},
{"run":0,"category":1,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/components/field_type/array/object/events/field_type/array"]},
{"run":0,"category":1,"secret":["no",10,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["state#/fields/components/field_type/array/object/props/field_type/array"]},
{"run":0,"category":1,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/components/field_type/array/object/slots/field_type/array"]},
{"run":0,"secret":["no",50,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["state#/fields/config"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["state#/fields/core_exports"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["state#/fields/core_exports/field_type/array"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["state#/fields/directives"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["state#/fields/directives/field_type/array"]},
{"run":0,"category":0,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/directives/field_type/array/object/category","state#/fields/validation_checks/field_type/array/object/category"]},
{"run":0,"category":1,"type":[4,970],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/directives/field_type/array/object/description","state#/fields/validation_checks/field_type/array/object/description"]},
{"run":0,"category":9,"type":[16,890],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/directives/field_type/array/object/name","state#/fields/validation_checks/field_type/array/object/name"]},
{"run":0,"secret":["unresolved",40,"contents"],"personal":["unresolved",50,"contents"],"restricted":"unresolved","targets":["state#/fields/generator_context"]},
{"run":0,"category":1,"type":[4,880],"secret":["no",20,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["state#/fields/generator_context/field_type/object/advice"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",20,"contents"],"restricted":"unresolved","targets":["state#/fields/generator_context/field_type/object/metrics"]},
{"run":0,"category":3,"type":[12,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/generator_context/field_type/object/metrics/field_type/object/drawings"]},
{"run":0,"category":3,"type":[12,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/generator_context/field_type/object/metrics/field_type/object/elements"]},
{"run":0,"category":3,"type":[12,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/generator_context/field_type/object/metrics/field_type/object/interactive"]},
{"run":0,"category":3,"type":[12,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/generator_context/field_type/object/metrics/field_type/object/single_group"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["state#/fields/generator_context/field_type/object/metrics/field_type/object/usage"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["state#/fields/generator_context/field_type/object/metrics/field_type/object/usage/field_type/json_schema"]},
{"run":0,"category":3,"type":[12,900],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"unresolved","targets":["state#/fields/generator_context/field_type/object/metrics/field_type/object/usage/field_type/json_schema/additionalProperties"]},
{"run":0,"category":3,"type":[12,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/generator_context/field_type/object/metrics/field_type/object/with_state"]},
{"run":0,"category":2,"type":[1,700],"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["state#/fields/generator_context/field_type/object/reference_ids"]},
{"run":0,"category":2,"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["state#/fields/generator_context/field_type/object/reference_ids/field_type/array"]},
{"run":0,"category":2,"type":[6,970],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/generator_context/field_type/object/reference_version"]},
{"run":0,"category":6,"type":[9,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/generator_context/field_type/object/reviewed_at"]},
{"run":0,"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["state#/fields/packages"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["state#/fields/packages/field_type/array"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["state#/fields/renderers"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["state#/fields/renderers/field_type/array"]},
{"run":0,"category":1,"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["state#/fields/renderers/field_type/array/object/exports/field_type/array"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["state#/fields/source"]},
{"run":0,"category":8,"type":[13,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/source/field_type/object/commit"]},
{"run":0,"category":2,"type":[21,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/source/field_type/object/docs_url"]},
{"run":0,"category":2,"type":[21,820],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/source/field_type/object/repository_url"]},
{"run":0,"category":1,"type":[4,980],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/source/field_type/object/summary"]},
{"run":0,"category":2,"type":[21,970],"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/source_locator"]},
{"run":0,"category":2,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/source_system"]},
{"run":0,"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["state#/fields/spec_contract"]},
{"run":0,"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["state#/fields/spec_contract/field_type/object/element_fields"]},
{"run":0,"category":1,"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["state#/fields/spec_contract/field_type/object/element_fields/field_type/array"]},
{"run":0,"category":1,"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/spec_contract/field_type/object/elements_field"]},
{"run":0,"category":0,"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["state#/fields/spec_contract/field_type/object/patch_ops"]},
{"run":0,"category":1,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/spec_contract/field_type/object/patch_ops/field_type/array"]},
{"run":0,"category":10,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/spec_contract/field_type/object/root_field"]},
{"run":0,"category":2,"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/spec_contract/field_type/object/state_field"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/status"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"yes","reasons":[0],"targets":["state#/fields/ui_authoring"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["state#/fields/ui_authoring/field_type/object/documents"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["state#/fields/ui_authoring/field_type/object/documents/field_type/array"]},
{"run":0,"category":1,"type":[4,980],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/ui_authoring/field_type/object/documents/field_type/array/object/adaptation"]},
{"run":0,"category":2,"type":[21,960],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/ui_authoring/field_type/object/documents/field_type/array/object/content"]},
{"run":0,"category":2,"type":[22,780],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/ui_authoring/field_type/object/documents/field_type/array/object/path"]},
{"run":0,"category":8,"type":[20,980],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/ui_authoring/field_type/object/documents/field_type/array/object/repository"]},
{"run":0,"category":8,"type":[13,970],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/ui_authoring/field_type/object/documents/field_type/array/object/revision"]},
{"run":0,"category":2,"type":[8,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/ui_authoring/field_type/object/documents/field_type/array/object/sha256"]},
{"run":0,"category":10,"type":[23,990],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/ui_authoring/field_type/object/documents/field_type/array/object/source_path"]},
{"run":0,"category":2,"type":[8,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/ui_authoring/field_type/object/documents/field_type/array/object/upstream_sha256"]},
{"run":0,"category":2,"type":[6,990],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/ui_authoring/field_type/object/format"]},
{"run":0,"category":5,"type":[7,790],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"yes","reasons":[0],"targets":["state#/fields/ui_authoring/field_type/object/instructions"]},
{"run":0,"category":10,"type":[23,870],"secret":["unresolved",10,"contents"],"personal":["unresolved",0,"contents"],"restricted":"unresolved","targets":["state#/fields/ui_authoring/field_type/object/prompt_document_paths"]},
{"run":0,"category":10,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"unresolved","targets":["state#/fields/ui_authoring/field_type/object/prompt_document_paths/field_type/array"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["state#/fields/validation_checks"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["state#/fields/validation_checks/field_type/array"]}
]}"####,
    }
}
// End source-owned Jev field context.
