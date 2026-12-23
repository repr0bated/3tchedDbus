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
const PLUGIN_VERSION: &str = "3.2.0";
const PLUGIN_CATEGORY: &str = "software";
const PLUGIN_DESCRIPTION: &str = "json-render catalog projection — schema, specs, catalogs, renderers, actions, validation, and upstream API inventory";
const PLUGIN_DISPLAY_NAME: &str = "GB.JsonRender";
const JSON_RENDER_SOURCE_COMMIT: &str = "e2d00faeaabe2871ca18a4594a9ec39a245f9b6c";

/// Runtime projection for the json-render generative UI framework.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.software.plugin.json-render.schema@v2"))]
#[schemars(extend("x-oscal-category" = "software"))]
pub struct JsonRenderState {
    /* x-3tched-field-context: {"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_6edb3e231dde9fe1f96b5994_structured-v3_0","chunk_sha256":"d7679dce24d1fc32fab919de2793fad6897a76cce8654ebc87c0d4844cf538d0","source_sha256":"55323a1f9de36d55395ff94f45c1ec39ae2b5e4ccf5d1a304b4d198a4a46a528","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/baseline-reviewer/catalog-with-profile-ui2.sef.json","version_id":"ver_6edb3e231dde9fe1f96b5994"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"dbabf9cbad5f727fa3d496f97bac23f13941cb59d3849a8fe6e56dd280ff30ce","unstructured":"yes"} */ /// Public, versioned UI-authoring instructions and upstream references.
    /// Immutable schema defaults; never caller state or an execution grant.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "src.software.plugin.json-render.ui-authoring@v1"))]
    pub ui_authoring: authoring::UiAuthoring,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6f05282fa117ba4a454e95362e159a15067678a9b2520a6f194b37c6dcfab0b6","unstructured":"yes"} */ /// Plugin-owned generated Canvas contract checked against the active UI
    /// source. Distinct from the upstream reference inventory; no deployment claim.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "exp.software.plugin.json-render.canvas-profile@v3"))]
    pub canvas_profile: canvas_profile::CanvasProfile,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"49cee2b1483b2ca348c00e082686621c40ed24d51043d930f2b2f3835ed1813a","unstructured":"yes"} */ /// The 3tched chat Canvas contract imported from the UI's own export:
    /// what chat canvases, gallery candidates and promoted catalog entries
    /// are composed from. Static compositions only; no deployment claim.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "exp.software.plugin.json-render.chat-canvas-profile@v1"))]
    pub chat_canvas_profile: chat_canvas::ChatCanvasProfile,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_fd9a0b4cef798d0217e1701d_structured-v3_0","chunk_sha256":"fe23c19dc201f3ba66b7c8859cf74f920f89b2cf7a059521d593935efc6f17aa","source_sha256":"9dabcd5445380d403372eca035563a4d76b407f59658489ad4d057d78a074e90","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/docs/content/demos/csx/baseline-reviewer/catalog-with-profile-ui.sef.json","version_id":"ver_fd9a0b4cef798d0217e1701d"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"fd66d4b62c48e5c4840b9ba74ce5d8b828f314357c080527584decb9c09fbeec","unstructured":"yes"} */ /// Whole-application generator profile (UiRender / response_mode=application).
    /// Same pop-art catalog as chat_canvas_profile plus application* composites.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "exp.software.plugin.json-render.application-profile@v1"))]
    pub application_profile: application::ApplicationProfile,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"d0f31c81be7e2c38957e87500f8b7d0e76a8a5eb11506d68089408051258695e","unstructured":"yes"} */ /// Operational status of the catalog projection.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.json-render.status@v2"))]
    pub status: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"99e15eb380f5b63a0d1b3f1d52213090b79f9794f08245ec9c420420a669a8ad","unstructured":"yes"} */ /// Source authority used to define this projection.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "src.software.plugin.json-render.source@v2"))]
    pub source: JsonRenderSource,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"129c55be8da8700e3fe2dd4d640a42b266d60ea3991176ef687e75534a4a73b7","unstructured":"yes"} */ /// Local policy for exposing json-render through D-Bus projections.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "sch.software.plugin.json-render.config@v2"))]
    pub config: JsonRenderConfig,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f052afcc8fef1e7ee90df49eb2b3120b1d4f1e66d9f7475bd77f69d980039d75","unstructured":"yes"} */ /// Flat UI tree contract used by json-render specs.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "sch.software.plugin.json-render.spec-contract@v2"))]
    pub spec_contract: SpecContract,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"380ed9be475224a6f17393e9077468c96479363b7c08168e805db17f79075be2","unstructured":"yes"} */ /// Package inventory observed from the upstream workspace.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.json-render.packages@v2"))]
    pub packages: Vec<JsonRenderPackage>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"202287ceeb87852007e795363ece9d1b9fba559347b6caec9563e257432ac45c","unstructured":"yes"} */ /// Core exported functions and schemas available to hosts.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.json-render.core-exports@v2"))]
    pub core_exports: Vec<ApiExport>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ab2863c9a7720515ac2da682ee01d6152fafd9b6f56af319d8dbc606c9c959f4","unstructured":"yes"} */ /// Renderer packages and their host integration surfaces.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "exp.software.plugin.json-render.renderers@v2"))]
    pub renderers: Vec<RendererSurface>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7673468d19c762cc6477fde05e0cc813154632d264c7800e6e90eec715fc4a51","unstructured":"yes"} */ /// Catalog component declarations from the shadcn catalog exemplar.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "exp.software.plugin.json-render.components@v2"))]
    pub components: Vec<ComponentDecl>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"7f048b51b1bd8a97f75dc13ab9733c1904ff4f5427ed9105a3d15903f9eac28b","unstructured":"yes"} */ /// Built-in runtime actions exposed by the SvelteKit action provider.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "exp.software.plugin.json-render.actions@v2"))]
    pub actions: Vec<ActionDecl>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f660b1a24a2ec1d5ea2779b7e1862a9c868193233020cf01e2718f4a3e95f542","unstructured":"yes"} */ /// Validation checks built into the core validation module.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.json-render.validation-checks@v2"))]
    pub validation_checks: Vec<NamedCapability>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c1eec180b4a3cdaa918f66d22bd583514c72110b2beb3ef429c612951da37aac","unstructured":"yes"} */ /// Built-in and custom directive vocabulary.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.json-render.directives@v2"))]
    pub directives: Vec<NamedCapability>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"efec5f3110bb93ad1858e64730cf6a59d7635c68ea995882bf5c728bf5e70aee","unstructured":"no"} */ /// Durable active-catalog revision from Cozo gallery (OD-93). Zero until
    /// the bridge projects promoted entries into this state.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.json-render.catalog-revision@v1"))]
    pub catalog_revision: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5620faa5c8a3c56ad6b1598304de7c325a125f63c47d2a341bc18ea5e100317c","unstructured":"yes"} */ /// Names of promoted active-catalog entries for normal chat composition.
    #[serde(default)]
    #[schemars(
        extend("x-oscal-subid" = "obs.software.plugin.json-render.active-catalog-names@v1")
    )]
    pub active_catalog_entry_names: Vec<String>,
}

/// Source provenance for this plugin's curated json-render model.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "src.software.plugin.json-render.source.schema@v2"))]
pub struct JsonRenderSource {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"14b360ee3bdc4467317ad804fcf8f75d2c29b36829f746ad56be63d9018c5b12","unstructured":"yes"} */ /// Documentation home page.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "src.software.plugin.json-render.source-docs@v2"))]
    pub docs_url: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"1a149680de5c1dd753937c3875382113dced0b7879578bd24736f8484d44e444","unstructured":"yes"} */ /// Upstream repository URL.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "src.software.plugin.json-render.source-repository@v2"))]
    pub repository_url: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"fcaeaca6678d889c0c0296bb0f3681692a0da22bbbd1bd36f08822e0415f94b1","unstructured":"yes"} */ /// Upstream commit inspected for package and API inventory.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "src.software.plugin.json-render.source-commit@v2"))]
    pub commit: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"210e9c04808b7499ba1c45994e7a98b66b9cd9ebf532b3bd983cd20c644cfaab","unstructured":"yes"} */ /// Short source summary.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"283047bee51bd5642fce439648fe854754a7e32389184f8a1a1d052f5245ab4f","unstructured":"no"} */ /// Allow catalog metadata to be exposed through D-Bus.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.plugin.json-render.config-catalog-exposure@v2"))]
    pub expose_catalog: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"18e1635d582b16671977834f65817e20edcf11b6250a96d5d68bf2503dc1d7a9","unstructured":"no"} */ /// Allow prompt-building metadata to be exposed through D-Bus.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.plugin.json-render.config-prompt-exposure@v2"))]
    pub expose_prompt_surface: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"319fcfb77453f54ecbf4f168c8f0b272b7b24a6d666935ae9fbd5fda2d24e031","unstructured":"no"} */ /// Default schema export mode.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.plugin.json-render.config-schema-mode@v2"))]
    pub schema_mode: JsonSchemaMode,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"c28ca9f0c7d042835cf589057b91c80da56d92acbf94fa17e6e6e74aaca4daa3","unstructured":"no"} */ /// Default renderer target for UI projection previews.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ed5203c9caef84fd6cb596e6ebe048f5583d027d2b9c4dcabecb02fe39b4e711","unstructured":"yes"} */ /// Required root element key.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "sch.software.plugin.json-render.spec-root@v2"))]
    pub root_field: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"43156940e2751bec18ca4fb6527d41c9555f4e25c62640aee720757edfc0eb75","unstructured":"yes"} */ /// Required elements map.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "sch.software.plugin.json-render.spec-elements@v2"))]
    pub elements_field: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"66c55507d85255a55026f8360d823dc4ce602e2e2db4fb8b0c9d58cb49530373","unstructured":"yes"} */ /// Optional initial state field.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "sch.software.plugin.json-render.spec-state@v2"))]
    pub state_field: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3437782bdace7314d64c6fa228089424d53cbdeaf1dece4ff43d5d04aabe9b8b","unstructured":"yes"} */ /// UI element fields recognized by core.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "sch.software.plugin.json-render.element-fields@v2"))]
    pub element_fields: Vec<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c6c1cc6e175e687e128a71990095b657d0b941c5dd331e4b1dcc7065e00493a7","unstructured":"yes"} */ /// Supported JSON Patch operations for streaming edits.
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
                "watch".to_string(),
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"df27ace3f2b6fdb50b6bd909427c9974fd924e5441ef92c67ce6094b518470f5","unstructured":"yes"} */ /// Workspace folder name.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.json-render.package-folder@v2"))]
    pub folder: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"30dfaa5ce162b708547edd9598518d01e3e0196b5c2256bcd48e11f9d518fa28","unstructured":"yes"} */ /// npm package name.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.json-render.package-name@v2"))]
    pub package_name: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_ffff43f05a7a24624fecd1f3_structured-v3_9","chunk_sha256":"a457eb2ee471a52deb187d87aa9bfcc13cc48d39d765a695ff29ae78b6ba7bd5","source_sha256":"ce95b3b3ea8de87c020ad4a91075241f6f863a77afe212ee828009830d6042d1","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_component_schema.json","version_id":"ver_ffff43f05a7a24624fecd1f3"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"3bf71e5340a0c6c4a6da17534bb997dc38e09f998dccc14c9c8cd379daa7a1aa","unstructured":"yes"} */ /// Package version observed upstream.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.json-render.package-version@v2"))]
    pub version: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"54f4ac24fcf19d8162f77d8bad626bb977a8394a2bd7b1f9424747c70298c2d7","unstructured":"yes"} */ /// Package role in the json-render system.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.json-render.package-role@v2"))]
    pub role: String,
}

/// Public API export or host method.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "obs.software.plugin.json-render.api-export.schema@v2"))]
pub struct ApiExport {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"8aed6345ba68234d03546b6d70426f1fa3b01cc491c07c6ed6fa62175c80fe64","unstructured":"yes"} */ /// Exported symbol.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.json-render.api-export-name@v2"))]
    pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"11e9510604bb7b75033c1d80c6b3c7d4a7a2406df27ac1c243f3409fe115eed3","unstructured":"yes"} */ /// Package or module that owns this symbol.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.json-render.api-export-package@v2"))]
    pub package: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f88c6d4aece0c87aa5da3300ceec94b28e4279acd2cc9a53c5bd382b127a7d68","unstructured":"yes"} */ /// Export kind.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.json-render.api-export-kind@v2"))]
    pub kind: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"192c269ceb15adbd5ed47768941a8290857fa2d18c84611d526a4a4f50af66eb","unstructured":"yes"} */ /// Operational category.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.json-render.api-export-category@v2"))]
    pub category: String,
}

/// Renderer package surface.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "exp.software.plugin.json-render.renderer.schema@v2"))]
pub struct RendererSurface {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"0985f7a522f0f7b408da42636877022af7d463e7c549aea61758fa4ca4b4d639","unstructured":"yes"} */ /// Renderer identifier.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "exp.software.plugin.json-render.renderer-id@v2"))]
    pub id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a19f38d803f53a94ad1ed2d597bd0c13b70ae096f02a1017aff1b218e457ca53","unstructured":"yes"} */ /// Package providing this renderer.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "exp.software.plugin.json-render.renderer-package@v2"))]
    pub package_name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"93d2a031572e335eaabefe301ddd3180c38a3f0086971f19c4b92bd63e1820cd","unstructured":"yes"} */ /// Render target.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "exp.software.plugin.json-render.renderer-target@v2"))]
    pub target: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1a2009530fbdc7da169fb0cd5ebd78ecfaac0e713307d5fc002cf00e6e61420b","unstructured":"yes"} */ /// Important exported host methods.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "exp.software.plugin.json-render.renderer-exports@v2"))]
    pub exports: Vec<String>,
}

/// Catalog component declaration.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "exp.software.plugin.json-render.component.schema@v2"))]
pub struct ComponentDecl {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d09bf02a3ad2d11c88bf268b734e611054ae49e55ef8690e9d5a392001975513","unstructured":"yes"} */ /// Component name.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "exp.software.plugin.json-render.component-name@v2"))]
    pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ac13ff62b8987034388241168ab1a3c8bd33138b3ea1a20058d6956331d7fab3","unstructured":"unresolved"} */ /// Component category.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "exp.software.plugin.json-render.component-category@v2"))]
    pub category: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"20aa66aa7190c5cdf8bf73bf563e7b4d0c2ee695bf897be26dc601c2e85bba36","unstructured":"yes"} */ /// Required or commonly used props.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "exp.software.plugin.json-render.component-props@v2"))]
    pub props: Vec<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"48347d37b822a1fbdcde47896d6e1976e99ccd59f7ddcf95cf1aabbbe0329df6","unstructured":"yes"} */ /// Exact Draft 7 schema extracted once from the pinned upstream Zod
    /// declaration. This structured value is the validation/export authority.
    pub props_schema: JsonValue,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2a35cb62c77232b78165ccd1f64a0e9be800cc4bd88953ec7aa81dea6fe23651","unstructured":"yes"} */ /// Named child slots accepted by the component.
    #[serde(default)]
    pub slots: Vec<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dbd2ed30faabecf9e9edafb652fbfeb54ae5fe95a1353de7af9e86df2a267db5","unstructured":"yes"} */ /// Supported event names.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "exp.software.plugin.json-render.component-events@v2"))]
    pub events: Vec<String>,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_088bff5d37cbecd11c15a57a_structured-v3_233","chunk_sha256":"4f8429e742947c8d7a4d9f82d1875562b789b01b63a1fb360cd2bf898394cf2c","source_sha256":"fd1012d4dcb7c1a48a2aabe81e8cb6a82adfc7de0fe29c870c546be1c5ee2cc5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/format-converter/fromXML/oscal-catalog_XMLtoJSON_converter.sef.json","version_id":"ver_088bff5d37cbecd11c15a57a"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"content","source_fingerprint":"4f8b94aab3a255a57dc1717a93e4e50d04acbd8dc98730836e7f47a1b8ddcb72","unstructured":"yes"} */ /// Human-readable description.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "exp.software.plugin.json-render.component-description@v2"))]
    pub description: String,
}

/// Runtime action declaration.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "exp.software.plugin.json-render.action.schema@v2"))]
pub struct ActionDecl {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"737b4e1ff35438bd5871bab7e4c5a94afb03cd61d9b2d8e8e73bc3d3c51b5315","unstructured":"yes"} */ /// Action name.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "exp.software.plugin.json-render.action-name@v2"))]
    pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0df5d98732dfd1cd0c6cfd2eb01b90c01a047dc44633d2abf177b87c5e71ca14","unstructured":"yes"} */ /// Action parameter names.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "exp.software.plugin.json-render.action-params@v2"))]
    pub params: Vec<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"79de76ece60efea4add26808ee0db71c179deb107aeec1d91184ba114b477fd6","unstructured":"yes"} */ /// Exact parameter schema for this built-in action.
    pub params_schema: JsonValue,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f6034ee08a0922878fae4f51402bbd37a42d56bf9704163156b36c5a6dea01b5","unstructured":"yes"} */ /// Renderer targets whose pinned provider implements this action.
    pub renderers: Vec<RendererTarget>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"9e807219032b378ccf89a7512cb3709f372c7de9f1050d9d0afc6852fbb99562","unstructured":"no"} */ /// Whether the action mutates state.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "exp.software.plugin.json-render.action-mutates-state@v2"))]
    pub mutates_state: bool,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_489314cd0f2450476711cec5_structured-v3_50","chunk_sha256":"f4a385bb790a0f1aeaea9e02c625dc3c5e754699b65fc0b0b495e71855a05a35","source_sha256":"f53c67f5f64cc49c9b3512834d2baa2f8da841cf2cc0c361e6d77ecce0f3d077","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_complete_schema.json","version_id":"ver_489314cd0f2450476711cec5"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"content","source_fingerprint":"af8683977df15a9423655d42c48222798821e207590e8dc4c4ecac00833d2e46","unstructured":"yes"} */ /// Human-readable description.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "exp.software.plugin.json-render.action-description@v2"))]
    pub description: String,
}

/// Named capability for validation, directives, and feature inventories.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "obs.software.plugin.json-render.capability.schema@v2"))]
pub struct NamedCapability {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4129d2ee6738666506f693e07c06f714577a9e79ef831f29d0101dd91df4ee2a","unstructured":"yes"} */ /// Capability name.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.json-render.capability-name@v2"))]
    pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"00fcb3f0389fd45025ea0780f0fce3bb7f5564da2860074f0ed62a0ab516e9eb","unstructured":"yes"} */ /// Capability category.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.json-render.capability-category@v2"))]
    pub category: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"793f68f742aba2aa75bc08891f31129915a72431fb9019188d25541ec11f05ca","unstructured":"yes"} */ /// Short description.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.json-render.capability-description@v2"))]
    pub description: String,
}

/// D-Bus method surface exposed by this state plugin.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "exp.software.plugin.json-render.method.schema@v2"))]
pub struct MethodSurface {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4efdff26a52b117c407e3b4613db9bc670307b228dd8a426447b12fe1713b937","unstructured":"yes"} */ /// D-Bus method name.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "exp.software.plugin.json-render.method-name@v2"))]
    pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e11fcd7009fe5b6eccc7c03517b989281e65d8ab033c9d13041027956fc4f574","unstructured":"yes"} */ /// Read or mutation side effect.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "exp.software.plugin.json-render.method-side-effect@v2"))]
    pub side_effect: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"db2b66bb8c762b4bfdbb4f4e1fd3c3942c57a45cc5cf8c9fa27b5cea4379daed","unstructured":"yes"} */ /// Required capability.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "exp.software.plugin.json-render.method-capability@v2"))]
    pub required_capability: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_7a877f9d2e52a3a9acb60b0f_structured-v3_58","chunk_sha256":"ab5273b1afbde333646d5fb30fa0eaff5438a4601e30a01ea9c16203df727339","source_sha256":"2761fc44975dd3715a6f504cffdaa30a456933d681182074f026ca02e5f815fb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-171/rev3/yaml/NIST_SP800-171_rev3_catalog.yaml","version_id":"ver_7a877f9d2e52a3a9acb60b0f"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"58514773772fc14e625e17e4f82470045121c8aa19d580d8e8a9d9746d72ab72","unstructured":"yes"} */ /// Stable OSCAL subid for the method.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "exp.software.plugin.json-render.method-subid@v2"))]
    pub subid: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"45400f0f8ac84a92a8279a044585630e7ad8f01005bcdbb65a13df6b5ef03546","unstructured":"no"} */ /// Whether current persisted policy permits this method's metadata surface.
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
        Self {
            ui_authoring: authoring::UiAuthoring::default(),
            canvas_profile: canvas_profile::CanvasProfile::default(),
            chat_canvas_profile: chat_canvas::ChatCanvasProfile::default(),
            application_profile: application::ApplicationProfile::default(),
            status: "catalog_snapshot".to_string(),
            source: JsonRenderSource::default(),
            config: JsonRenderConfig::default(),
            spec_contract: SpecContract::default(),
            packages: default_packages(),
            core_exports: default_core_exports(),
            renderers: default_renderers(),
            components: default_components(),
            actions: default_actions(),
            validation_checks: default_validation_checks(),
            directives: default_directives(),
            catalog_revision: 0,
            active_catalog_entry_names: Vec::new(),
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
    schema
        .fields
        .get_mut("ui_authoring")
        .expect("UI authoring is a declared schema field")
        .read_only = true;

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

    gallery::declare_methods(&mut schema);
    schema.capabilities.insert(
        "json_render.read".to_string(),
        op_state_store::CapabilityDecl {
            id: "json_render.read".to_string(),
            description: "Grants: get_config, get_health, list_tools, list_packages, get_package, list_components, get_component_schema, list_actions, list_core_exports, list_renderers, get_spec_schema, validate_spec, export_json_schema, build_prompt_surface.".to_string(),
        },
    );
    schema.capabilities.insert(
        "json_render.invoke".to_string(),
        op_state_store::CapabilityDecl {
            id: "json_render.invoke".to_string(),
            description: "Grants: set_config.".to_string(),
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

fn default_components() -> Vec<ComponentDecl> {
    catalog_v019::components()
}

fn default_actions() -> Vec<ActionDecl> {
    [
        (
            "setState",
            vec!["statePath", "value"],
            true,
            "Set a state value by JSON Pointer path.",
            vec![RendererTarget::SvelteKit],
        ),
        (
            "pushState",
            vec!["statePath", "value", "clearStatePath"],
            true,
            "Append an item to an array in state.",
            vec![RendererTarget::SvelteKit],
        ),
        (
            "removeState",
            vec!["statePath", "index"],
            true,
            "Remove an array item by index.",
            vec![RendererTarget::SvelteKit],
        ),
        (
            "validateForm",
            vec!["statePath"],
            true,
            "Run registered validation and write the result to state.",
            vec![RendererTarget::SvelteKit],
        ),
    ]
    .into_iter()
    .map(
        |(name, params, mutates_state, description, renderers)| ActionDecl {
            name: name.to_string(),
            params: params.into_iter().map(str::to_string).collect(),
            params_schema: runtime_contract::builtin_action_params_schema(name),
            renderers,
            mutates_state,
            description: description.to_string(),
        },
    )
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
            "$index",
            "built-in-prop",
            "Resolve the current repeat index.",
        ),
        (
            "$bindState",
            "built-in-prop",
            "Create a two-way state binding.",
        ),
        (
            "$bindItem",
            "built-in-prop",
            "Create a repeat item binding.",
        ),
        ("$cond", "built-in-prop", "Conditional prop expression."),
        ("$computed", "built-in-prop", "Computed prop expression."),
        (
            "$template",
            "built-in-prop",
            "Template string prop expression.",
        ),
        ("$format", "directive-pack", "Locale-aware formatting."),
        ("$math", "directive-pack", "Math expression helper."),
        ("$concat", "directive-pack", "Concatenate values."),
        ("$count", "directive-pack", "Count collection values."),
        ("$truncate", "directive-pack", "Truncate text."),
        ("$pluralize", "directive-pack", "Pluralize labels."),
        ("$join", "directive-pack", "Join collections."),
        ("$t", "directive-pack", "i18n translation lookup."),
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
        contract_sha256: "45ef22872d59ac4c3eee65d4a4b5db6b95d6cec58d050ccb4f87d087c4fb9292",
        annotations_json: r####"{
"group#dbabf9cbad5f727fa3d496f97bac23f13941cb59d3849a8fe6e56dd280ff30ce":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_6edb3e231dde9fe1f96b5994_structured-v3_0","chunk_sha256":"d7679dce24d1fc32fab919de2793fad6897a76cce8654ebc87c0d4844cf538d0","source_sha256":"55323a1f9de36d55395ff94f45c1ec39ae2b5e4ccf5d1a304b4d198a4a46a528","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/baseline-reviewer/catalog-with-profile-ui2.sef.json","version_id":"ver_6edb3e231dde9fe1f96b5994"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"dbabf9cbad5f727fa3d496f97bac23f13941cb59d3849a8fe6e56dd280ff30ce","unstructured":"yes","targets":["state#/fields/ui_authoring"]},
"group#6f05282fa117ba4a454e95362e159a15067678a9b2520a6f194b37c6dcfab0b6":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6f05282fa117ba4a454e95362e159a15067678a9b2520a6f194b37c6dcfab0b6","unstructured":"yes","targets":["state#/fields/canvas_profile"]},
"group#49cee2b1483b2ca348c00e082686621c40ed24d51043d930f2b2f3835ed1813a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"49cee2b1483b2ca348c00e082686621c40ed24d51043d930f2b2f3835ed1813a","unstructured":"yes","targets":["state#/fields/chat_canvas_profile"]},
"group#fd66d4b62c48e5c4840b9ba74ce5d8b828f314357c080527584decb9c09fbeec":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_fd9a0b4cef798d0217e1701d_structured-v3_0","chunk_sha256":"fe23c19dc201f3ba66b7c8859cf74f920f89b2cf7a059521d593935efc6f17aa","source_sha256":"9dabcd5445380d403372eca035563a4d76b407f59658489ad4d057d78a074e90","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/docs/content/demos/csx/baseline-reviewer/catalog-with-profile-ui.sef.json","version_id":"ver_fd9a0b4cef798d0217e1701d"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"fd66d4b62c48e5c4840b9ba74ce5d8b828f314357c080527584decb9c09fbeec","unstructured":"yes","targets":["state#/fields/application_profile"]},
"group#d0f31c81be7e2c38957e87500f8b7d0e76a8a5eb11506d68089408051258695e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"d0f31c81be7e2c38957e87500f8b7d0e76a8a5eb11506d68089408051258695e","unstructured":"yes","targets":["state#/fields/status"]},
"group#99e15eb380f5b63a0d1b3f1d52213090b79f9794f08245ec9c420420a669a8ad":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"99e15eb380f5b63a0d1b3f1d52213090b79f9794f08245ec9c420420a669a8ad","unstructured":"yes","targets":["state#/fields/source"]},
"group#129c55be8da8700e3fe2dd4d640a42b266d60ea3991176ef687e75534a4a73b7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"129c55be8da8700e3fe2dd4d640a42b266d60ea3991176ef687e75534a4a73b7","unstructured":"yes","targets":["state#/fields/config"]},
"group#f052afcc8fef1e7ee90df49eb2b3120b1d4f1e66d9f7475bd77f69d980039d75":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f052afcc8fef1e7ee90df49eb2b3120b1d4f1e66d9f7475bd77f69d980039d75","unstructured":"yes","targets":["state#/fields/spec_contract"]},
"group#380ed9be475224a6f17393e9077468c96479363b7c08168e805db17f79075be2":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"380ed9be475224a6f17393e9077468c96479363b7c08168e805db17f79075be2","unstructured":"yes","targets":["state#/fields/packages"]},
"group#202287ceeb87852007e795363ece9d1b9fba559347b6caec9563e257432ac45c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"202287ceeb87852007e795363ece9d1b9fba559347b6caec9563e257432ac45c","unstructured":"yes","targets":["state#/fields/core_exports"]},
"group#ab2863c9a7720515ac2da682ee01d6152fafd9b6f56af319d8dbc606c9c959f4":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ab2863c9a7720515ac2da682ee01d6152fafd9b6f56af319d8dbc606c9c959f4","unstructured":"yes","targets":["state#/fields/renderers"]},
"group#7673468d19c762cc6477fde05e0cc813154632d264c7800e6e90eec715fc4a51":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7673468d19c762cc6477fde05e0cc813154632d264c7800e6e90eec715fc4a51","unstructured":"yes","targets":["state#/fields/components"]},
"group#7f048b51b1bd8a97f75dc13ab9733c1904ff4f5427ed9105a3d15903f9eac28b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"7f048b51b1bd8a97f75dc13ab9733c1904ff4f5427ed9105a3d15903f9eac28b","unstructured":"yes","targets":["state#/fields/actions"]},
"group#f660b1a24a2ec1d5ea2779b7e1862a9c868193233020cf01e2718f4a3e95f542":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f660b1a24a2ec1d5ea2779b7e1862a9c868193233020cf01e2718f4a3e95f542","unstructured":"yes","targets":["state#/fields/validation_checks"]},
"group#c1eec180b4a3cdaa918f66d22bd583514c72110b2beb3ef429c612951da37aac":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c1eec180b4a3cdaa918f66d22bd583514c72110b2beb3ef429c612951da37aac","unstructured":"yes","targets":["state#/fields/directives"]},
"group#efec5f3110bb93ad1858e64730cf6a59d7635c68ea995882bf5c728bf5e70aee":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"efec5f3110bb93ad1858e64730cf6a59d7635c68ea995882bf5c728bf5e70aee","unstructured":"no","targets":["state#/fields/catalog_revision"]},
"group#5620faa5c8a3c56ad6b1598304de7c325a125f63c47d2a341bc18ea5e100317c":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5620faa5c8a3c56ad6b1598304de7c325a125f63c47d2a341bc18ea5e100317c","unstructured":"yes","targets":["state#/fields/active_catalog_entry_names"]},
"group#14b360ee3bdc4467317ad804fcf8f75d2c29b36829f746ad56be63d9018c5b12":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"14b360ee3bdc4467317ad804fcf8f75d2c29b36829f746ad56be63d9018c5b12","unstructured":"yes","targets":["state#/fields/source/field_type/object/docs_url"]},
"group#1a149680de5c1dd753937c3875382113dced0b7879578bd24736f8484d44e444":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"1a149680de5c1dd753937c3875382113dced0b7879578bd24736f8484d44e444","unstructured":"yes","targets":["state#/fields/source/field_type/object/repository_url"]},
"group#fcaeaca6678d889c0c0296bb0f3681692a0da22bbbd1bd36f08822e0415f94b1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"fcaeaca6678d889c0c0296bb0f3681692a0da22bbbd1bd36f08822e0415f94b1","unstructured":"yes","targets":["state#/fields/source/field_type/object/commit"]},
"group#210e9c04808b7499ba1c45994e7a98b66b9cd9ebf532b3bd983cd20c644cfaab":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"210e9c04808b7499ba1c45994e7a98b66b9cd9ebf532b3bd983cd20c644cfaab","unstructured":"yes","targets":["state#/fields/source/field_type/object/summary"]},
"group#283047bee51bd5642fce439648fe854754a7e32389184f8a1a1d052f5245ab4f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"283047bee51bd5642fce439648fe854754a7e32389184f8a1a1d052f5245ab4f","unstructured":"no","targets":["method_input:set_config#/methods/set_config/args/$defs/JsonRenderConfig/properties/expose_catalog","method_result:get_config#/methods/get_config/returns/$defs/JsonRenderConfig/properties/expose_catalog","method_result:set_config#/methods/set_config/returns/$defs/JsonRenderConfig/properties/expose_catalog","state#/fields/config/field_type/object/expose_catalog"]},
"group#18e1635d582b16671977834f65817e20edcf11b6250a96d5d68bf2503dc1d7a9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"18e1635d582b16671977834f65817e20edcf11b6250a96d5d68bf2503dc1d7a9","unstructured":"no","targets":["method_input:set_config#/methods/set_config/args/$defs/JsonRenderConfig/properties/expose_prompt_surface","method_result:get_config#/methods/get_config/returns/$defs/JsonRenderConfig/properties/expose_prompt_surface","method_result:set_config#/methods/set_config/returns/$defs/JsonRenderConfig/properties/expose_prompt_surface","state#/fields/config/field_type/object/expose_prompt_surface"]},
"group#319fcfb77453f54ecbf4f168c8f0b272b7b24a6d666935ae9fbd5fda2d24e031":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"319fcfb77453f54ecbf4f168c8f0b272b7b24a6d666935ae9fbd5fda2d24e031","unstructured":"no","targets":["method_input:set_config#/methods/set_config/args/$defs/JsonRenderConfig/properties/schema_mode","method_result:get_config#/methods/get_config/returns/$defs/JsonRenderConfig/properties/schema_mode","method_result:set_config#/methods/set_config/returns/$defs/JsonRenderConfig/properties/schema_mode","state#/fields/config/field_type/object/schema_mode"]},
"group#c28ca9f0c7d042835cf589057b91c80da56d92acbf94fa17e6e6e74aaca4daa3":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"c28ca9f0c7d042835cf589057b91c80da56d92acbf94fa17e6e6e74aaca4daa3","unstructured":"no","targets":["method_input:set_config#/methods/set_config/args/$defs/JsonRenderConfig/properties/default_renderer","method_result:get_config#/methods/get_config/returns/$defs/JsonRenderConfig/properties/default_renderer","method_result:set_config#/methods/set_config/returns/$defs/JsonRenderConfig/properties/default_renderer","state#/fields/config/field_type/object/default_renderer"]},
"group#ed5203c9caef84fd6cb596e6ebe048f5583d027d2b9c4dcabecb02fe39b4e711":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ed5203c9caef84fd6cb596e6ebe048f5583d027d2b9c4dcabecb02fe39b4e711","unstructured":"yes","targets":["state#/fields/spec_contract/field_type/object/root_field"]},
"group#43156940e2751bec18ca4fb6527d41c9555f4e25c62640aee720757edfc0eb75":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"43156940e2751bec18ca4fb6527d41c9555f4e25c62640aee720757edfc0eb75","unstructured":"yes","targets":["state#/fields/spec_contract/field_type/object/elements_field"]},
"group#66c55507d85255a55026f8360d823dc4ce602e2e2db4fb8b0c9d58cb49530373":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"66c55507d85255a55026f8360d823dc4ce602e2e2db4fb8b0c9d58cb49530373","unstructured":"yes","targets":["state#/fields/spec_contract/field_type/object/state_field"]},
"group#3437782bdace7314d64c6fa228089424d53cbdeaf1dece4ff43d5d04aabe9b8b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3437782bdace7314d64c6fa228089424d53cbdeaf1dece4ff43d5d04aabe9b8b","unstructured":"yes","targets":["state#/fields/spec_contract/field_type/object/element_fields"]},
"group#c6c1cc6e175e687e128a71990095b657d0b941c5dd331e4b1dcc7065e00493a7":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c6c1cc6e175e687e128a71990095b657d0b941c5dd331e4b1dcc7065e00493a7","unstructured":"yes","targets":["state#/fields/spec_contract/field_type/object/patch_ops"]},
"group#df27ace3f2b6fdb50b6bd909427c9974fd924e5441ef92c67ce6094b518470f5":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"df27ace3f2b6fdb50b6bd909427c9974fd924e5441ef92c67ce6094b518470f5","unstructured":"yes","targets":["method_result:get_package#/methods/get_package/returns/$defs/JsonRenderPackage/properties/folder","method_result:list_packages#/methods/list_packages/returns/$defs/JsonRenderPackage/properties/folder","state#/fields/packages/field_type/array/object/folder"]},
"group#30dfaa5ce162b708547edd9598518d01e3e0196b5c2256bcd48e11f9d518fa28":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"30dfaa5ce162b708547edd9598518d01e3e0196b5c2256bcd48e11f9d518fa28","unstructured":"yes","targets":["method_result:get_package#/methods/get_package/returns/$defs/JsonRenderPackage/properties/package_name","method_result:list_packages#/methods/list_packages/returns/$defs/JsonRenderPackage/properties/package_name","state#/fields/packages/field_type/array/object/package_name"]},
"group#3bf71e5340a0c6c4a6da17534bb997dc38e09f998dccc14c9c8cd379daa7a1aa":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_ffff43f05a7a24624fecd1f3_structured-v3_9","chunk_sha256":"a457eb2ee471a52deb187d87aa9bfcc13cc48d39d765a695ff29ae78b6ba7bd5","source_sha256":"ce95b3b3ea8de87c020ad4a91075241f6f863a77afe212ee828009830d6042d1","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_component_schema.json","version_id":"ver_ffff43f05a7a24624fecd1f3"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"3bf71e5340a0c6c4a6da17534bb997dc38e09f998dccc14c9c8cd379daa7a1aa","unstructured":"yes","targets":["method_result:get_package#/methods/get_package/returns/$defs/JsonRenderPackage/properties/version","method_result:list_packages#/methods/list_packages/returns/$defs/JsonRenderPackage/properties/version","state#/fields/packages/field_type/array/object/version"]},
"group#54f4ac24fcf19d8162f77d8bad626bb977a8394a2bd7b1f9424747c70298c2d7":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"54f4ac24fcf19d8162f77d8bad626bb977a8394a2bd7b1f9424747c70298c2d7","unstructured":"yes","targets":["method_result:get_package#/methods/get_package/returns/$defs/JsonRenderPackage/properties/role","method_result:list_packages#/methods/list_packages/returns/$defs/JsonRenderPackage/properties/role","state#/fields/packages/field_type/array/object/role"]},
"group#8aed6345ba68234d03546b6d70426f1fa3b01cc491c07c6ed6fa62175c80fe64":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"8aed6345ba68234d03546b6d70426f1fa3b01cc491c07c6ed6fa62175c80fe64","unstructured":"yes","targets":["method_result:list_core_exports#/methods/list_core_exports/returns/$defs/ApiExport/properties/name","state#/fields/core_exports/field_type/array/object/name"]},
"group#11e9510604bb7b75033c1d80c6b3c7d4a7a2406df27ac1c243f3409fe115eed3":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"11e9510604bb7b75033c1d80c6b3c7d4a7a2406df27ac1c243f3409fe115eed3","unstructured":"yes","targets":["method_result:list_core_exports#/methods/list_core_exports/returns/$defs/ApiExport/properties/package","state#/fields/core_exports/field_type/array/object/package"]},
"group#f88c6d4aece0c87aa5da3300ceec94b28e4279acd2cc9a53c5bd382b127a7d68":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f88c6d4aece0c87aa5da3300ceec94b28e4279acd2cc9a53c5bd382b127a7d68","unstructured":"yes","targets":["method_result:list_core_exports#/methods/list_core_exports/returns/$defs/ApiExport/properties/kind","state#/fields/core_exports/field_type/array/object/kind"]},
"group#192c269ceb15adbd5ed47768941a8290857fa2d18c84611d526a4a4f50af66eb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"192c269ceb15adbd5ed47768941a8290857fa2d18c84611d526a4a4f50af66eb","unstructured":"yes","targets":["method_result:list_core_exports#/methods/list_core_exports/returns/$defs/ApiExport/properties/category","state#/fields/core_exports/field_type/array/object/category"]},
"group#0985f7a522f0f7b408da42636877022af7d463e7c549aea61758fa4ca4b4d639":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"0985f7a522f0f7b408da42636877022af7d463e7c549aea61758fa4ca4b4d639","unstructured":"yes","targets":["method_result:list_renderers#/methods/list_renderers/returns/$defs/RendererSurface/properties/id","state#/fields/renderers/field_type/array/object/id"]},
"group#a19f38d803f53a94ad1ed2d597bd0c13b70ae096f02a1017aff1b218e457ca53":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a19f38d803f53a94ad1ed2d597bd0c13b70ae096f02a1017aff1b218e457ca53","unstructured":"yes","targets":["method_result:list_renderers#/methods/list_renderers/returns/$defs/RendererSurface/properties/package_name","state#/fields/renderers/field_type/array/object/package_name"]},
"group#93d2a031572e335eaabefe301ddd3180c38a3f0086971f19c4b92bd63e1820cd":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"93d2a031572e335eaabefe301ddd3180c38a3f0086971f19c4b92bd63e1820cd","unstructured":"yes","targets":["method_result:list_renderers#/methods/list_renderers/returns/$defs/RendererSurface/properties/target","state#/fields/renderers/field_type/array/object/target"]},
"group#1a2009530fbdc7da169fb0cd5ebd78ecfaac0e713307d5fc002cf00e6e61420b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1a2009530fbdc7da169fb0cd5ebd78ecfaac0e713307d5fc002cf00e6e61420b","unstructured":"yes","targets":["method_result:list_renderers#/methods/list_renderers/returns/$defs/RendererSurface/properties/exports","state#/fields/renderers/field_type/array/object/exports"]},
"group#d09bf02a3ad2d11c88bf268b734e611054ae49e55ef8690e9d5a392001975513":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d09bf02a3ad2d11c88bf268b734e611054ae49e55ef8690e9d5a392001975513","unstructured":"yes","targets":["method_result:get_component_schema#/methods/get_component_schema/returns/$defs/ComponentDecl/properties/name","method_result:list_components#/methods/list_components/returns/$defs/ComponentDecl/properties/name","state#/fields/canvas_profile/field_type/object/components/field_type/array/object/name","state#/fields/chat_canvas_profile/field_type/object/components/field_type/array/object/name","state#/fields/components/field_type/array/object/name"]},
"group#ac13ff62b8987034388241168ab1a3c8bd33138b3ea1a20058d6956331d7fab3":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ac13ff62b8987034388241168ab1a3c8bd33138b3ea1a20058d6956331d7fab3","unstructured":"unresolved","targets":["method_result:get_component_schema#/methods/get_component_schema/returns/$defs/ComponentDecl/properties/category","method_result:list_components#/methods/list_components/returns/$defs/ComponentDecl/properties/category","state#/fields/canvas_profile/field_type/object/components/field_type/array/object/category","state#/fields/chat_canvas_profile/field_type/object/components/field_type/array/object/category","state#/fields/components/field_type/array/object/category"]},
"group#20aa66aa7190c5cdf8bf73bf563e7b4d0c2ee695bf897be26dc601c2e85bba36":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"20aa66aa7190c5cdf8bf73bf563e7b4d0c2ee695bf897be26dc601c2e85bba36","unstructured":"yes","targets":["method_result:get_component_schema#/methods/get_component_schema/returns/$defs/ComponentDecl/properties/props","method_result:list_components#/methods/list_components/returns/$defs/ComponentDecl/properties/props","state#/fields/canvas_profile/field_type/object/components/field_type/array/object/props","state#/fields/chat_canvas_profile/field_type/object/components/field_type/array/object/props","state#/fields/components/field_type/array/object/props"]},
"group#48347d37b822a1fbdcde47896d6e1976e99ccd59f7ddcf95cf1aabbbe0329df6":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"48347d37b822a1fbdcde47896d6e1976e99ccd59f7ddcf95cf1aabbbe0329df6","unstructured":"yes","targets":["method_result:get_component_schema#/methods/get_component_schema/returns/$defs/ComponentDecl/properties/props_schema","method_result:list_components#/methods/list_components/returns/$defs/ComponentDecl/properties/props_schema","state#/fields/canvas_profile/field_type/object/components/field_type/array/object/props_schema","state#/fields/chat_canvas_profile/field_type/object/components/field_type/array/object/props_schema","state#/fields/components/field_type/array/object/props_schema"]},
"group#2a35cb62c77232b78165ccd1f64a0e9be800cc4bd88953ec7aa81dea6fe23651":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2a35cb62c77232b78165ccd1f64a0e9be800cc4bd88953ec7aa81dea6fe23651","unstructured":"yes","targets":["method_result:get_component_schema#/methods/get_component_schema/returns/$defs/ComponentDecl/properties/slots","method_result:list_components#/methods/list_components/returns/$defs/ComponentDecl/properties/slots","state#/fields/canvas_profile/field_type/object/components/field_type/array/object/slots","state#/fields/chat_canvas_profile/field_type/object/components/field_type/array/object/slots","state#/fields/components/field_type/array/object/slots"]},
"group#dbd2ed30faabecf9e9edafb652fbfeb54ae5fe95a1353de7af9e86df2a267db5":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dbd2ed30faabecf9e9edafb652fbfeb54ae5fe95a1353de7af9e86df2a267db5","unstructured":"yes","targets":["method_result:get_component_schema#/methods/get_component_schema/returns/$defs/ComponentDecl/properties/events","method_result:list_components#/methods/list_components/returns/$defs/ComponentDecl/properties/events","state#/fields/canvas_profile/field_type/object/components/field_type/array/object/events","state#/fields/chat_canvas_profile/field_type/object/components/field_type/array/object/events","state#/fields/components/field_type/array/object/events"]},
"group#4f8b94aab3a255a57dc1717a93e4e50d04acbd8dc98730836e7f47a1b8ddcb72":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_088bff5d37cbecd11c15a57a_structured-v3_233","chunk_sha256":"4f8429e742947c8d7a4d9f82d1875562b789b01b63a1fb360cd2bf898394cf2c","source_sha256":"fd1012d4dcb7c1a48a2aabe81e8cb6a82adfc7de0fe29c870c546be1c5ee2cc5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/format-converter/fromXML/oscal-catalog_XMLtoJSON_converter.sef.json","version_id":"ver_088bff5d37cbecd11c15a57a"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"content","source_fingerprint":"4f8b94aab3a255a57dc1717a93e4e50d04acbd8dc98730836e7f47a1b8ddcb72","unstructured":"yes","targets":["method_result:get_component_schema#/methods/get_component_schema/returns/$defs/ComponentDecl/properties/description","method_result:list_components#/methods/list_components/returns/$defs/ComponentDecl/properties/description"]},
"group#737b4e1ff35438bd5871bab7e4c5a94afb03cd61d9b2d8e8e73bc3d3c51b5315":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"737b4e1ff35438bd5871bab7e4c5a94afb03cd61d9b2d8e8e73bc3d3c51b5315","unstructured":"yes","targets":["method_result:list_actions#/methods/list_actions/returns/$defs/ActionDecl/properties/name","state#/fields/actions/field_type/array/object/name","state#/fields/canvas_profile/field_type/object/actions/field_type/array/object/name"]},
"group#0df5d98732dfd1cd0c6cfd2eb01b90c01a047dc44633d2abf177b87c5e71ca14":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0df5d98732dfd1cd0c6cfd2eb01b90c01a047dc44633d2abf177b87c5e71ca14","unstructured":"yes","targets":["method_result:list_actions#/methods/list_actions/returns/$defs/ActionDecl/properties/params","state#/fields/actions/field_type/array/object/params","state#/fields/canvas_profile/field_type/object/actions/field_type/array/object/params"]},
"group#79de76ece60efea4add26808ee0db71c179deb107aeec1d91184ba114b477fd6":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"79de76ece60efea4add26808ee0db71c179deb107aeec1d91184ba114b477fd6","unstructured":"yes","targets":["method_result:list_actions#/methods/list_actions/returns/$defs/ActionDecl/properties/params_schema","state#/fields/actions/field_type/array/object/params_schema","state#/fields/canvas_profile/field_type/object/actions/field_type/array/object/params_schema"]},
"group#f6034ee08a0922878fae4f51402bbd37a42d56bf9704163156b36c5a6dea01b5":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f6034ee08a0922878fae4f51402bbd37a42d56bf9704163156b36c5a6dea01b5","unstructured":"yes","targets":["method_result:list_actions#/methods/list_actions/returns/$defs/ActionDecl/properties/renderers","state#/fields/actions/field_type/array/object/renderers","state#/fields/canvas_profile/field_type/object/actions/field_type/array/object/renderers"]},
"group#9e807219032b378ccf89a7512cb3709f372c7de9f1050d9d0afc6852fbb99562":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"9e807219032b378ccf89a7512cb3709f372c7de9f1050d9d0afc6852fbb99562","unstructured":"no","targets":["method_result:list_actions#/methods/list_actions/returns/$defs/ActionDecl/properties/mutates_state","state#/fields/actions/field_type/array/object/mutates_state","state#/fields/canvas_profile/field_type/object/actions/field_type/array/object/mutates_state"]},
"group#af8683977df15a9423655d42c48222798821e207590e8dc4c4ecac00833d2e46":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_489314cd0f2450476711cec5_structured-v3_50","chunk_sha256":"f4a385bb790a0f1aeaea9e02c625dc3c5e754699b65fc0b0b495e71855a05a35","source_sha256":"f53c67f5f64cc49c9b3512834d2baa2f8da841cf2cc0c361e6d77ecce0f3d077","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_complete_schema.json","version_id":"ver_489314cd0f2450476711cec5"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"content","source_fingerprint":"af8683977df15a9423655d42c48222798821e207590e8dc4c4ecac00833d2e46","unstructured":"yes","targets":["method_result:list_actions#/methods/list_actions/returns/$defs/ActionDecl/properties/description"]},
"group#4129d2ee6738666506f693e07c06f714577a9e79ef831f29d0101dd91df4ee2a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4129d2ee6738666506f693e07c06f714577a9e79ef831f29d0101dd91df4ee2a","unstructured":"yes","targets":["state#/fields/directives/field_type/array/object/name","state#/fields/validation_checks/field_type/array/object/name"]},
"group#00fcb3f0389fd45025ea0780f0fce3bb7f5564da2860074f0ed62a0ab516e9eb":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"00fcb3f0389fd45025ea0780f0fce3bb7f5564da2860074f0ed62a0ab516e9eb","unstructured":"yes","targets":["state#/fields/directives/field_type/array/object/category","state#/fields/validation_checks/field_type/array/object/category"]},
"group#793f68f742aba2aa75bc08891f31129915a72431fb9019188d25541ec11f05ca":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"793f68f742aba2aa75bc08891f31129915a72431fb9019188d25541ec11f05ca","unstructured":"yes","targets":["state#/fields/directives/field_type/array/object/description","state#/fields/validation_checks/field_type/array/object/description"]},
"group#4efdff26a52b117c407e3b4613db9bc670307b228dd8a426447b12fe1713b937":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4efdff26a52b117c407e3b4613db9bc670307b228dd8a426447b12fe1713b937","unstructured":"yes","targets":["method_result:list_tools#/methods/list_tools/returns/$defs/MethodSurface/properties/name"]},
"group#e11fcd7009fe5b6eccc7c03517b989281e65d8ab033c9d13041027956fc4f574":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e11fcd7009fe5b6eccc7c03517b989281e65d8ab033c9d13041027956fc4f574","unstructured":"yes","targets":["method_result:list_tools#/methods/list_tools/returns/$defs/MethodSurface/properties/side_effect"]},
"group#db2b66bb8c762b4bfdbb4f4e1fd3c3942c57a45cc5cf8c9fa27b5cea4379daed":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"db2b66bb8c762b4bfdbb4f4e1fd3c3942c57a45cc5cf8c9fa27b5cea4379daed","unstructured":"yes","targets":["method_result:list_tools#/methods/list_tools/returns/$defs/MethodSurface/properties/required_capability"]},
"group#58514773772fc14e625e17e4f82470045121c8aa19d580d8e8a9d9746d72ab72":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_7a877f9d2e52a3a9acb60b0f_structured-v3_58","chunk_sha256":"ab5273b1afbde333646d5fb30fa0eaff5438a4601e30a01ea9c16203df727339","source_sha256":"2761fc44975dd3715a6f504cffdaa30a456933d681182074f026ca02e5f815fb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-171/rev3/yaml/NIST_SP800-171_rev3_catalog.yaml","version_id":"ver_7a877f9d2e52a3a9acb60b0f"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"58514773772fc14e625e17e4f82470045121c8aa19d580d8e8a9d9746d72ab72","unstructured":"yes","targets":["method_result:list_tools#/methods/list_tools/returns/$defs/MethodSurface/properties/subid"]},
"group#45400f0f8ac84a92a8279a044585630e7ad8f01005bcdbb65a13df6b5ef03546":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"45400f0f8ac84a92a8279a044585630e7ad8f01005bcdbb65a13df6b5ef03546","unstructured":"no","targets":["method_result:list_tools#/methods/list_tools/returns/$defs/MethodSurface/properties/available"]},
"group#e56894bda5afae45c189bb7d563bd1b79f3f23551a564ca129469367b0c691a6":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e56894bda5afae45c189bb7d563bd1b79f3f23551a564ca129469367b0c691a6","unstructured":"yes","targets":["state#/fields/application_profile/field_type/object/components/field_type/array/object/string_item_fields"]},
"group#36c88202cadc37fbea73e5a6b90c5966c7e4ac4d9ba155cd81fcec84aa2b3057":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"36c88202cadc37fbea73e5a6b90c5966c7e4ac4d9ba155cd81fcec84aa2b3057","unstructured":"yes","targets":["state#/fields/ui_authoring/field_type/object/documents/field_type/array/object/path"]},
"group#055d83cb38faea82ba67d2556382b060f26d1202bf267795fb5c6610b7fe7866":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_fd9a0b4cef798d0217e1701d_structured-v3_31","chunk_sha256":"3d5f6404a76911535c75b4505fe57131edba216178f80180c9186e8886adc194","source_sha256":"9dabcd5445380d403372eca035563a4d76b407f59658489ad4d057d78a074e90","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/docs/content/demos/csx/baseline-reviewer/catalog-with-profile-ui.sef.json","version_id":"ver_fd9a0b4cef798d0217e1701d"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"content","source_fingerprint":"055d83cb38faea82ba67d2556382b060f26d1202bf267795fb5c6610b7fe7866","unstructured":"yes","targets":["state#/fields/ui_authoring/field_type/object/documents/field_type/array/object/content"]},
"group#e0fabad7884a5b5d1db6645706bd14514a8fe4354ffeba89bc344ae63a89ef9b":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_8a7c1cd4af7964e33b9b6e46_structured-v3_30","chunk_sha256":"f76c39069e13384ff4a8a907e1986c7305ad6c56a79cd619e29274977622c57e","source_sha256":"5b8f6f9b8117bb42ad8466d11d1695f0be9cc31350c2a3aea770614d96d70d3f","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_mapping_schema.json","version_id":"ver_8a7c1cd4af7964e33b9b6e46"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"e0fabad7884a5b5d1db6645706bd14514a8fe4354ffeba89bc344ae63a89ef9b","unstructured":"yes","targets":["state#/fields/ui_authoring/field_type/object/documents/field_type/array/object/repository"]},
"group#d6117908c67d8a31be835e45c47a03c54f764db217f7f7fc239722d52608eeeb":{"direct_pii":"no","domain":"audit","evidence":[{"chunk_id":"chk_ver_8a7c1cd4af7964e33b9b6e46_structured-v3_30","chunk_sha256":"f76c39069e13384ff4a8a907e1986c7305ad6c56a79cd619e29274977622c57e","source_sha256":"5b8f6f9b8117bb42ad8466d11d1695f0be9cc31350c2a3aea770614d96d70d3f","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_mapping_schema.json","version_id":"ver_8a7c1cd4af7964e33b9b6e46"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"evidence","source_fingerprint":"d6117908c67d8a31be835e45c47a03c54f764db217f7f7fc239722d52608eeeb","unstructured":"yes","targets":["state#/fields/ui_authoring/field_type/object/documents/field_type/array/object/revision"]},
"group#529b370c074f3d9b7a9e2797c19c28a2db225e276e4b66ad112310827fec73cf":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_8a7c1cd4af7964e33b9b6e46_structured-v3_30","chunk_sha256":"f76c39069e13384ff4a8a907e1986c7305ad6c56a79cd619e29274977622c57e","source_sha256":"5b8f6f9b8117bb42ad8466d11d1695f0be9cc31350c2a3aea770614d96d70d3f","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_mapping_schema.json","version_id":"ver_8a7c1cd4af7964e33b9b6e46"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"529b370c074f3d9b7a9e2797c19c28a2db225e276e4b66ad112310827fec73cf","unstructured":"yes","targets":["state#/fields/ui_authoring/field_type/object/documents/field_type/array/object/source_path"]},
"group#72f5545bc59aa03fb698d5a5ed09288c9339f3bc55b55795eac61a81fa4fe311":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_390","chunk_sha256":"43fd0a98b017b50cd20cf5eb6ec2051b644c4af791b461714f7338120dc67649","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"evidence","source_fingerprint":"72f5545bc59aa03fb698d5a5ed09288c9339f3bc55b55795eac61a81fa4fe311","unstructured":"unresolved","targets":["state#/fields/ui_authoring/field_type/object/documents/field_type/array/object/sha256"]},
"group#b2fcac80c895f05411a1cbe2d723f8b2b290ef615e9cac6a12ec3f4cf21b5630":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"b2fcac80c895f05411a1cbe2d723f8b2b290ef615e9cac6a12ec3f4cf21b5630","unstructured":"yes","targets":["state#/fields/ui_authoring/field_type/object/documents/field_type/array/object/upstream_sha256"]},
"group#7aec229b4d00e4e0c03f92a855fac6013f6c5db7f6cee42c9b0a0852754c1833":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7aec229b4d00e4e0c03f92a855fac6013f6c5db7f6cee42c9b0a0852754c1833","unstructured":"yes","targets":["state#/fields/ui_authoring/field_type/object/documents/field_type/array/object/adaptation"]},
"group#13299c8ae7e56aa888bb04a5db1fd1b8ab034a6678f26a0fb2be619496063483":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_8a7c1cd4af7964e33b9b6e46_structured-v3_21","chunk_sha256":"21c4c28f63df28a19eea90d1eb65a1e78fc3ff3632cfe1e0d3c44cdbb584f416","source_sha256":"5b8f6f9b8117bb42ad8466d11d1695f0be9cc31350c2a3aea770614d96d70d3f","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_mapping_schema.json","version_id":"ver_8a7c1cd4af7964e33b9b6e46"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"13299c8ae7e56aa888bb04a5db1fd1b8ab034a6678f26a0fb2be619496063483","unstructured":"yes","targets":["state#/fields/ui_authoring/field_type/object/format"]},
"group#1ef68181848e5d07d4463fdee5f082afc095a1e5fc2d727bf2a9e41c221406aa":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1ef68181848e5d07d4463fdee5f082afc095a1e5fc2d727bf2a9e41c221406aa","unstructured":"yes","targets":["state#/fields/ui_authoring/field_type/object/instructions"]},
"group#f5893bbcbb984e7fa2016b5c57f09c2318679ab1da76bcd50aeaadb075ebcbfb":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f5893bbcbb984e7fa2016b5c57f09c2318679ab1da76bcd50aeaadb075ebcbfb","unstructured":"yes","targets":["state#/fields/ui_authoring/field_type/object/prompt_document_paths"]},
"group#91edd80384cdbfc79028675cfc939c70c2e867d4369b8ae00d130dcc6d530152":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_6edb3e231dde9fe1f96b5994_structured-v3_0","chunk_sha256":"d7679dce24d1fc32fab919de2793fad6897a76cce8654ebc87c0d4844cf538d0","source_sha256":"55323a1f9de36d55395ff94f45c1ec39ae2b5e4ccf5d1a304b4d198a4a46a528","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/baseline-reviewer/catalog-with-profile-ui2.sef.json","version_id":"ver_6edb3e231dde9fe1f96b5994"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"reference","source_fingerprint":"91edd80384cdbfc79028675cfc939c70c2e867d4369b8ae00d130dcc6d530152","unstructured":"yes","targets":["state#/fields/ui_authoring/field_type/object/documents"]},
"group#bb2e8c0c7451cef6ab6fc3ec51455a955094eaf06e4178dbf7051df704550486":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bb2e8c0c7451cef6ab6fc3ec51455a955094eaf06e4178dbf7051df704550486","unstructured":"yes","targets":["state#/fields/canvas_profile/field_type/object/evidence/field_type/object/svelte_version"]},
"group#4358037eee825e2c3b9fb1a70776e8944c0570d116213aab156861810d3fa05a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4358037eee825e2c3b9fb1a70776e8944c0570d116213aab156861810d3fa05a","unstructured":"yes","targets":["state#/fields/canvas_profile/field_type/object/components"]},
"group#edfc6224fe3889a893db13f4b2ca8948df873cfdd221a3c84907e4f9414a92ee":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"edfc6224fe3889a893db13f4b2ca8948df873cfdd221a3c84907e4f9414a92ee","unstructured":"yes","targets":["state#/fields/canvas_profile/field_type/object/actions"]},
"group#5414fa5dbd5cb2b0a9e8364f3322ab57af22972bd01c091eca8fe0b9c7e5618b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5414fa5dbd5cb2b0a9e8364f3322ab57af22972bd01c091eca8fe0b9c7e5618b","unstructured":"no","targets":["state#/fields/canvas_profile/field_type/object/literal_props_only"]},
"group#7d487a26fd5f61be722858ad0144c9f618af13f3211345a4e2f0c12c601fe24b":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"7d487a26fd5f61be722858ad0144c9f618af13f3211345a4e2f0c12c601fe24b","unstructured":"yes","targets":["state#/fields/chat_canvas_profile/field_type/object/evidence/field_type/object/profile_sha256"]},
"group#aa7f84cd2909f1e54b48a5367002a60e50bbbaf5ae9a6d3d98b7b25276f5e8d1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"aa7f84cd2909f1e54b48a5367002a60e50bbbaf5ae9a6d3d98b7b25276f5e8d1","unstructured":"no","targets":["state#/fields/chat_canvas_profile/field_type/object/max_bytes"]},
"group#3bd92e7a5b7647c9e0c7420750a70fec1c114a46e10a6001b3186a1e5d64826d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"3bd92e7a5b7647c9e0c7420750a70fec1c114a46e10a6001b3186a1e5d64826d","unstructured":"no","targets":["state#/fields/chat_canvas_profile/field_type/object/max_depth"]},
"group#1feec50e48624c1dc5da8dc125e87baca8b7dd5015c813c0f79070b1edfc8818":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1feec50e48624c1dc5da8dc125e87baca8b7dd5015c813c0f79070b1edfc8818","unstructured":"yes","targets":["method_input:save_candidate#/methods/save_candidate/args/properties/spec"]},
"group#2629fa050131a83ff9de2512a9e9cf25a66b13a84715e2090a6f984a4de84673":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2629fa050131a83ff9de2512a9e9cf25a66b13a84715e2090a6f984a4de84673","unstructured":"yes","targets":["method_input:list_candidates#/methods/list_candidates/args/properties/before"]},
"group#adfff5ceb32d61280351a6874f367cfab4e521ff7cf36e55ae2b53e7602c4847":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"adfff5ceb32d61280351a6874f367cfab4e521ff7cf36e55ae2b53e7602c4847","unstructured":"no","targets":["method_input:list_candidates#/methods/list_candidates/args/properties/limit"]},
"group#fded869a88074c2f72b453b87bcaf46307f8749f257c9573be8a0560fb6e9a37":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fded869a88074c2f72b453b87bcaf46307f8749f257c9573be8a0560fb6e9a37","unstructured":"no","targets":["method_input:list_catalog#/methods/list_catalog/args/properties/include_retired"]},
"group#1c7b2ec23395c7455641c5230cf0299bf4f13dd184bc0008a513813386cb11bd":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"1c7b2ec23395c7455641c5230cf0299bf4f13dd184bc0008a513813386cb11bd","unstructured":"yes","targets":["method_result:get_candidate#/methods/get_candidate/returns/$defs/Candidate/properties/candidate_id","method_result:save_candidate#/methods/save_candidate/returns/$defs/Candidate/properties/candidate_id"]},
"group#bb114ab51777caab5fc1ddfcfbe5d6a07a102b4649d184a14b94c32a14628810":{"direct_pii":"unresolved","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_2cce6fbde62d2997efd282ad_structured-v3_4","chunk_sha256":"375e19f7efd25d1203322ddc04fcb64980b66a5857debb30029d4d59d0fb1d33","source_sha256":"4f9e277a177adbcca9527612ce450a33dc6096773fa229d413d801d196c61985","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_assessment-results_schema.json","version_id":"ver_2cce6fbde62d2997efd282ad"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"bb114ab51777caab5fc1ddfcfbe5d6a07a102b4649d184a14b94c32a14628810","unstructured":"yes","targets":["method_result:get_candidate#/methods/get_candidate/returns/$defs/Candidate/properties/principal_id","method_result:save_candidate#/methods/save_candidate/returns/$defs/Candidate/properties/principal_id"]},
"group#f46111ed591418be96938a56a4eb8785c324e04ad95618eb15f09407bd04a485":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f46111ed591418be96938a56a4eb8785c324e04ad95618eb15f09407bd04a485","unstructured":"yes","targets":["method_result:get_candidate#/methods/get_candidate/returns/$defs/Candidate/properties/name","method_result:save_candidate#/methods/save_candidate/returns/$defs/Candidate/properties/name"]},
"group#643388afde4a27e077bd30c71a8519c4f56377b2c445ee7767b117de346edbb8":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"643388afde4a27e077bd30c71a8519c4f56377b2c445ee7767b117de346edbb8","unstructured":"yes","targets":["method_result:get_candidate#/methods/get_candidate/returns/$defs/Candidate/properties/description","method_result:save_candidate#/methods/save_candidate/returns/$defs/Candidate/properties/description"]},
"group#9cec252fd80c0ec655b0a2a488304f0bd3d9f3abec08da085f9fb6c0bf362f95":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9cec252fd80c0ec655b0a2a488304f0bd3d9f3abec08da085f9fb6c0bf362f95","unstructured":"yes","targets":["method_result:get_candidate#/methods/get_candidate/returns/$defs/Candidate/properties/spec","method_result:save_candidate#/methods/save_candidate/returns/$defs/Candidate/properties/spec"]},
"group#caf5b5d1a28e96e93bf956d08b6665fe517c537641988538012e1d78f418a616":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"caf5b5d1a28e96e93bf956d08b6665fe517c537641988538012e1d78f418a616","unstructured":"yes","targets":["method_result:get_candidate#/methods/get_candidate/returns/$defs/Candidate/properties/svelte_source","method_result:save_candidate#/methods/save_candidate/returns/$defs/Candidate/properties/svelte_source"]},
"group#ff7c0b891849e17a5b8c37a8df26a4ec2aebed3af8f2da2a4c7c4c235f63365a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"ff7c0b891849e17a5b8c37a8df26a4ec2aebed3af8f2da2a4c7c4c235f63365a","unstructured":"yes","targets":["method_result:get_candidate#/methods/get_candidate/returns/$defs/Candidate/properties/compiled_output","method_result:save_candidate#/methods/save_candidate/returns/$defs/Candidate/properties/compiled_output"]},
"group#3fc383eadce53b96cf53425c0a4ca921831be0bb3957482f6bd08a700a68904e":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_8a7c1cd4af7964e33b9b6e46_structured-v3_16","chunk_sha256":"87f1cb943e4777ec3eae8c92177282f88164c7a8ba7b833922ed075bb13efb28","source_sha256":"5b8f6f9b8117bb42ad8466d11d1695f0be9cc31350c2a3aea770614d96d70d3f","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_mapping_schema.json","version_id":"ver_8a7c1cd4af7964e33b9b6e46"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"evidence","source_fingerprint":"3fc383eadce53b96cf53425c0a4ca921831be0bb3957482f6bd08a700a68904e","unstructured":"yes","targets":["method_result:get_candidate#/methods/get_candidate/returns/$defs/Candidate/properties/content_hash","method_result:save_candidate#/methods/save_candidate/returns/$defs/Candidate/properties/content_hash"]},
"group#a4cf4aaa03b5cd0e5588cc8e2d4e3ca5e15ba01360a04cd697e1342e8a6c2c1b":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_dd3833fdbd2e2c9fa867f51e_structured-v3_3","chunk_sha256":"d4886d2f5f473ca95ba5979a340273103882c11af099b3dabbfbaeab716de106","source_sha256":"ce5af374558db3aebcf0e200750b1367d53e3284d4eccddd8005cdf12897b531","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/docs/predicates/oscal-signing/v1.md","version_id":"ver_dd3833fdbd2e2c9fa867f51e"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"evidence","source_fingerprint":"a4cf4aaa03b5cd0e5588cc8e2d4e3ca5e15ba01360a04cd697e1342e8a6c2c1b","unstructured":"unresolved","targets":["method_result:get_candidate#/methods/get_candidate/returns/$defs/Candidate/properties/spec_hash","method_result:save_candidate#/methods/save_candidate/returns/$defs/Candidate/properties/spec_hash"]},
"group#f1cb118a3e301d69dd22957fd1b34b25ce4a90fff0edc97ca4dfba6e4fe050d3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"relationship","source_fingerprint":"f1cb118a3e301d69dd22957fd1b34b25ce4a90fff0edc97ca4dfba6e4fe050d3","unstructured":"yes","targets":["method_result:get_candidate#/methods/get_candidate/returns/$defs/Candidate/properties/cozo_relations","method_result:save_candidate#/methods/save_candidate/returns/$defs/Candidate/properties/cozo_relations"]},
"group#7ab131f51883ee03ca13e7a14031852edf05a8db48c84865d1623520bb6047f7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"7ab131f51883ee03ca13e7a14031852edf05a8db48c84865d1623520bb6047f7","unstructured":"yes","targets":["method_result:get_candidate#/methods/get_candidate/returns/$defs/Candidate/properties/profile_sha256","method_result:save_candidate#/methods/save_candidate/returns/$defs/Candidate/properties/profile_sha256"]},
"group#d15065fd3d72852078ad24f60437c396e7cf1fdcb3fe54006de11523843e7c77":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"d15065fd3d72852078ad24f60437c396e7cf1fdcb3fe54006de11523843e7c77","unstructured":"yes","targets":["method_result:get_candidate#/methods/get_candidate/returns/$defs/Candidate/properties/created_at","method_result:save_candidate#/methods/save_candidate/returns/$defs/Candidate/properties/created_at"]},
"group#eefb454890d95a891fc83b0024aaf913013bc0a3f39ab54780ed9dffdab7a9bc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"eefb454890d95a891fc83b0024aaf913013bc0a3f39ab54780ed9dffdab7a9bc","unstructured":"yes","targets":["method_result:get_candidate#/methods/get_candidate/returns/$defs/Candidate/properties/promoted_entry_id","method_result:save_candidate#/methods/save_candidate/returns/$defs/Candidate/properties/promoted_entry_id"]},
"group#dbc5e34c7987705c6de4ec9082cd794ff198300052063a874610acb9edb8273b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"dbc5e34c7987705c6de4ec9082cd794ff198300052063a874610acb9edb8273b","unstructured":"yes","targets":["method_result:list_candidates#/methods/list_candidates/returns/$defs/CandidateSummary/properties/candidate_id"]},
"group#025db57a1554ad13fc89acdcff18ed78cbf55d14c7204bcb2d1a644dcd8f0143":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"025db57a1554ad13fc89acdcff18ed78cbf55d14c7204bcb2d1a644dcd8f0143","unstructured":"yes","targets":["method_result:list_candidates#/methods/list_candidates/returns/$defs/CandidateSummary/properties/name"]},
"group#f72699ef0ea6ad712b0f399001c782e91689babc6351eadb9158650f7dee39ef":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"f72699ef0ea6ad712b0f399001c782e91689babc6351eadb9158650f7dee39ef","unstructured":"yes","targets":["method_result:list_candidates#/methods/list_candidates/returns/$defs/CandidateSummary/properties/content_hash"]},
"group#34e425ff9f6488407a64c7a8755ad175286b1bf63b51044dfaecf07d24186038":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"34e425ff9f6488407a64c7a8755ad175286b1bf63b51044dfaecf07d24186038","unstructured":"yes","targets":["method_result:list_candidates#/methods/list_candidates/returns/$defs/CandidateSummary/properties/spec_hash"]},
"group#dae85c9f18e67d957fcc4fed69626cea3f00e5e2a9c40558a5f1a9b530bd963f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"dae85c9f18e67d957fcc4fed69626cea3f00e5e2a9c40558a5f1a9b530bd963f","unstructured":"yes","targets":["method_result:list_candidates#/methods/list_candidates/returns/$defs/CandidateSummary/properties/created_at"]},
"group#74b6f6b03c7fffda9d60418cf4d525157bf87d1e096d188d1dda87ac57aab679":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"74b6f6b03c7fffda9d60418cf4d525157bf87d1e096d188d1dda87ac57aab679","unstructured":"yes","targets":["method_result:list_candidates#/methods/list_candidates/returns/$defs/CandidateSummary/properties/promoted_entry_id"]},
"group#40c28e666cbb9987fa56e30ff11ba88c873c80e4eba31690c97c0a9fbda25ce9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"40c28e666cbb9987fa56e30ff11ba88c873c80e4eba31690c97c0a9fbda25ce9","unstructured":"yes","targets":["method_result:list_candidates#/methods/list_candidates/returns/properties/candidates"]},
"group#7661e91d7b9af3a36e4923d59fe2a1f728c40281448f6cf2d38a30e87f162e74":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"7661e91d7b9af3a36e4923d59fe2a1f728c40281448f6cf2d38a30e87f162e74","unstructured":"yes","targets":["method_result:list_candidates#/methods/list_candidates/returns/properties/next_before"]},
"group#97f9f1dba28715e19996157dcb0b805fc428be130d0b7359b2b18054c33d5dda":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"97f9f1dba28715e19996157dcb0b805fc428be130d0b7359b2b18054c33d5dda","unstructured":"no","targets":["method_result:list_candidates#/methods/list_candidates/returns/properties/total"]},
"group#33017b92d7057c5357b6e65a28245a31bf7446c7f1d7a2d420e281b5f59eec2f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"33017b92d7057c5357b6e65a28245a31bf7446c7f1d7a2d420e281b5f59eec2f","unstructured":"yes","targets":["method_result:get_catalog_entry#/methods/get_catalog_entry/returns/$defs/CatalogEntry/properties/entry_id","method_result:promote_candidate#/methods/promote_candidate/returns/$defs/CatalogEntry/properties/entry_id","method_result:retire_catalog_entry#/methods/retire_catalog_entry/returns/$defs/CatalogEntry/properties/entry_id"]},
"group#c654b3146190c0cbcfc35c9332cbbbfbec43ce57e9addbc8e4a4f61907ebe64e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c654b3146190c0cbcfc35c9332cbbbfbec43ce57e9addbc8e4a4f61907ebe64e","unstructured":"yes","targets":["method_result:get_catalog_entry#/methods/get_catalog_entry/returns/$defs/CatalogEntry/properties/name","method_result:promote_candidate#/methods/promote_candidate/returns/$defs/CatalogEntry/properties/name","method_result:retire_catalog_entry#/methods/retire_catalog_entry/returns/$defs/CatalogEntry/properties/name"]},
"group#fbd336dd35c691ef476c9d3ea628469e0dfcf66550b292a2da376c97a135e7b0":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"fbd336dd35c691ef476c9d3ea628469e0dfcf66550b292a2da376c97a135e7b0","unstructured":"yes","targets":["method_result:get_catalog_entry#/methods/get_catalog_entry/returns/$defs/CatalogEntry/properties/description","method_result:promote_candidate#/methods/promote_candidate/returns/$defs/CatalogEntry/properties/description","method_result:retire_catalog_entry#/methods/retire_catalog_entry/returns/$defs/CatalogEntry/properties/description"]},
"group#cd5b985f6ce7c5f04a74249cd6fc16af10e14c5d29163a29754eaa92e86c16e4":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cd5b985f6ce7c5f04a74249cd6fc16af10e14c5d29163a29754eaa92e86c16e4","unstructured":"yes","targets":["method_result:get_catalog_entry#/methods/get_catalog_entry/returns/$defs/CatalogEntry/properties/spec","method_result:promote_candidate#/methods/promote_candidate/returns/$defs/CatalogEntry/properties/spec","method_result:retire_catalog_entry#/methods/retire_catalog_entry/returns/$defs/CatalogEntry/properties/spec"]},
"group#eea40641b0795c38895c2fc3d6b614a3d57c4df2ce4514792973104de20d229a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"eea40641b0795c38895c2fc3d6b614a3d57c4df2ce4514792973104de20d229a","unstructured":"yes","targets":["method_result:get_catalog_entry#/methods/get_catalog_entry/returns/$defs/CatalogEntry/properties/svelte_source","method_result:promote_candidate#/methods/promote_candidate/returns/$defs/CatalogEntry/properties/svelte_source","method_result:retire_catalog_entry#/methods/retire_catalog_entry/returns/$defs/CatalogEntry/properties/svelte_source"]},
"group#152332ae63b9abd61d33b09e162ad5c65d1d8a534b2a9d6f045d8cdc3d3ae27c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"152332ae63b9abd61d33b09e162ad5c65d1d8a534b2a9d6f045d8cdc3d3ae27c","unstructured":"yes","targets":["method_result:get_catalog_entry#/methods/get_catalog_entry/returns/$defs/CatalogEntry/properties/compiled_output","method_result:promote_candidate#/methods/promote_candidate/returns/$defs/CatalogEntry/properties/compiled_output","method_result:retire_catalog_entry#/methods/retire_catalog_entry/returns/$defs/CatalogEntry/properties/compiled_output"]},
"group#02c7659df54aa9db656379de0beaddf8b65321cfa2cb319634d8ee8ffa8a1d76":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"02c7659df54aa9db656379de0beaddf8b65321cfa2cb319634d8ee8ffa8a1d76","unstructured":"yes","targets":["method_result:get_catalog_entry#/methods/get_catalog_entry/returns/$defs/CatalogEntry/properties/content_hash","method_result:promote_candidate#/methods/promote_candidate/returns/$defs/CatalogEntry/properties/content_hash","method_result:retire_catalog_entry#/methods/retire_catalog_entry/returns/$defs/CatalogEntry/properties/content_hash"]},
"group#85b91fa0ecd8bbf247ebdabe34b021ab29fc3d41b4c3c95aeacc0e64bf2b1f45":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"85b91fa0ecd8bbf247ebdabe34b021ab29fc3d41b4c3c95aeacc0e64bf2b1f45","unstructured":"yes","targets":["method_result:get_catalog_entry#/methods/get_catalog_entry/returns/$defs/CatalogEntry/properties/spec_hash","method_result:promote_candidate#/methods/promote_candidate/returns/$defs/CatalogEntry/properties/spec_hash","method_result:retire_catalog_entry#/methods/retire_catalog_entry/returns/$defs/CatalogEntry/properties/spec_hash"]},
"group#5256f5eee5616d58addc2b51e1a9aa1a4714c5464086c3e8d4435c0fc6cfa0a4":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"relationship","source_fingerprint":"5256f5eee5616d58addc2b51e1a9aa1a4714c5464086c3e8d4435c0fc6cfa0a4","unstructured":"yes","targets":["method_result:get_catalog_entry#/methods/get_catalog_entry/returns/$defs/CatalogEntry/properties/cozo_relations","method_result:promote_candidate#/methods/promote_candidate/returns/$defs/CatalogEntry/properties/cozo_relations","method_result:retire_catalog_entry#/methods/retire_catalog_entry/returns/$defs/CatalogEntry/properties/cozo_relations"]},
"group#f3209711986c5a7c8b14a86d37f5dd2433b76452dc232d4d2f740737940accf7":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"f3209711986c5a7c8b14a86d37f5dd2433b76452dc232d4d2f740737940accf7","unstructured":"yes","targets":["method_result:get_catalog_entry#/methods/get_catalog_entry/returns/$defs/CatalogEntry/properties/profile_sha256","method_result:promote_candidate#/methods/promote_candidate/returns/$defs/CatalogEntry/properties/profile_sha256","method_result:retire_catalog_entry#/methods/retire_catalog_entry/returns/$defs/CatalogEntry/properties/profile_sha256"]},
"group#b10f62a8f4b466cfa6e6ea34fb9304b89855783a5d26671d10044727c4292f98":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"b10f62a8f4b466cfa6e6ea34fb9304b89855783a5d26671d10044727c4292f98","unstructured":"yes","targets":["method_result:get_catalog_entry#/methods/get_catalog_entry/returns/$defs/CatalogEntry/properties/from_candidate_id","method_result:promote_candidate#/methods/promote_candidate/returns/$defs/CatalogEntry/properties/from_candidate_id","method_result:retire_catalog_entry#/methods/retire_catalog_entry/returns/$defs/CatalogEntry/properties/from_candidate_id"]},
"group#675c9587fe01b4caad1787786421439573fed56da78cf67ed83a908745fd7f09":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"675c9587fe01b4caad1787786421439573fed56da78cf67ed83a908745fd7f09","unstructured":"yes","targets":["method_result:get_catalog_entry#/methods/get_catalog_entry/returns/$defs/CatalogEntry/properties/promoted_by","method_result:promote_candidate#/methods/promote_candidate/returns/$defs/CatalogEntry/properties/promoted_by","method_result:retire_catalog_entry#/methods/retire_catalog_entry/returns/$defs/CatalogEntry/properties/promoted_by"]},
"group#16b65f4117ed1fc4e4b7d9527ba446ebf846fb2b4d17758603cacd7d459572cb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"16b65f4117ed1fc4e4b7d9527ba446ebf846fb2b4d17758603cacd7d459572cb","unstructured":"yes","targets":["method_result:get_catalog_entry#/methods/get_catalog_entry/returns/$defs/CatalogEntry/properties/promoted_at","method_result:promote_candidate#/methods/promote_candidate/returns/$defs/CatalogEntry/properties/promoted_at","method_result:retire_catalog_entry#/methods/retire_catalog_entry/returns/$defs/CatalogEntry/properties/promoted_at"]},
"group#80026ef4d94ba94d65c256134c0e8d02a3b1aa45d72ba1719b5f1ca7c22117e9":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_43f10689b5feec4ac12350c9_structured-v3_0","chunk_sha256":"80bee07524c71cac4e21264a32a8aba9ce64aba271b0de17c0d28591eba8d6f1","source_sha256":"46298613cfdfdc10539c046429dda4c11f0f19dfe5dbd365680ecc21cd2734b0","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/fuzz/corpus/oscal_load/minimal_catalog.json","version_id":"ver_43f10689b5feec4ac12350c9"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"observed_state","source_fingerprint":"80026ef4d94ba94d65c256134c0e8d02a3b1aa45d72ba1719b5f1ca7c22117e9","unstructured":"no","targets":["method_result:get_catalog_entry#/methods/get_catalog_entry/returns/$defs/CatalogEntry/properties/status","method_result:promote_candidate#/methods/promote_candidate/returns/$defs/CatalogEntry/properties/status","method_result:retire_catalog_entry#/methods/retire_catalog_entry/returns/$defs/CatalogEntry/properties/status"]},
"group#a4fd9892f79b36eb1b283bffc7181c7a5eaa3ad740038d7e2db28c5590c874e0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"a4fd9892f79b36eb1b283bffc7181c7a5eaa3ad740038d7e2db28c5590c874e0","unstructured":"yes","targets":["method_result:get_catalog_entry#/methods/get_catalog_entry/returns/$defs/CatalogEntry/properties/retired_at","method_result:promote_candidate#/methods/promote_candidate/returns/$defs/CatalogEntry/properties/retired_at","method_result:retire_catalog_entry#/methods/retire_catalog_entry/returns/$defs/CatalogEntry/properties/retired_at"]},
"group#9cf095a95374f4cd8e30b67215c576196953985c88472ff967ed1497905202c3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"9cf095a95374f4cd8e30b67215c576196953985c88472ff967ed1497905202c3","unstructured":"yes","targets":["method_result:get_catalog_entry#/methods/get_catalog_entry/returns/$defs/CatalogEntry/properties/retired_by","method_result:promote_candidate#/methods/promote_candidate/returns/$defs/CatalogEntry/properties/retired_by","method_result:retire_catalog_entry#/methods/retire_catalog_entry/returns/$defs/CatalogEntry/properties/retired_by"]},
"group#7864ca8c5b94e0303914b79b110de300df8b95717d562fce0f5ad04b1044b4a6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"7864ca8c5b94e0303914b79b110de300df8b95717d562fce0f5ad04b1044b4a6","unstructured":"yes","targets":["method_result:get_catalog_entry#/methods/get_catalog_entry/returns/$defs/CatalogEntry/properties/retire_reason","method_result:promote_candidate#/methods/promote_candidate/returns/$defs/CatalogEntry/properties/retire_reason","method_result:retire_catalog_entry#/methods/retire_catalog_entry/returns/$defs/CatalogEntry/properties/retire_reason"]},
"group#9c0ff451e5f247fa3841bc324cb8d9060a2cc8ae2cfce932dda992ecf973420f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"9c0ff451e5f247fa3841bc324cb8d9060a2cc8ae2cfce932dda992ecf973420f","unstructured":"yes","targets":["method_result:list_catalog#/methods/list_catalog/returns/$defs/CatalogEntrySummary/properties/entry_id"]},
"group#2cab27c1eb24e59401c26e3cb9d966933f8b3cb193ca9d9a6672844e7217895e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2cab27c1eb24e59401c26e3cb9d966933f8b3cb193ca9d9a6672844e7217895e","unstructured":"yes","targets":["method_result:list_catalog#/methods/list_catalog/returns/$defs/CatalogEntrySummary/properties/name"]},
"group#06af037b0a1c968a06b6bc757020034ce7dfb46e79d45a610d24951852e51261":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"06af037b0a1c968a06b6bc757020034ce7dfb46e79d45a610d24951852e51261","unstructured":"yes","targets":["method_result:list_catalog#/methods/list_catalog/returns/$defs/CatalogEntrySummary/properties/description"]},
"group#c7815325606c9b213ea11ecd04595f1fb0285cb2f1de9d82aca1811845846451":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"c7815325606c9b213ea11ecd04595f1fb0285cb2f1de9d82aca1811845846451","unstructured":"yes","targets":["method_result:list_catalog#/methods/list_catalog/returns/$defs/CatalogEntrySummary/properties/spec_hash"]},
"group#4f93434f5bafa0452ded831cb31732c2725ba660c63224c161a3986e51fd38c9":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"4f93434f5bafa0452ded831cb31732c2725ba660c63224c161a3986e51fd38c9","unstructured":"yes","targets":["method_result:list_catalog#/methods/list_catalog/returns/$defs/CatalogEntrySummary/properties/promoted_at"]},
"group#2cbdb2a543bee968c98c4baf709659a3d434f1409ae663211edec93c02b16322":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"2cbdb2a543bee968c98c4baf709659a3d434f1409ae663211edec93c02b16322","unstructured":"yes","targets":["method_result:list_catalog#/methods/list_catalog/returns/$defs/CatalogEntrySummary/properties/status"]},
"group#e46bc6b0fb5ac63cd494fbb9fcc004b60ae98fec5f0075737267ff42560336ea":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e46bc6b0fb5ac63cd494fbb9fcc004b60ae98fec5f0075737267ff42560336ea","unstructured":"yes","targets":["method_result:list_catalog#/methods/list_catalog/returns/properties/entries"]},
"group#f3aebf3b7e2848b5f0acc90ae2d8e38fab159b1744d1853b1c8f0392f4a226d4":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"f3aebf3b7e2848b5f0acc90ae2d8e38fab159b1744d1853b1c8f0392f4a226d4","unstructured":"no","targets":["method_result:list_catalog#/methods/list_catalog/returns/properties/total"]},
"group#8d72c9610ae3fe6fe7cb7d921a87be609a34b380ae9ca0e296644748fa258bcf":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8d72c9610ae3fe6fe7cb7d921a87be609a34b380ae9ca0e296644748fa258bcf","unstructured":"yes","targets":["state#/fields/actions/field_type/array"]},
"group#63bf9713d23d9975b179a5735db4981b6006dcba3e742f048efff037e069916a":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_fd9a0b4cef798d0217e1701d_structured-v3_0","chunk_sha256":"fe23c19dc201f3ba66b7c8859cf74f920f89b2cf7a059521d593935efc6f17aa","source_sha256":"9dabcd5445380d403372eca035563a4d76b407f59658489ad4d057d78a074e90","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/docs/content/demos/csx/baseline-reviewer/catalog-with-profile-ui.sef.json","version_id":"ver_fd9a0b4cef798d0217e1701d"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"content","source_fingerprint":"63bf9713d23d9975b179a5735db4981b6006dcba3e742f048efff037e069916a","unstructured":"yes","targets":["state#/fields/actions/field_type/array/object/description"]},
"group#93b6f429bc3f589f9e6b5a3914542d3ec791479e5a9bbf43b498525ba9c8057c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"93b6f429bc3f589f9e6b5a3914542d3ec791479e5a9bbf43b498525ba9c8057c","unstructured":"yes","targets":["state#/fields/actions/field_type/array/object/params/field_type/array"]},
"group#2cd7108c1016ead62a9163b5c11bf3d07d1e0c0b6dec18cac769e667bdc17a8d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2cd7108c1016ead62a9163b5c11bf3d07d1e0c0b6dec18cac769e667bdc17a8d","unstructured":"no","targets":["state#/fields/actions/field_type/array/object/renderers/field_type/array"]},
"group#e67da9660ebb63ea7571a77a04db9c45f9009203418523029f3aacce4fa86f23":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e67da9660ebb63ea7571a77a04db9c45f9009203418523029f3aacce4fa86f23","unstructured":"yes","targets":["state#/fields/active_catalog_entry_names/field_type/array"]},
"group#89c4a4e12931d6c84cd19117163bc4421e880e3d2d094249bf21f95352f326e9":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_3d56068cc8269e9dc9543348_structured-v3_7","chunk_sha256":"72a09a1060523998f578c2e635f3c6a16367ed88d5b631d32e423f210f3dad4f","source_sha256":"3b92e83ef9043af573ca81a451f899adf6855440b0974fb448b9c635fead7983","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_profile_schema.json","version_id":"ver_3d56068cc8269e9dc9543348"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"89c4a4e12931d6c84cd19117163bc4421e880e3d2d094249bf21f95352f326e9","unstructured":"yes","targets":["state#/fields/application_profile/field_type/object/actions"]},
"group#e4a015509a9bf2adb88073777f972a464263a90fda07ef7715639dcbcabe11c9":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"e4a015509a9bf2adb88073777f972a464263a90fda07ef7715639dcbcabe11c9","unstructured":"yes","targets":["state#/fields/application_profile/field_type/object/actions/field_type/array"]},
"group#566da4eceaccc2998bdd1b7af536542a565da80e716bfd596d4c402e2dd2852e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"566da4eceaccc2998bdd1b7af536542a565da80e716bfd596d4c402e2dd2852e","unstructured":"yes","targets":["state#/fields/application_profile/field_type/object/actions/field_type/array/object/description"]},
"group#34e9741e66d1ca461b9b0cead36f374fdc3c15713433ee4da1a3d805d0c7ad88":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"34e9741e66d1ca461b9b0cead36f374fdc3c15713433ee4da1a3d805d0c7ad88","unstructured":"yes","targets":["state#/fields/application_profile/field_type/object/actions/field_type/array/object/name"]},
"group#99231581eaef6773f9235fc3dba2e0e28d7a3c6e28479bff6f9a1683b6aa457b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"99231581eaef6773f9235fc3dba2e0e28d7a3c6e28479bff6f9a1683b6aa457b","unstructured":"yes","targets":["state#/fields/application_profile/field_type/object/actions/field_type/array/object/params_schema"]},
"group#9836e6b8450091839c984f8d52c037bce1604a473c5896c708fe1a1bdf8cf8e8":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9836e6b8450091839c984f8d52c037bce1604a473c5896c708fe1a1bdf8cf8e8","unstructured":"yes","targets":["state#/fields/application_profile/field_type/object/components"]},
"group#7a91914af169673c651097c844498bac59ba3ce669d8ffb4264543823fa54dac":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7a91914af169673c651097c844498bac59ba3ce669d8ffb4264543823fa54dac","unstructured":"yes","targets":["state#/fields/application_profile/field_type/object/components/field_type/array"]},
"group#06e2d265747eb63221d5ead1e86e5979c167060155137dfc75aaff40dadfac69":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_ffff43f05a7a24624fecd1f3_structured-v3_7","chunk_sha256":"229bb945fdaf02ff3e852946c88de67a1a4f6034c8fc75904547ae6458b8c098","source_sha256":"ce95b3b3ea8de87c020ad4a91075241f6f863a77afe212ee828009830d6042d1","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_component_schema.json","version_id":"ver_ffff43f05a7a24624fecd1f3"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"content","source_fingerprint":"06e2d265747eb63221d5ead1e86e5979c167060155137dfc75aaff40dadfac69","unstructured":"yes","targets":["state#/fields/application_profile/field_type/object/components/field_type/array/object/description"]},
"group#15ff979705bf8029c40affa4bec6c5039bd89c40822a9f62816fbfc6e1bf43a7":{"direct_pii":"no","domain":"audit","evidence":[{"chunk_id":"chk_ver_fd9a0b4cef798d0217e1701d_structured-v3_52","chunk_sha256":"03d6a3530d4ce9bec75013a83544688977c56f00857e259a0499c5696eb363f8","source_sha256":"9dabcd5445380d403372eca035563a4d76b407f59658489ad4d057d78a074e90","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/docs/content/demos/csx/baseline-reviewer/catalog-with-profile-ui.sef.json","version_id":"ver_fd9a0b4cef798d0217e1701d"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"15ff979705bf8029c40affa4bec6c5039bd89c40822a9f62816fbfc6e1bf43a7","unstructured":"yes","targets":["state#/fields/application_profile/field_type/object/components/field_type/array/object/events"]},
"group#d3d97422f2ea790d7b2ab361eaaa14da3e91c13d745c6794a5593cb24e1b12cc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d3d97422f2ea790d7b2ab361eaaa14da3e91c13d745c6794a5593cb24e1b12cc","unstructured":"yes","targets":["state#/fields/application_profile/field_type/object/components/field_type/array/object/events/field_type/array"]},
"group#c1994e9d6c7d3f89b9a54f844a47727d6fe14b6248acbdcb4121e7e8bd5b6cfb":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c1994e9d6c7d3f89b9a54f844a47727d6fe14b6248acbdcb4121e7e8bd5b6cfb","unstructured":"yes","targets":["state#/fields/application_profile/field_type/object/components/field_type/array/object/name"]},
"group#b904af512243f9656f9227f4de490712c1402de4d611d3cbaec9a3b813acebc8":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b904af512243f9656f9227f4de490712c1402de4d611d3cbaec9a3b813acebc8","unstructured":"yes","targets":["state#/fields/application_profile/field_type/object/components/field_type/array/object/props_schema"]},
"group#7106fb419521097145e1a0bd1e74c04b9fa0f4fa919b404bc763191e4b42d07b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7106fb419521097145e1a0bd1e74c04b9fa0f4fa919b404bc763191e4b42d07b","unstructured":"yes","targets":["state#/fields/application_profile/field_type/object/components/field_type/array/object/required_bindings"]},
"group#ad4d86a1c805160c362c7b3fffd7d3877f98c4142569fceeb8f1f0269c2d4ff0":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ad4d86a1c805160c362c7b3fffd7d3877f98c4142569fceeb8f1f0269c2d4ff0","unstructured":"yes","targets":["state#/fields/application_profile/field_type/object/components/field_type/array/object/required_bindings/field_type/array"]},
"group#27114c6fc699b74b7996758bad0641d2c89e7b700e91a5aabded608b4c73d177":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"27114c6fc699b74b7996758bad0641d2c89e7b700e91a5aabded608b4c73d177","unstructured":"yes","targets":["state#/fields/application_profile/field_type/object/components/field_type/array/object/slots"]},
"group#9b56ddc99ab11c68745fcc40f1d754ce9533eae17317e14b9e876d52e8802fba":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9b56ddc99ab11c68745fcc40f1d754ce9533eae17317e14b9e876d52e8802fba","unstructured":"yes","targets":["state#/fields/application_profile/field_type/object/components/field_type/array/object/slots/field_type/array"]},
"group#d7ca12d6a35d6a33db6b8210aad93149c54e450601e3c7e8f4f4c678c0574fd1":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d7ca12d6a35d6a33db6b8210aad93149c54e450601e3c7e8f4f4c678c0574fd1","unstructured":"yes","targets":["state#/fields/application_profile/field_type/object/components/field_type/array/object/string_item_fields/field_type/map"]},
"group#52f9a8ab844096d3e5c60611ab6c0062bfe773f672f72770a141cd2a629b6b09":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"52f9a8ab844096d3e5c60611ab6c0062bfe773f672f72770a141cd2a629b6b09","unstructured":"yes","targets":["state#/fields/application_profile/field_type/object/components/field_type/array/object/string_item_fields/field_type/map/@key"]},
"group#dad8e734cf01d0484d6f7c08419e17c671f9e06d4198d9abec70b94224aaeb60":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dad8e734cf01d0484d6f7c08419e17c671f9e06d4198d9abec70b94224aaeb60","unstructured":"yes","targets":["state#/fields/application_profile/field_type/object/components/field_type/array/object/string_item_fields/field_type/map/array"]},
"group#2e46400b1edb9ac782d0b610d5fef2be50d0f24013263e916b4f9b57c7b40d39":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_489314cd0f2450476711cec5_structured-v3_8","chunk_sha256":"61b4b9ec17deef55eb709b71424e48ac67dce49cf6d3628a2ef6ec53dd25acb9","source_sha256":"f53c67f5f64cc49c9b3512834d2baa2f8da841cf2cc0c361e6d77ecce0f3d077","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_complete_schema.json","version_id":"ver_489314cd0f2450476711cec5"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"2e46400b1edb9ac782d0b610d5fef2be50d0f24013263e916b4f9b57c7b40d39","unstructured":"yes","targets":["state#/fields/application_profile/field_type/object/format"]},
"group#fa9f224b1e9c8c28ccf4f47ba21e4a4a12017bc89000c77954387756cbb3a58e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fa9f224b1e9c8c28ccf4f47ba21e4a4a12017bc89000c77954387756cbb3a58e","unstructured":"unresolved","targets":["state#/fields/application_profile/field_type/object/limits"]},
"group#784665bf3438ad7e59ac79faddea0b679f7182d1b6fb6101016e3d54fe2f35b3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"784665bf3438ad7e59ac79faddea0b679f7182d1b6fb6101016e3d54fe2f35b3","unstructured":"no","targets":["state#/fields/application_profile/field_type/object/limits/field_type/object/max_bytes"]},
"group#fa6a8c474f2861adede5d86740a2490efac67ecaf632bc9d517006e9b2f3b5ae":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fa6a8c474f2861adede5d86740a2490efac67ecaf632bc9d517006e9b2f3b5ae","unstructured":"no","targets":["state#/fields/application_profile/field_type/object/limits/field_type/object/max_depth"]},
"group#1e7c71c2c449179581801f94bb30d3298b513e9d715733c64d7fbe6b2cfb29b6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1e7c71c2c449179581801f94bb30d3298b513e9d715733c64d7fbe6b2cfb29b6","unstructured":"no","targets":["state#/fields/application_profile/field_type/object/limits/field_type/object/max_elements"]},
"group#aaec80e09d71a50c443cb9e849d47ec0245820b37172b93de2434069c4b699af":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"aaec80e09d71a50c443cb9e849d47ec0245820b37172b93de2434069c4b699af","unstructured":"yes","targets":["state#/fields/canvas_profile/field_type/object/actions/field_type/array"]},
"group#6a333ff1d3065ae445b6dfa2c8f7f02105ec5817390def866e12da55f7193e5a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"6a333ff1d3065ae445b6dfa2c8f7f02105ec5817390def866e12da55f7193e5a","unstructured":"yes","targets":["state#/fields/canvas_profile/field_type/object/actions/field_type/array/object/description"]},
"group#2852572da51d401ae83cc50ed41b1a2a7fe6323375de2f3d51aaec5d8f602d1a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2852572da51d401ae83cc50ed41b1a2a7fe6323375de2f3d51aaec5d8f602d1a","unstructured":"yes","targets":["state#/fields/canvas_profile/field_type/object/actions/field_type/array/object/params/field_type/array"]},
"group#eb932e5422e98bbec21761b69849faa8e594f9f215f54bfec4de1985c390e35e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"eb932e5422e98bbec21761b69849faa8e594f9f215f54bfec4de1985c390e35e","unstructured":"no","targets":["state#/fields/canvas_profile/field_type/object/actions/field_type/array/object/renderers/field_type/array"]},
"group#8c4bc6a392f57b958bec07fb64a5ee7dae3110e1fe285e3136ef46fff916712a":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_ffff43f05a7a24624fecd1f3_structured-v3_0","chunk_sha256":"bbf8e4c0401f0b593bcf6a625495b7f90ebcf25568517aa5d258e35b09aa327f","source_sha256":"ce95b3b3ea8de87c020ad4a91075241f6f863a77afe212ee828009830d6042d1","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_component_schema.json","version_id":"ver_ffff43f05a7a24624fecd1f3"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"8c4bc6a392f57b958bec07fb64a5ee7dae3110e1fe285e3136ef46fff916712a","unstructured":"yes","targets":["state#/fields/canvas_profile/field_type/object/components/field_type/array"]},
"group#be583c8827e26821cbc8b3b8697442a5bc96d75a4e865d470872bde69b3a82ce":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"be583c8827e26821cbc8b3b8697442a5bc96d75a4e865d470872bde69b3a82ce","unstructured":"yes","targets":["state#/fields/canvas_profile/field_type/object/components/field_type/array/object/description"]},
"group#dbdf5bcfb1c4cb74ec627b8d8bf89026027922c628f009e4913397115b6b281a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dbdf5bcfb1c4cb74ec627b8d8bf89026027922c628f009e4913397115b6b281a","unstructured":"yes","targets":["state#/fields/canvas_profile/field_type/object/components/field_type/array/object/events/field_type/array"]},
"group#30b4a0acde4219ab03aa6fbe9a4a90e563f9af4240db4219606ae31123b4b458":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"30b4a0acde4219ab03aa6fbe9a4a90e563f9af4240db4219606ae31123b4b458","unstructured":"yes","targets":["state#/fields/canvas_profile/field_type/object/components/field_type/array/object/props/field_type/array"]},
"group#de9193957d4b45bf68720e7a5dd0ec3135c1868a38067f1856dddebb034bf780":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"de9193957d4b45bf68720e7a5dd0ec3135c1868a38067f1856dddebb034bf780","unstructured":"yes","targets":["state#/fields/canvas_profile/field_type/object/components/field_type/array/object/slots/field_type/array"]},
"group#af590f4102675871c2b8043c8cf8ef484243c64bca4d1a1e4ab086c32f2c0430":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"af590f4102675871c2b8043c8cf8ef484243c64bca4d1a1e4ab086c32f2c0430","unstructured":"yes","targets":["state#/fields/canvas_profile/field_type/object/evidence"]},
"group#d47bd0bf0b4fb8b725327ec0f6a43b717697bea5d5953e991a1ce885426fa023":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"d47bd0bf0b4fb8b725327ec0f6a43b717697bea5d5953e991a1ce885426fa023","unstructured":"yes","targets":["state#/fields/canvas_profile/field_type/object/evidence/field_type/object/assurance"]},
"group#24217896a68361e2c3ae6c3f8b0f38f91851ee5f2b649d46f762fd293cdbd837":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"24217896a68361e2c3ae6c3f8b0f38f91851ee5f2b649d46f762fd293cdbd837","unstructured":"yes","targets":["state#/fields/canvas_profile/field_type/object/evidence/field_type/object/catalog_sha256"]},
"group#9547a7f736c4e150f65169dbc898a398635501dd50614b2f8fbc5a490cfe00ba":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"9547a7f736c4e150f65169dbc898a398635501dd50614b2f8fbc5a490cfe00ba","unstructured":"yes","targets":["state#/fields/canvas_profile/field_type/object/evidence/field_type/object/core_version"]},
"group#2f52c4022dd043b27771a3142fe5637d6710d2eaf3ef75b3909d902a3c22e2d8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"2f52c4022dd043b27771a3142fe5637d6710d2eaf3ef75b3909d902a3c22e2d8","unstructured":"yes","targets":["state#/fields/canvas_profile/field_type/object/evidence/field_type/object/package_lock_sha256"]},
"group#ef63a0e18d1a7567b022e32b5f723897a46f75e2799c8fc8f6ab885e1702115a":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"ef63a0e18d1a7567b022e32b5f723897a46f75e2799c8fc8f6ab885e1702115a","unstructured":"yes","targets":["state#/fields/canvas_profile/field_type/object/evidence/field_type/object/registry_sha256"]},
"group#07b52e9aa524f7fae7a781dcc28dcd01d241c81b53e542cc0941e8b4b7a8cace":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"07b52e9aa524f7fae7a781dcc28dcd01d241c81b53e542cc0941e8b4b7a8cace","unstructured":"yes","targets":["state#/fields/canvas_profile/field_type/object/evidence/field_type/object/repository"]},
"group#867fa0c2b0ba7fd3e207675b98ff3afc1e193c62ec460c72749cf8eeb1235d69":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"867fa0c2b0ba7fd3e207675b98ff3afc1e193c62ec460c72749cf8eeb1235d69","unstructured":"yes","targets":["state#/fields/canvas_profile/field_type/object/evidence/field_type/object/source_revision"]},
"group#698b519ae831d4dd35e47bbc0c66a370c4d7953e72086297fa8fd50c8bfa14b0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"698b519ae831d4dd35e47bbc0c66a370c4d7953e72086297fa8fd50c8bfa14b0","unstructured":"unresolved","targets":["state#/fields/canvas_profile/field_type/object/graph_limits"]},
"group#1edf585d41620b48ff7fc69416d9546f1b9a7741321b3f2651095a1362299ffb":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"1edf585d41620b48ff7fc69416d9546f1b9a7741321b3f2651095a1362299ffb","unstructured":"no","targets":["state#/fields/canvas_profile/field_type/object/graph_limits/field_type/object/max_depth"]},
"group#cc125b73b37ce67a8a0f50f8be7444301697c2a50c3fece36b64400655f9242b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"cc125b73b37ce67a8a0f50f8be7444301697c2a50c3fece36b64400655f9242b","unstructured":"no","targets":["state#/fields/canvas_profile/field_type/object/graph_limits/field_type/object/max_edges"]},
"group#041855c47615e8615d8751ea761a15e7def58a1e03dc4e92fc5e8293298a224c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"041855c47615e8615d8751ea761a15e7def58a1e03dc4e92fc5e8293298a224c","unstructured":"no","targets":["state#/fields/canvas_profile/field_type/object/graph_limits/field_type/object/max_elements"]},
"group#77d3228802ce89f7f413db19c7d7d2d300c1a8c2de95d0d556cb0832d2b874d1":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"77d3228802ce89f7f413db19c7d7d2d300c1a8c2de95d0d556cb0832d2b874d1","unstructured":"no","targets":["state#/fields/canvas_profile/field_type/object/graph_limits/field_type/object/max_expanded_nodes"]},
"group#11b5148e2b0c490bdcad23fba5caeb55aa8abcc0b24bbe6fdcf5aa7fe9132e02":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"11b5148e2b0c490bdcad23fba5caeb55aa8abcc0b24bbe6fdcf5aa7fe9132e02","unstructured":"yes","targets":["state#/fields/canvas_profile/field_type/object/id"]},
"group#890267612e0c286d3c4f015f9bbed036a0af756008b1ace184256fe2f54632e0":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"890267612e0c286d3c4f015f9bbed036a0af756008b1ace184256fe2f54632e0","unstructured":"yes","targets":["state#/fields/canvas_profile/field_type/object/json_limits"]},
"group#f18e5aeb228502910a0e251a14ca7083a1e0c39661a741ca6b00e686cd55ecf6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f18e5aeb228502910a0e251a14ca7083a1e0c39661a741ca6b00e686cd55ecf6","unstructured":"no","targets":["state#/fields/canvas_profile/field_type/object/json_limits/field_type/object/max_bytes"]},
"group#d1588bffa581a992b258da94d81568a8328a81f98e9f763cde9b035ef9adfca1":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"d1588bffa581a992b258da94d81568a8328a81f98e9f763cde9b035ef9adfca1","unstructured":"no","targets":["state#/fields/canvas_profile/field_type/object/json_limits/field_type/object/max_depth"]},
"group#8ba28fc5a5d6fae640d4a34005e5a738f5cf8dd940e46f5d8118546682a45b5a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"8ba28fc5a5d6fae640d4a34005e5a738f5cf8dd940e46f5d8118546682a45b5a","unstructured":"no","targets":["state#/fields/canvas_profile/field_type/object/json_limits/field_type/object/max_nodes"]},
"group#8e712c65c7b0abd768564ea1c3a8cad19744acd63555af92257b7552864a82a5":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8e712c65c7b0abd768564ea1c3a8cad19744acd63555af92257b7552864a82a5","unstructured":"yes","targets":["state#/fields/chat_canvas_profile/field_type/object/components"]},
"group#f1d0fd26e7b20fde571baf070ce8b603f99434c9492feaab66496e53c1a54dcb":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f1d0fd26e7b20fde571baf070ce8b603f99434c9492feaab66496e53c1a54dcb","unstructured":"yes","targets":["state#/fields/chat_canvas_profile/field_type/object/components/field_type/array"]},
"group#010d2b2f9af997ac0fd3b1e9aed835b6745a8c91b6ce1370bcbe7b619d16d5ea":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_ffff43f05a7a24624fecd1f3_structured-v3_7","chunk_sha256":"229bb945fdaf02ff3e852946c88de67a1a4f6034c8fc75904547ae6458b8c098","source_sha256":"ce95b3b3ea8de87c020ad4a91075241f6f863a77afe212ee828009830d6042d1","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_component_schema.json","version_id":"ver_ffff43f05a7a24624fecd1f3"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"content","source_fingerprint":"010d2b2f9af997ac0fd3b1e9aed835b6745a8c91b6ce1370bcbe7b619d16d5ea","unstructured":"yes","targets":["state#/fields/chat_canvas_profile/field_type/object/components/field_type/array/object/description"]},
"group#5ebf7174462a708d20919e8e28ea9d576dd407e66eb7a58f243604bcd56e8d22":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5ebf7174462a708d20919e8e28ea9d576dd407e66eb7a58f243604bcd56e8d22","unstructured":"yes","targets":["state#/fields/chat_canvas_profile/field_type/object/components/field_type/array/object/events/field_type/array"]},
"group#69015d8507bb438ac9d693dcd6d6c6082df5a6737727bd37cf78d24865b29920":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"69015d8507bb438ac9d693dcd6d6c6082df5a6737727bd37cf78d24865b29920","unstructured":"yes","targets":["state#/fields/chat_canvas_profile/field_type/object/components/field_type/array/object/props/field_type/array"]},
"group#35eb2f600a0442d0058739eb4d0d83d201e38fa8df9e44e15e40105a3c5b1a13":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"35eb2f600a0442d0058739eb4d0d83d201e38fa8df9e44e15e40105a3c5b1a13","unstructured":"yes","targets":["state#/fields/chat_canvas_profile/field_type/object/components/field_type/array/object/slots/field_type/array"]},
"group#bde8b25c35457efe1053bf16b09f21d77dd896c4a14b3d7339a51601a5cc450f":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"bde8b25c35457efe1053bf16b09f21d77dd896c4a14b3d7339a51601a5cc450f","unstructured":"yes","targets":["state#/fields/chat_canvas_profile/field_type/object/evidence"]},
"group#fb5822e7e41adf972989867377fb847b2136db23b8c05ec0b4cbc139d67b1536":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fb5822e7e41adf972989867377fb847b2136db23b8c05ec0b4cbc139d67b1536","unstructured":"yes","targets":["state#/fields/chat_canvas_profile/field_type/object/evidence/field_type/object/assurance"]},
"group#53fec45fa48057e830023f721ca611e395d2c1bc6dbe50f8103f5c0848c3dcfc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"53fec45fa48057e830023f721ca611e395d2c1bc6dbe50f8103f5c0848c3dcfc","unstructured":"yes","targets":["state#/fields/chat_canvas_profile/field_type/object/evidence/field_type/object/repository"]},
"group#05e9952dcddf5ab2f5a162f7ad35791618dbf3c2070a052d5ed039f12a0ebe86":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"05e9952dcddf5ab2f5a162f7ad35791618dbf3c2070a052d5ed039f12a0ebe86","unstructured":"yes","targets":["state#/fields/chat_canvas_profile/field_type/object/evidence/field_type/object/source_revision"]},
"group#810252967fa45ef17504a1e4624284d3045da1aad7327bc7b3129c478a51eaf8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"810252967fa45ef17504a1e4624284d3045da1aad7327bc7b3129c478a51eaf8","unstructured":"yes","targets":["state#/fields/chat_canvas_profile/field_type/object/id"]},
"group#2f0f0777838a506b8e987cb10513a866c50b82d932b5e97f6f14af13b6bdc75e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2f0f0777838a506b8e987cb10513a866c50b82d932b5e97f6f14af13b6bdc75e","unstructured":"no","targets":["state#/fields/chat_canvas_profile/field_type/object/max_elements"]},
"group#83e9901aed64aacb5da304b92dc5e1287923df32fa6cc6a84ea4870a4f540ffe":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_ffff43f05a7a24624fecd1f3_structured-v3_0","chunk_sha256":"bbf8e4c0401f0b593bcf6a625495b7f90ebcf25568517aa5d258e35b09aa327f","source_sha256":"ce95b3b3ea8de87c020ad4a91075241f6f863a77afe212ee828009830d6042d1","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_component_schema.json","version_id":"ver_ffff43f05a7a24624fecd1f3"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"83e9901aed64aacb5da304b92dc5e1287923df32fa6cc6a84ea4870a4f540ffe","unstructured":"yes","targets":["state#/fields/components/field_type/array"]},
"group#274a7728c3606e1b7f10a780a0bb09d80de1a019b1430305c8ae7f42f7bf6f40":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_ffff43f05a7a24624fecd1f3_structured-v3_0","chunk_sha256":"bbf8e4c0401f0b593bcf6a625495b7f90ebcf25568517aa5d258e35b09aa327f","source_sha256":"ce95b3b3ea8de87c020ad4a91075241f6f863a77afe212ee828009830d6042d1","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_component_schema.json","version_id":"ver_ffff43f05a7a24624fecd1f3"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"content","source_fingerprint":"274a7728c3606e1b7f10a780a0bb09d80de1a019b1430305c8ae7f42f7bf6f40","unstructured":"yes","targets":["state#/fields/components/field_type/array/object/description"]},
"group#3e227027001c4512e614e63a14e15446ec8f143b372908aa355b5f0d65fbba47":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3e227027001c4512e614e63a14e15446ec8f143b372908aa355b5f0d65fbba47","unstructured":"yes","targets":["state#/fields/components/field_type/array/object/events/field_type/array"]},
"group#6032c9ea38ab81326833943c26d1fd744976de3dfe8499e1a1402ee5c5167998":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6032c9ea38ab81326833943c26d1fd744976de3dfe8499e1a1402ee5c5167998","unstructured":"yes","targets":["state#/fields/components/field_type/array/object/props/field_type/array"]},
"group#0ab3bdccba67900e8448ac60edbcbcbb3e4c23ca999b3ff93bff79bbc1a2da42":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0ab3bdccba67900e8448ac60edbcbcbb3e4c23ca999b3ff93bff79bbc1a2da42","unstructured":"yes","targets":["state#/fields/components/field_type/array/object/slots/field_type/array"]},
"group#52f0a1be953f493750b1785171fde17b909c73feaeed11f46e3fbcd024cb7505":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"52f0a1be953f493750b1785171fde17b909c73feaeed11f46e3fbcd024cb7505","unstructured":"yes","targets":["state#/fields/core_exports/field_type/array"]},
"group#78d0d15fc4b7c8ad81c814da21b254fc1aca1cafcfb7fe2ef3b5ff023f1a4119":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"78d0d15fc4b7c8ad81c814da21b254fc1aca1cafcfb7fe2ef3b5ff023f1a4119","unstructured":"yes","targets":["state#/fields/directives/field_type/array"]},
"group#591a69aac6f62976964d882f7ae0edb590b5a93f1fc8bb9198c6406a27139a0a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"591a69aac6f62976964d882f7ae0edb590b5a93f1fc8bb9198c6406a27139a0a","unstructured":"yes","targets":["state#/fields/packages/field_type/array"]},
"group#e95724188707485abbb0f7cc02769db1e0b253ffe1639da199f468b9b33f5953":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e95724188707485abbb0f7cc02769db1e0b253ffe1639da199f468b9b33f5953","unstructured":"yes","targets":["state#/fields/renderers/field_type/array"]},
"group#8c1c5cc4b88fec511c968547b7c298e3f734d986112acc5ac778a53b20e4984f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8c1c5cc4b88fec511c968547b7c298e3f734d986112acc5ac778a53b20e4984f","unstructured":"yes","targets":["state#/fields/renderers/field_type/array/object/exports/field_type/array"]},
"group#ef67ff69bac8b15d1d2ddcbb8ae4b0024d5535dcad1a421e53ec4be64fa6824c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"ef67ff69bac8b15d1d2ddcbb8ae4b0024d5535dcad1a421e53ec4be64fa6824c","unstructured":"yes","targets":["state#/fields/source_locator"]},
"group#48ae9c0b0f9a9aa19aea2ccfa9c1c4e9b92fbb1b569adb6b6bfcdc57056619e7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"48ae9c0b0f9a9aa19aea2ccfa9c1c4e9b92fbb1b569adb6b6bfcdc57056619e7","unstructured":"yes","targets":["state#/fields/source_system"]},
"group#95633f8519894c69302b3016ff7ae0dbbdb1f5cf907572c8da419f48010c7e7c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"95633f8519894c69302b3016ff7ae0dbbdb1f5cf907572c8da419f48010c7e7c","unstructured":"yes","targets":["state#/fields/spec_contract/field_type/object/element_fields/field_type/array"]},
"group#962c808a6d3dc00c36d76449a237cfcdf4168bb214f3052457845f46056271b5":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"962c808a6d3dc00c36d76449a237cfcdf4168bb214f3052457845f46056271b5","unstructured":"yes","targets":["state#/fields/spec_contract/field_type/object/patch_ops/field_type/array"]},
"group#626bb226577b18c77d2e88ce3c0e19026dc8bd218e1ca52cf1ae9289ef3241c3":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"626bb226577b18c77d2e88ce3c0e19026dc8bd218e1ca52cf1ae9289ef3241c3","unstructured":"yes","targets":["state#/fields/ui_authoring/field_type/object/documents/field_type/array"]},
"group#41e66e423f91b98b4d367ef911984acd127efbc88079eac652df4eef74e426d6":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"41e66e423f91b98b4d367ef911984acd127efbc88079eac652df4eef74e426d6","unstructured":"yes","targets":["state#/fields/ui_authoring/field_type/object/prompt_document_paths/field_type/array"]},
"group#ca2d875a5c756e654aee2d8b07ff31769cab79fca2f722525836afb4d34a3380":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ca2d875a5c756e654aee2d8b07ff31769cab79fca2f722525836afb4d34a3380","unstructured":"yes","targets":["state#/fields/validation_checks/field_type/array"]},
"group#4aaacd1b162784a10e418ce45556da121b61f3ce3c26ccc1b1f843da0af1f392":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4aaacd1b162784a10e418ce45556da121b61f3ce3c26ccc1b1f843da0af1f392","unstructured":"yes","targets":["method_input:build_prompt_surface#/methods/build_prompt_surface/args"]},
"group#9d5f7d80943a5a960e78eac50a2556fde4e5ff4f1e57dcf03a0bcff5dd21ccff":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9d5f7d80943a5a960e78eac50a2556fde4e5ff4f1e57dcf03a0bcff5dd21ccff","unstructured":"yes","targets":["method_input:build_prompt_surface#/methods/build_prompt_surface/args/$defs/PromptMode","method_result:build_prompt_surface#/methods/build_prompt_surface/returns/$defs/PromptMode"]},
"group#83eb921bb27be6495adb742978c7d67d3af467bf32b84be0160d9a57f30225fa":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"83eb921bb27be6495adb742978c7d67d3af467bf32b84be0160d9a57f30225fa","unstructured":"no","targets":["method_input:build_prompt_surface#/methods/build_prompt_surface/args/additionalProperties"]},
"group#e0394c6312b420ea14627a5191aac447cdad9195c8725178c9af85ee19d4a596":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e0394c6312b420ea14627a5191aac447cdad9195c8725178c9af85ee19d4a596","unstructured":"yes","targets":["method_input:build_prompt_surface#/methods/build_prompt_surface/args/properties/custom_rules"]},
"group#7813e00c1121fd3bbc378bfaf8dcc72f319af106d90a16df4e0712a89d9f7117":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7813e00c1121fd3bbc378bfaf8dcc72f319af106d90a16df4e0712a89d9f7117","unstructured":"yes","targets":["method_input:build_prompt_surface#/methods/build_prompt_surface/args/properties/custom_rules/items"]},
"group#b805f5fa80d9a70494a743c080dbe1d8ae2aeb85adfd2932040c49674f0d7fb2":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b805f5fa80d9a70494a743c080dbe1d8ae2aeb85adfd2932040c49674f0d7fb2","unstructured":"no","targets":["method_input:build_prompt_surface#/methods/build_prompt_surface/args/properties/mode"]},
"group#883c0c06eec6332f68c268223cfe81fb0da9fc2774bc0a402f482bde31f1ec2b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"883c0c06eec6332f68c268223cfe81fb0da9fc2774bc0a402f482bde31f1ec2b","unstructured":"unresolved","targets":["method_input:build_prompt_surface#/methods/build_prompt_surface/args/properties/mode/anyOf/0"]},
"group#adb807fc36a46f7a273d1fbcf18711720ab9ba1a8bc400722d50039a4effd8d5":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"adb807fc36a46f7a273d1fbcf18711720ab9ba1a8bc400722d50039a4effd8d5","unstructured":"no","targets":["method_input:build_prompt_surface#/methods/build_prompt_surface/args/properties/mode/anyOf/1"]},
"group#023f39c8c81a9fc8e641bf1be1cc88e629c54d9a863e827434a1bdaea0ca783c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"023f39c8c81a9fc8e641bf1be1cc88e629c54d9a863e827434a1bdaea0ca783c","unstructured":"yes","targets":["method_result:build_prompt_surface#/methods/build_prompt_surface/returns"]},
"group#61832e9eb65e30f3571be0cf71e8e5a231adfb30799ce9deb179f282a9057d90":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"61832e9eb65e30f3571be0cf71e8e5a231adfb30799ce9deb179f282a9057d90","unstructured":"unresolved","targets":["method_input:set_config#/methods/set_config/args/$defs/RendererTarget","method_result:build_prompt_surface#/methods/build_prompt_surface/returns/$defs/RendererTarget","method_result:get_config#/methods/get_config/returns/$defs/RendererTarget","method_result:list_actions#/methods/list_actions/returns/$defs/RendererTarget","method_result:set_config#/methods/set_config/returns/$defs/RendererTarget"]},
"group#e33ddbfddfc80d8c15498c8ece340afa0978feadb58565c39087129bda34da6f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e33ddbfddfc80d8c15498c8ece340afa0978feadb58565c39087129bda34da6f","unstructured":"unresolved","targets":["method_result:build_prompt_surface#/methods/build_prompt_surface/returns/properties/mode"]},
"group#c8e4496d84b72aab61ccf8871c63355a454bdc5128ca5cc11c5be6648b9f3e2d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"c8e4496d84b72aab61ccf8871c63355a454bdc5128ca5cc11c5be6648b9f3e2d","unstructured":"yes","targets":["method_result:build_prompt_surface#/methods/build_prompt_surface/returns/properties/prompt"]},
"group#9a7c635bba2db9307bbc413fe5c3ecc7ff861831f10a9300eef79bf5e62b0daf":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9a7c635bba2db9307bbc413fe5c3ecc7ff861831f10a9300eef79bf5e62b0daf","unstructured":"unresolved","targets":["method_result:build_prompt_surface#/methods/build_prompt_surface/returns/properties/renderer"]},
"group#c3ee0000a0001196ff1a2354c0ff749c266496c09840e05ebedab6724851c4c7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c3ee0000a0001196ff1a2354c0ff749c266496c09840e05ebedab6724851c4c7","unstructured":"unresolved","targets":["method_input:delete_candidate#/methods/delete_candidate/args"]},
"group#c9774dcd5881ec082ec820362f42bb2b644f8f428b5b44876648320af8696fdb":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c9774dcd5881ec082ec820362f42bb2b644f8f428b5b44876648320af8696fdb","unstructured":"no","targets":["method_input:delete_candidate#/methods/delete_candidate/args/additionalProperties"]},
"group#8bdcd215a046f647be26f95f7a36be0ad247bd6ef270ee5e371bfe3c5cc54003":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8bdcd215a046f647be26f95f7a36be0ad247bd6ef270ee5e371bfe3c5cc54003","unstructured":"yes","targets":["method_input:delete_candidate#/methods/delete_candidate/args/properties/candidate_id"]},
"group#0b328e7868b73e33a864000f189113fee7884dd3417456a8c69a85bde884e98f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0b328e7868b73e33a864000f189113fee7884dd3417456a8c69a85bde884e98f","unstructured":"no","targets":["method_result:delete_candidate#/methods/delete_candidate/returns"]},
"group#0a884b165730a362197a26feb715ceb26135cd6c57349dd78e3be1e77f2462e0":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0a884b165730a362197a26feb715ceb26135cd6c57349dd78e3be1e77f2462e0","unstructured":"no","targets":["method_result:delete_candidate#/methods/delete_candidate/returns/additionalProperties"]},
"group#c3cc47435aa02de7bc93d30cbd551e773286b8f90910a8e26c3ad180e8f2f5cd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"c3cc47435aa02de7bc93d30cbd551e773286b8f90910a8e26c3ad180e8f2f5cd","unstructured":"no","targets":["method_result:delete_candidate#/methods/delete_candidate/returns/properties/deleted"]},
"group#0960d1f69820ced07c5ab3558ec5737a1c0e7c370a2e4889320e8514b690923c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0960d1f69820ced07c5ab3558ec5737a1c0e7c370a2e4889320e8514b690923c","unstructured":"unresolved","targets":["method_input:export_json_schema#/methods/export_json_schema/args"]},
"group#57508894349817c76e35c52660210acb41387333262200b900abcc94b8f43c37":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"57508894349817c76e35c52660210acb41387333262200b900abcc94b8f43c37","unstructured":"unresolved","targets":["method_input:export_json_schema#/methods/export_json_schema/args/$defs/JsonSchemaMode","method_input:set_config#/methods/set_config/args/$defs/JsonSchemaMode","method_result:export_json_schema#/methods/export_json_schema/returns/$defs/JsonSchemaMode","method_result:get_config#/methods/get_config/returns/$defs/JsonSchemaMode","method_result:get_spec_schema#/methods/get_spec_schema/returns/$defs/JsonSchemaMode","method_result:set_config#/methods/set_config/returns/$defs/JsonSchemaMode"]},
"group#28f1b47a03c06f413c5a0f5c99f53ab49b1427fb0c0babfd5e00ef9ccca7b252":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_872ff7a74733823b2000088d_structured-v3_20","chunk_sha256":"5aca48aab943220f410582fecb9d2a654c53eb00b6ba2d6bc38c5847e3e3d9b6","source_sha256":"3027ffb23ba94a8ca4e43ce9417cf2b02f27b7c36d8a4ead8fe2905483c6d10a","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_ssp_schema.json","version_id":"ver_872ff7a74733823b2000088d"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"28f1b47a03c06f413c5a0f5c99f53ab49b1427fb0c0babfd5e00ef9ccca7b252","unstructured":"no","targets":["method_input:export_json_schema#/methods/export_json_schema/args/additionalProperties"]},
"group#957c048e7e71f3432c918f06ec88b1cbab5b8be531959905ba60824f8c7f748f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"957c048e7e71f3432c918f06ec88b1cbab5b8be531959905ba60824f8c7f748f","unstructured":"no","targets":["method_input:export_json_schema#/methods/export_json_schema/args/properties/mode"]},
"group#61b6f9107da923826c0a348e0c383dcfe6f7041a1ce7b3fdc1f5491732b0c6bc":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"61b6f9107da923826c0a348e0c383dcfe6f7041a1ce7b3fdc1f5491732b0c6bc","unstructured":"no","targets":["method_input:export_json_schema#/methods/export_json_schema/args/properties/mode/anyOf/0"]},
"group#7655206d31e8f4348c10c09f8fbbe4177fc0d905a92a99ed99d274ed65eaaf42":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7655206d31e8f4348c10c09f8fbbe4177fc0d905a92a99ed99d274ed65eaaf42","unstructured":"no","targets":["method_input:export_json_schema#/methods/export_json_schema/args/properties/mode/anyOf/1"]},
"group#0145228f66850a622b347c9dd912b4d41ce0cf7370a19c86f80f4e3a09a5bbc6":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0145228f66850a622b347c9dd912b4d41ce0cf7370a19c86f80f4e3a09a5bbc6","unstructured":"yes","targets":["method_result:export_json_schema#/methods/export_json_schema/returns"]},
"group#602b577a7e68b738ae9bc5cf66502bc5e7d0b60f09fb0a8b85dad45a516a30dc":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"602b577a7e68b738ae9bc5cf66502bc5e7d0b60f09fb0a8b85dad45a516a30dc","unstructured":"no","targets":["method_result:export_json_schema#/methods/export_json_schema/returns/properties/mode"]},
"group#4e5d0dd68f213ab6bca81a83eb72d8ff8afd08fb0adf8e2f2480dfc7f75410a3":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"4e5d0dd68f213ab6bca81a83eb72d8ff8afd08fb0adf8e2f2480dfc7f75410a3","unstructured":"yes","targets":["method_result:export_json_schema#/methods/export_json_schema/returns/properties/schema"]},
"group#cda47342b78f5b6f67e3c6072adcae7f903f61e4d6006a89e49aa1fd28e38957":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"cda47342b78f5b6f67e3c6072adcae7f903f61e4d6006a89e49aa1fd28e38957","unstructured":"unresolved","targets":["method_input:get_candidate#/methods/get_candidate/args"]},
"group#a689f79ec47e22594e5a3b97afd47de8e6e5441ea7001ed1a5ed48e8ed5b9467":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a689f79ec47e22594e5a3b97afd47de8e6e5441ea7001ed1a5ed48e8ed5b9467","unstructured":"no","targets":["method_input:get_candidate#/methods/get_candidate/args/additionalProperties"]},
"group#df159c9e48f4d7a7b97ff32713c9a653131ab6824034b95655ea808d4aec87a4":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"df159c9e48f4d7a7b97ff32713c9a653131ab6824034b95655ea808d4aec87a4","unstructured":"yes","targets":["method_input:get_candidate#/methods/get_candidate/args/properties/candidate_id"]},
"group#4bf65418867ef7381faa7d6f7a063434f493419a91e9bc9bc6ad11f694f05669":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4bf65418867ef7381faa7d6f7a063434f493419a91e9bc9bc6ad11f694f05669","unstructured":"yes","targets":["method_result:get_candidate#/methods/get_candidate/returns"]},
"group#7c3ebbc3c51b57f4830132e999e268763da926d616eefeecf4d82469b9c49e83":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7c3ebbc3c51b57f4830132e999e268763da926d616eefeecf4d82469b9c49e83","unstructured":"unresolved","targets":["method_result:get_candidate#/methods/get_candidate/returns/$defs/Candidate","method_result:save_candidate#/methods/save_candidate/returns/$defs/Candidate"]},
"group#6e82ce8f786faa82b1c46be7a82338a293d6cffa0e66cdd090ca7653a5bfb0da":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6e82ce8f786faa82b1c46be7a82338a293d6cffa0e66cdd090ca7653a5bfb0da","unstructured":"no","targets":["method_result:get_candidate#/methods/get_candidate/returns/$defs/Candidate/additionalProperties","method_result:save_candidate#/methods/save_candidate/returns/$defs/Candidate/additionalProperties"]},
"group#d882b3abd839f18e3d98b074e40923ad0f68fd4d2aba27de564525ddf72aa1b0":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d882b3abd839f18e3d98b074e40923ad0f68fd4d2aba27de564525ddf72aa1b0","unstructured":"yes","targets":["method_result:get_candidate#/methods/get_candidate/returns/$defs/Candidate/properties/cozo_relations/additionalProperties","method_result:save_candidate#/methods/save_candidate/returns/$defs/Candidate/properties/cozo_relations/additionalProperties"]},
"group#dcc6dc84500ae8b557c2b598609d23c114f66c44c6b6d7395d10f3308bb41e86":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dcc6dc84500ae8b557c2b598609d23c114f66c44c6b6d7395d10f3308bb41e86","unstructured":"yes","targets":["method_result:get_candidate#/methods/get_candidate/returns/$defs/Candidate/properties/cozo_relations/additionalProperties/items","method_result:save_candidate#/methods/save_candidate/returns/$defs/Candidate/properties/cozo_relations/additionalProperties/items"]},
"group#70cd7cde329d9214b4e8ab0cf97fd04730067b3de03528590552268d00a3e3ac":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"70cd7cde329d9214b4e8ab0cf97fd04730067b3de03528590552268d00a3e3ac","unstructured":"no","targets":["method_result:get_candidate#/methods/get_candidate/returns/additionalProperties"]},
"group#3dbf6ae7cada40ac13aeb14ba0b3fe09e56e6681c0aabd44ea8ac2e044954302":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3dbf6ae7cada40ac13aeb14ba0b3fe09e56e6681c0aabd44ea8ac2e044954302","unstructured":"unresolved","targets":["method_result:get_candidate#/methods/get_candidate/returns/properties/candidate"]},
"group#9970bda1c976bbb689f4a64d784cf938cb039fb436c376236df48882f22dfc9d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9970bda1c976bbb689f4a64d784cf938cb039fb436c376236df48882f22dfc9d","unstructured":"no","targets":["method_input:get_catalog_entry#/methods/get_catalog_entry/args"]},
"group#ce60b737a3973d823a42f55190e472cb9f82b63abece59a69f5f7afc2c1c560f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ce60b737a3973d823a42f55190e472cb9f82b63abece59a69f5f7afc2c1c560f","unstructured":"no","targets":["method_input:get_catalog_entry#/methods/get_catalog_entry/args/additionalProperties"]},
"group#d5bafa3c2432d836dc2785a1e15a84b9f7de92858c75623430d37b16d212b595":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d5bafa3c2432d836dc2785a1e15a84b9f7de92858c75623430d37b16d212b595","unstructured":"yes","targets":["method_input:get_catalog_entry#/methods/get_catalog_entry/args/properties/entry_id"]},
"group#ef6d92c2fe21a7f3dfa4e9b2aa3c8157fe1045ca12ccc11ae938cc353d1a5ed5":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ef6d92c2fe21a7f3dfa4e9b2aa3c8157fe1045ca12ccc11ae938cc353d1a5ed5","unstructured":"unresolved","targets":["method_result:get_catalog_entry#/methods/get_catalog_entry/returns"]},
"group#5717b74678b12f6769aa911ddb4480acbaa9ccb33f6865c2bba70c9de1c83779":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5717b74678b12f6769aa911ddb4480acbaa9ccb33f6865c2bba70c9de1c83779","unstructured":"unresolved","targets":["method_result:get_catalog_entry#/methods/get_catalog_entry/returns/$defs/CatalogEntry","method_result:promote_candidate#/methods/promote_candidate/returns/$defs/CatalogEntry","method_result:retire_catalog_entry#/methods/retire_catalog_entry/returns/$defs/CatalogEntry"]},
"group#a898e07c3f62fc33e25fc5805e279b9070ae9cbaaca3f12f4e78092ddd721dad":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a898e07c3f62fc33e25fc5805e279b9070ae9cbaaca3f12f4e78092ddd721dad","unstructured":"no","targets":["method_result:get_catalog_entry#/methods/get_catalog_entry/returns/$defs/CatalogEntry/additionalProperties","method_result:promote_candidate#/methods/promote_candidate/returns/$defs/CatalogEntry/additionalProperties","method_result:retire_catalog_entry#/methods/retire_catalog_entry/returns/$defs/CatalogEntry/additionalProperties"]},
"group#efa60f48406af23744b249ff2529b1c68e82c1e91b1631968f47349760500c33":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"relationship","source_fingerprint":"efa60f48406af23744b249ff2529b1c68e82c1e91b1631968f47349760500c33","unstructured":"yes","targets":["method_result:get_catalog_entry#/methods/get_catalog_entry/returns/$defs/CatalogEntry/properties/cozo_relations/additionalProperties","method_result:promote_candidate#/methods/promote_candidate/returns/$defs/CatalogEntry/properties/cozo_relations/additionalProperties","method_result:retire_catalog_entry#/methods/retire_catalog_entry/returns/$defs/CatalogEntry/properties/cozo_relations/additionalProperties"]},
"group#7a190f214056565bf52a514e6c0f52b8001a67b8beb1d0f53e6f86677feaa5f8":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7a190f214056565bf52a514e6c0f52b8001a67b8beb1d0f53e6f86677feaa5f8","unstructured":"yes","targets":["method_result:get_catalog_entry#/methods/get_catalog_entry/returns/$defs/CatalogEntry/properties/cozo_relations/additionalProperties/items","method_result:promote_candidate#/methods/promote_candidate/returns/$defs/CatalogEntry/properties/cozo_relations/additionalProperties/items","method_result:retire_catalog_entry#/methods/retire_catalog_entry/returns/$defs/CatalogEntry/properties/cozo_relations/additionalProperties/items"]},
"group#36b0bea6853c6b93b619af26a35117251c2ef74de77c14c5cd2015cba6bee294":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"36b0bea6853c6b93b619af26a35117251c2ef74de77c14c5cd2015cba6bee294","unstructured":"no","targets":["method_result:get_catalog_entry#/methods/get_catalog_entry/returns/additionalProperties"]},
"group#57d67e1503786405f1a82b0c72047acc78ad170e96291e8cbc341c8fa75fa097":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"57d67e1503786405f1a82b0c72047acc78ad170e96291e8cbc341c8fa75fa097","unstructured":"unresolved","targets":["method_result:get_catalog_entry#/methods/get_catalog_entry/returns/properties/entry"]},
"group#a42bb74400c32fd2f1e250c030d60c561cf829b6a1600f8287f05ed9282dad96":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a42bb74400c32fd2f1e250c030d60c561cf829b6a1600f8287f05ed9282dad96","unstructured":"unresolved","targets":["method_input:get_component_schema#/methods/get_component_schema/args"]},
"group#96815634830d17866c0b39b07f7284132e0fdca069d519007ace83b4b92a7278":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"96815634830d17866c0b39b07f7284132e0fdca069d519007ace83b4b92a7278","unstructured":"no","targets":["method_input:get_component_schema#/methods/get_component_schema/args/additionalProperties"]},
"group#d8fedb438e113101c5497554a22bf5515673b7cfac052391a6bce1f9c89e9e23":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d8fedb438e113101c5497554a22bf5515673b7cfac052391a6bce1f9c89e9e23","unstructured":"yes","targets":["method_input:get_component_schema#/methods/get_component_schema/args/properties/name"]},
"group#a029f5284c99f8d044837fe4fb01a1ace1e7ffa1c85de4698f7bea549eb22335":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a029f5284c99f8d044837fe4fb01a1ace1e7ffa1c85de4698f7bea549eb22335","unstructured":"yes","targets":["method_result:get_component_schema#/methods/get_component_schema/returns"]},
"group#8177885c35e5767919d341e5b73727525e6f475429013e7f2297ffb836ad8785":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8177885c35e5767919d341e5b73727525e6f475429013e7f2297ffb836ad8785","unstructured":"unresolved","targets":["method_result:get_component_schema#/methods/get_component_schema/returns/$defs/ComponentDecl","method_result:list_components#/methods/list_components/returns/$defs/ComponentDecl"]},
"group#d86bd82bece3ec28947d6111f81cc91f01feec352e957cd49cb1df60263f5faf":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d86bd82bece3ec28947d6111f81cc91f01feec352e957cd49cb1df60263f5faf","unstructured":"yes","targets":["method_result:get_component_schema#/methods/get_component_schema/returns/$defs/ComponentDecl/properties/events/items","method_result:list_components#/methods/list_components/returns/$defs/ComponentDecl/properties/events/items"]},
"group#0e9f9195da949a31151c613fa462e45537e8799efbe220d551377e9f7788247c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0e9f9195da949a31151c613fa462e45537e8799efbe220d551377e9f7788247c","unstructured":"yes","targets":["method_result:get_component_schema#/methods/get_component_schema/returns/$defs/ComponentDecl/properties/props/items","method_result:list_components#/methods/list_components/returns/$defs/ComponentDecl/properties/props/items"]},
"group#2b2f16cf4ec4f75e12f85d23d2a85a5481bd66c295ed39e2c29b6ea527f68752":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2b2f16cf4ec4f75e12f85d23d2a85a5481bd66c295ed39e2c29b6ea527f68752","unstructured":"yes","targets":["method_result:get_component_schema#/methods/get_component_schema/returns/$defs/ComponentDecl/properties/slots/items","method_result:list_components#/methods/list_components/returns/$defs/ComponentDecl/properties/slots/items"]},
"group#2aedd7664e0c46db845c6a24eb9124d37cc56d4736523f5aa9e66c2dd66ac57b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2aedd7664e0c46db845c6a24eb9124d37cc56d4736523f5aa9e66c2dd66ac57b","unstructured":"unresolved","targets":["method_result:get_component_schema#/methods/get_component_schema/returns/properties/component"]},
"group#27579aed5c7e4e7849dbc24e1ebe9b5afdc64c60ecf46dccf4f7900ace7edefd":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"27579aed5c7e4e7849dbc24e1ebe9b5afdc64c60ecf46dccf4f7900ace7edefd","unstructured":"unresolved","targets":["method_result:get_component_schema#/methods/get_component_schema/returns/properties/component/anyOf/0"]},
"group#959b7c46d77445943a30b37bec365dda5267c88106a7ef25d594d4d751e8c1fe":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"959b7c46d77445943a30b37bec365dda5267c88106a7ef25d594d4d751e8c1fe","unstructured":"no","targets":["method_result:get_component_schema#/methods/get_component_schema/returns/properties/component/anyOf/1"]},
"group#035b9b7c61948e5e1c5dffdbeb1aad10986c7186e20f608f66564863f2cc22a6":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"035b9b7c61948e5e1c5dffdbeb1aad10986c7186e20f608f66564863f2cc22a6","unstructured":"yes","targets":["method_input:get_config#/methods/get_config/args"]},
"group#59ce924bc832fc12b386aaea42f0bfbb7698542ca3cc21addcc89a11fb97fda8":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"59ce924bc832fc12b386aaea42f0bfbb7698542ca3cc21addcc89a11fb97fda8","unstructured":"no","targets":["method_input:get_config#/methods/get_config/args/additionalProperties"]},
"group#e01357ba9d9f4cdee6f3107e01a01071a3c74fdc7f62e16dec79091ee5ec7dd0":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e01357ba9d9f4cdee6f3107e01a01071a3c74fdc7f62e16dec79091ee5ec7dd0","unstructured":"yes","targets":["method_result:get_config#/methods/get_config/returns"]},
"group#08f66ef6ec6717d58dda7f09dc3c57c682483bef5b7340c746598aca81aab659":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"08f66ef6ec6717d58dda7f09dc3c57c682483bef5b7340c746598aca81aab659","unstructured":"unresolved","targets":["method_input:set_config#/methods/set_config/args/$defs/JsonRenderConfig","method_result:get_config#/methods/get_config/returns/$defs/JsonRenderConfig","method_result:set_config#/methods/set_config/returns/$defs/JsonRenderConfig"]},
"group#40be06aeac4050fac9f82e1fd12a4d311f51308dd47d034d33dd93a0de127a8a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"40be06aeac4050fac9f82e1fd12a4d311f51308dd47d034d33dd93a0de127a8a","unstructured":"no","targets":["method_input:set_config#/methods/set_config/args/$defs/JsonRenderConfig/additionalProperties","method_result:get_config#/methods/get_config/returns/$defs/JsonRenderConfig/additionalProperties","method_result:set_config#/methods/set_config/returns/$defs/JsonRenderConfig/additionalProperties"]},
"group#f07566f2ac4b2f2fe1c1738f6596dfd1a2ddd89ee6ae152330c524099366484e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"f07566f2ac4b2f2fe1c1738f6596dfd1a2ddd89ee6ae152330c524099366484e","unstructured":"unresolved","targets":["method_result:get_config#/methods/get_config/returns/properties/config"]},
"group#4290f5f1d202f6b770501fae03b8b096bb6f8edefbedd89a1d2414aa49813594":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4290f5f1d202f6b770501fae03b8b096bb6f8edefbedd89a1d2414aa49813594","unstructured":"no","targets":["method_result:get_config#/methods/get_config/returns/properties/revision"]},
"group#e9d34f2ac226c1660b77244405e9e671b22c6da13ccddfa08116edc0e14e013d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e9d34f2ac226c1660b77244405e9e671b22c6da13ccddfa08116edc0e14e013d","unstructured":"no","targets":["method_input:get_health#/methods/get_health/args"]},
"group#0055db5b9f641ae2a4eb5f2e317f18deb17831b684e97d445288c51952752865":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0055db5b9f641ae2a4eb5f2e317f18deb17831b684e97d445288c51952752865","unstructured":"no","targets":["method_input:get_health#/methods/get_health/args/additionalProperties"]},
"group#4b2b75fe5ae21ddcb2ec2a27651d0e687b805626283ab61af3a2b05649ce8f1a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4b2b75fe5ae21ddcb2ec2a27651d0e687b805626283ab61af3a2b05649ce8f1a","unstructured":"unresolved","targets":["method_result:get_health#/methods/get_health/returns"]},
"group#eed24b79961a59a6b7f24ab16d8c1b84249fb1061c50cc96c44de515e4eee90a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"eed24b79961a59a6b7f24ab16d8c1b84249fb1061c50cc96c44de515e4eee90a","unstructured":"no","targets":["method_result:get_health#/methods/get_health/returns/properties/action_count"]},
"group#2dfbd8e71ec2564f61708651855b9b085cdabbf6610c3ed53f131db666c952d7":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2dfbd8e71ec2564f61708651855b9b085cdabbf6610c3ed53f131db666c952d7","unstructured":"yes","targets":["method_result:get_health#/methods/get_health/returns/properties/catalog_kind"]},
"group#c876ac88eb08a05c58086c44dc29fa63d9815e82615707d7086e97e9450970fa":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"c876ac88eb08a05c58086c44dc29fa63d9815e82615707d7086e97e9450970fa","unstructured":"no","targets":["method_result:get_health#/methods/get_health/returns/properties/component_count"]},
"group#3d118b8b79a6cb170109ec436d03cd9f525d48da40ef945e85bd45258a090d73":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"3d118b8b79a6cb170109ec436d03cd9f525d48da40ef945e85bd45258a090d73","unstructured":"no","targets":["method_result:get_health#/methods/get_health/returns/properties/package_count"]},
"group#7a2e942319c226953edde24b36d0dc2b69454c563e5e0974bb85b92b03dc5b52":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"7a2e942319c226953edde24b36d0dc2b69454c563e5e0974bb85b92b03dc5b52","unstructured":"yes","targets":["method_result:get_health#/methods/get_health/returns/properties/source_commit"]},
"group#730284fdc0645107a307c0ad7406a854a32ed3e3a53e6eb5ae25719f0ae19322":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"730284fdc0645107a307c0ad7406a854a32ed3e3a53e6eb5ae25719f0ae19322","unstructured":"yes","targets":["method_result:get_health#/methods/get_health/returns/properties/status"]},
"group#34d0b038cf0071e53a616bf601daa39c164e6a6beb81261fe5b3ab45520cd25e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"34d0b038cf0071e53a616bf601daa39c164e6a6beb81261fe5b3ab45520cd25e","unstructured":"unresolved","targets":["method_input:get_package#/methods/get_package/args"]},
"group#1f668494c177b7ab62df934734f02fdc971818c7d3820723d5ac811d49810328":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1f668494c177b7ab62df934734f02fdc971818c7d3820723d5ac811d49810328","unstructured":"no","targets":["method_input:get_package#/methods/get_package/args/additionalProperties"]},
"group#e7b1cade5e81dfb4df58099134f916d5991f0c23f51fdb956e45aa4ca9c54428":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e7b1cade5e81dfb4df58099134f916d5991f0c23f51fdb956e45aa4ca9c54428","unstructured":"yes","targets":["method_input:get_package#/methods/get_package/args/properties/package_name"]},
"group#f89a0806a02cda2adb240f5da6dcd215b44cf9ff7d12d94c69089c144829567e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f89a0806a02cda2adb240f5da6dcd215b44cf9ff7d12d94c69089c144829567e","unstructured":"unresolved","targets":["method_result:get_package#/methods/get_package/returns"]},
"group#eae3a5379d3b48ececc23173f6b375a4acedf00c0b2be459a18d01ef02d62795":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"eae3a5379d3b48ececc23173f6b375a4acedf00c0b2be459a18d01ef02d62795","unstructured":"unresolved","targets":["method_result:get_package#/methods/get_package/returns/$defs/JsonRenderPackage","method_result:list_packages#/methods/list_packages/returns/$defs/JsonRenderPackage"]},
"group#c5a287b7ad4889a757e1284c93c220c30e21c591547bc0d6e3406e6ce2d9a8f2":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c5a287b7ad4889a757e1284c93c220c30e21c591547bc0d6e3406e6ce2d9a8f2","unstructured":"unresolved","targets":["method_result:get_package#/methods/get_package/returns/properties/package"]},
"group#6320987cb84196535a042ed21ae1c81977f27b6b549b1a8138030ef38b58996a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6320987cb84196535a042ed21ae1c81977f27b6b549b1a8138030ef38b58996a","unstructured":"unresolved","targets":["method_result:get_package#/methods/get_package/returns/properties/package/anyOf/0"]},
"group#33ce8a6e73590e16abc9a8cc887a34463118177606e39d092ec57ca9606a9408":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"33ce8a6e73590e16abc9a8cc887a34463118177606e39d092ec57ca9606a9408","unstructured":"no","targets":["method_result:get_package#/methods/get_package/returns/properties/package/anyOf/1"]},
"group#b467d0bada7acdd42559db43280e9b41796cad8a18cdc0174e3ea9841cbd9d3b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b467d0bada7acdd42559db43280e9b41796cad8a18cdc0174e3ea9841cbd9d3b","unstructured":"unresolved","targets":["method_input:get_spec_schema#/methods/get_spec_schema/args"]},
"group#e5265c475ff0e4c2053633797b4b7b2c08db88a1c6334876b7bb97737e77bc21":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e5265c475ff0e4c2053633797b4b7b2c08db88a1c6334876b7bb97737e77bc21","unstructured":"no","targets":["method_input:get_spec_schema#/methods/get_spec_schema/args/additionalProperties"]},
"group#8df688258b2e3b6feb4d48508caf57e056b543fa74576f7b209c3a39d7bd76cc":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_8a7c1cd4af7964e33b9b6e46_structured-v3_0","chunk_sha256":"7a1cb57475a57f994941aca0c8e5b4fb7487854d13ff37bd688b78498aed59cb","source_sha256":"5b8f6f9b8117bb42ad8466d11d1695f0be9cc31350c2a3aea770614d96d70d3f","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_mapping_schema.json","version_id":"ver_8a7c1cd4af7964e33b9b6e46"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"8df688258b2e3b6feb4d48508caf57e056b543fa74576f7b209c3a39d7bd76cc","unstructured":"unresolved","targets":["method_result:get_spec_schema#/methods/get_spec_schema/returns"]},
"group#6d12fe88b824b577fbf38b90a29b9d24abbae66fbafd3bdfc50f0d6f2effb217":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6d12fe88b824b577fbf38b90a29b9d24abbae66fbafd3bdfc50f0d6f2effb217","unstructured":"no","targets":["method_result:get_spec_schema#/methods/get_spec_schema/returns/properties/mode"]},
"group#8cb33b28486438424db191be23f656c3f3d801beda6343c2648f04fb7e88231c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8cb33b28486438424db191be23f656c3f3d801beda6343c2648f04fb7e88231c","unstructured":"yes","targets":["method_result:get_spec_schema#/methods/get_spec_schema/returns/properties/schema"]},
"group#4569f11e5878f4bb56082f6c0591d26a1bfde86ec14aeb536a924e3cc6e21b86":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4569f11e5878f4bb56082f6c0591d26a1bfde86ec14aeb536a924e3cc6e21b86","unstructured":"unresolved","targets":["method_input:list_actions#/methods/list_actions/args"]},
"group#4dc98fa3088f8d5c46de4930e2a48921fd445761eae7ba149b09af189339bbbe":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4dc98fa3088f8d5c46de4930e2a48921fd445761eae7ba149b09af189339bbbe","unstructured":"no","targets":["method_input:list_actions#/methods/list_actions/args/additionalProperties"]},
"group#f3e90672e99a360fb1caa08a1d908cf9ea08c508a2d2c5bc3aad3aebd024c0d9":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f3e90672e99a360fb1caa08a1d908cf9ea08c508a2d2c5bc3aad3aebd024c0d9","unstructured":"unresolved","targets":["method_result:list_actions#/methods/list_actions/returns"]},
"group#004532fa31ec5c106a594aca60b652e31d98d11919078039e93b0dfc758c6701":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"004532fa31ec5c106a594aca60b652e31d98d11919078039e93b0dfc758c6701","unstructured":"unresolved","targets":["method_result:list_actions#/methods/list_actions/returns/$defs/ActionDecl"]},
"group#a8c0d78ece73b05f943d20bcc6960532adb9caa2943b23bacca606d22c19302e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a8c0d78ece73b05f943d20bcc6960532adb9caa2943b23bacca606d22c19302e","unstructured":"yes","targets":["method_result:list_actions#/methods/list_actions/returns/$defs/ActionDecl/properties/params/items"]},
"group#414b6f0316e5cef6e1072b31e3d0605671cbaa59643e120137e4cc93b9240a2f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"414b6f0316e5cef6e1072b31e3d0605671cbaa59643e120137e4cc93b9240a2f","unstructured":"unresolved","targets":["method_result:list_actions#/methods/list_actions/returns/$defs/ActionDecl/properties/renderers/items"]},
"group#fc46a87bf037dd9e9772b1e1081d00f2e35a121dc785516dcbc7408f12137db8":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_489314cd0f2450476711cec5_structured-v3_9","chunk_sha256":"cdff01ba51c36390055d90be770bd1a4183eeaff9674a4c26f47ca4c08e99b93","source_sha256":"f53c67f5f64cc49c9b3512834d2baa2f8da841cf2cc0c361e6d77ecce0f3d077","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_complete_schema.json","version_id":"ver_489314cd0f2450476711cec5"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"fc46a87bf037dd9e9772b1e1081d00f2e35a121dc785516dcbc7408f12137db8","unstructured":"unresolved","targets":["method_result:list_actions#/methods/list_actions/returns/properties/actions"]},
"group#32268ea6011132ecc21ec07dbf199b5d8b5a97c3cab57ba1735bdd4a6fc8e0fd":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"32268ea6011132ecc21ec07dbf199b5d8b5a97c3cab57ba1735bdd4a6fc8e0fd","unstructured":"unresolved","targets":["method_result:list_actions#/methods/list_actions/returns/properties/actions/items"]},
"group#787b082a4ccad3adced1f22eccdfce3b7ffed007bf059ed5e3a0e6f49f0e57f7":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"787b082a4ccad3adced1f22eccdfce3b7ffed007bf059ed5e3a0e6f49f0e57f7","unstructured":"yes","targets":["method_input:list_candidates#/methods/list_candidates/args"]},
"group#eca1a0200e67a5268de172e50b9341bdeec781595db795577bb0a528c4e9c3d5":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"eca1a0200e67a5268de172e50b9341bdeec781595db795577bb0a528c4e9c3d5","unstructured":"no","targets":["method_input:list_candidates#/methods/list_candidates/args/additionalProperties"]},
"group#2f78cac54eca989e1baed7fcdb64a6631c30a5c9328512a1e128ab7d5b72e596":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2f78cac54eca989e1baed7fcdb64a6631c30a5c9328512a1e128ab7d5b72e596","unstructured":"yes","targets":["method_result:list_candidates#/methods/list_candidates/returns"]},
"group#b6235eb4d86242d7c0712cd83b5de7a4ebe903a62205ee01ba00af7f4460cea8":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b6235eb4d86242d7c0712cd83b5de7a4ebe903a62205ee01ba00af7f4460cea8","unstructured":"no","targets":["method_result:list_candidates#/methods/list_candidates/returns/$defs/CandidateSummary"]},
"group#3406eda76c37cce524ea171c7ddf869e8390be9bcd433f536906ebd5f5fba095":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3406eda76c37cce524ea171c7ddf869e8390be9bcd433f536906ebd5f5fba095","unstructured":"no","targets":["method_result:list_candidates#/methods/list_candidates/returns/$defs/CandidateSummary/additionalProperties"]},
"group#244125d49282561445842d880d7483a74ca666817078de97f4508f65455650f8":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"244125d49282561445842d880d7483a74ca666817078de97f4508f65455650f8","unstructured":"no","targets":["method_result:list_candidates#/methods/list_candidates/returns/additionalProperties"]},
"group#90cae0fb16a4c3e4cd24bc5b686e59b042ce111279c8c1e3641df32cec26758f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"90cae0fb16a4c3e4cd24bc5b686e59b042ce111279c8c1e3641df32cec26758f","unstructured":"unresolved","targets":["method_result:list_candidates#/methods/list_candidates/returns/properties/candidates/items"]},
"group#5554a1611d4381e805eaaad8f367aafa63e701b68362b930df2a3a8f4b9a887a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5554a1611d4381e805eaaad8f367aafa63e701b68362b930df2a3a8f4b9a887a","unstructured":"no","targets":["method_input:list_catalog#/methods/list_catalog/args"]},
"group#f03f45fe3a452437ac30dd9d916c6b559e2a4cd903b86e7ef144ed861007c74e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f03f45fe3a452437ac30dd9d916c6b559e2a4cd903b86e7ef144ed861007c74e","unstructured":"no","targets":["method_input:list_catalog#/methods/list_catalog/args/additionalProperties"]},
"group#1deb0c0d908e2e5347039d096bb47f7786f2b458484a5465bd276ae1c60cd3a3":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1deb0c0d908e2e5347039d096bb47f7786f2b458484a5465bd276ae1c60cd3a3","unstructured":"yes","targets":["method_input:list_catalog#/methods/list_catalog/args/properties/before"]},
"group#48336ebc5dd0b3c3899091bb574cfc0135335f8cdad9ff1d4e5a370b238d1f57":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"48336ebc5dd0b3c3899091bb574cfc0135335f8cdad9ff1d4e5a370b238d1f57","unstructured":"no","targets":["method_input:list_catalog#/methods/list_catalog/args/properties/limit"]},
"group#32b4f2d417fdc86ae651a25f96a98a35be342db31a4490df3cefc0326f125edd":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"32b4f2d417fdc86ae651a25f96a98a35be342db31a4490df3cefc0326f125edd","unstructured":"unresolved","targets":["method_result:list_catalog#/methods/list_catalog/returns"]},
"group#e9b612892b186f0c98dad6b444fb9e29911b28c2551aea21bec6f70be8836913":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e9b612892b186f0c98dad6b444fb9e29911b28c2551aea21bec6f70be8836913","unstructured":"unresolved","targets":["method_result:list_catalog#/methods/list_catalog/returns/$defs/CatalogEntrySummary"]},
"group#f771ed098404f77bf7ed18babab7e411ce9639c2aef34912eddda4d043ee29bc":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f771ed098404f77bf7ed18babab7e411ce9639c2aef34912eddda4d043ee29bc","unstructured":"no","targets":["method_result:list_catalog#/methods/list_catalog/returns/$defs/CatalogEntrySummary/additionalProperties"]},
"group#8f282e041c828c08636f25ef3a6caec7d416cde06dd2a8d782670ddb5e7a5da1":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8f282e041c828c08636f25ef3a6caec7d416cde06dd2a8d782670ddb5e7a5da1","unstructured":"no","targets":["method_result:list_catalog#/methods/list_catalog/returns/additionalProperties"]},
"group#73b5c8db0c42119cbe7bfc3b6bd5f56f9c8639e4cb6c2b2de7c394c314ec9e5f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"73b5c8db0c42119cbe7bfc3b6bd5f56f9c8639e4cb6c2b2de7c394c314ec9e5f","unstructured":"yes","targets":["method_result:list_catalog#/methods/list_catalog/returns/properties/entries/items"]},
"group#9852a4ff3806d17d6919de1fb52c14f4797c7adb4731c2aaaaf3a2a7cca01204":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9852a4ff3806d17d6919de1fb52c14f4797c7adb4731c2aaaaf3a2a7cca01204","unstructured":"yes","targets":["method_result:list_catalog#/methods/list_catalog/returns/properties/next_before"]},
"group#e8fb077e33d20a671e98287e3c0d8a917a1925e70cdc3837118c42e2de2e57be":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e8fb077e33d20a671e98287e3c0d8a917a1925e70cdc3837118c42e2de2e57be","unstructured":"no","targets":["method_input:list_components#/methods/list_components/args"]},
"group#0be1b36c09f903abc8a00bba04da75876359735f0844191c5737f33931713dbc":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0be1b36c09f903abc8a00bba04da75876359735f0844191c5737f33931713dbc","unstructured":"no","targets":["method_input:list_components#/methods/list_components/args/additionalProperties"]},
"group#d1402c595edf0523f046e58ca5e7f7349a1a7f513e7ac629e8061d5000212164":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d1402c595edf0523f046e58ca5e7f7349a1a7f513e7ac629e8061d5000212164","unstructured":"unresolved","targets":["method_result:list_components#/methods/list_components/returns"]},
"group#614be0bfa96b2f7ecc32ca2f38c7460c7b1e1547327e19bb41dc20cda51dbed0":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"614be0bfa96b2f7ecc32ca2f38c7460c7b1e1547327e19bb41dc20cda51dbed0","unstructured":"yes","targets":["method_result:list_components#/methods/list_components/returns/properties/components"]},
"group#d728368b791b13eb038c4f21c920fe8af03426aac31f3ad7689904b0b5fabe1a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d728368b791b13eb038c4f21c920fe8af03426aac31f3ad7689904b0b5fabe1a","unstructured":"unresolved","targets":["method_result:list_components#/methods/list_components/returns/properties/components/items"]},
"group#f29ec6cab190fa7ae8c76676c3a5f376b4a59cc84ca6b7e1f402bcbbf9dd6e90":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f29ec6cab190fa7ae8c76676c3a5f376b4a59cc84ca6b7e1f402bcbbf9dd6e90","unstructured":"no","targets":["method_input:list_core_exports#/methods/list_core_exports/args"]},
"group#c4897c9d2599967dd71a11a5b2410c9880f10a0f464985a2aaa1a45ba752cba0":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c4897c9d2599967dd71a11a5b2410c9880f10a0f464985a2aaa1a45ba752cba0","unstructured":"no","targets":["method_input:list_core_exports#/methods/list_core_exports/args/additionalProperties"]},
"group#f64ebd2fe72f9c9bf0c6a4a28ee36d3c1905133fb7df5edfb3358085776def65":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f64ebd2fe72f9c9bf0c6a4a28ee36d3c1905133fb7df5edfb3358085776def65","unstructured":"unresolved","targets":["method_result:list_core_exports#/methods/list_core_exports/returns"]},
"group#f36666484079eb32e03dd951c06e1b061202acee56e4718c6f790301c9242e82":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f36666484079eb32e03dd951c06e1b061202acee56e4718c6f790301c9242e82","unstructured":"yes","targets":["method_result:list_core_exports#/methods/list_core_exports/returns/$defs/ApiExport"]},
"group#8b03bd8ff8179b3388a07f22b573387b754515e4968cc00b851f55dfc4ee6fca":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8b03bd8ff8179b3388a07f22b573387b754515e4968cc00b851f55dfc4ee6fca","unstructured":"yes","targets":["method_result:list_core_exports#/methods/list_core_exports/returns/properties/exports"]},
"group#6ac6d7117666a9bb1cfcb4a27b03736464ce1027cb8fe6cd073dde07f37696fb":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6ac6d7117666a9bb1cfcb4a27b03736464ce1027cb8fe6cd073dde07f37696fb","unstructured":"yes","targets":["method_result:list_core_exports#/methods/list_core_exports/returns/properties/exports/items"]},
"group#85057eeacf1a5db3d5cd6d23a6f050e370309a85cca86ece552a481d8c25d730":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"85057eeacf1a5db3d5cd6d23a6f050e370309a85cca86ece552a481d8c25d730","unstructured":"unresolved","targets":["method_input:list_packages#/methods/list_packages/args"]},
"group#b8ad1a8f7981b968b1652cf0752ddd5eec0cc931f503a04cfc4b8210b8620b70":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b8ad1a8f7981b968b1652cf0752ddd5eec0cc931f503a04cfc4b8210b8620b70","unstructured":"no","targets":["method_input:list_packages#/methods/list_packages/args/additionalProperties"]},
"group#e3f42327bee8da2fdeebf3207e1139118b858d936dca17b9af9aafeae2a82fff":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e3f42327bee8da2fdeebf3207e1139118b858d936dca17b9af9aafeae2a82fff","unstructured":"unresolved","targets":["method_result:list_packages#/methods/list_packages/returns"]},
"group#ad088c34e575c2ace41e0dcf2035b2f8ef2230aa3ee628bcb40084c57317e648":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ad088c34e575c2ace41e0dcf2035b2f8ef2230aa3ee628bcb40084c57317e648","unstructured":"yes","targets":["method_result:list_packages#/methods/list_packages/returns/properties/packages"]},
"group#5cbc0764a7cbd4516f1248c5cffdb475349f8163ff1f8d5bf98165cc9a58d533":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5cbc0764a7cbd4516f1248c5cffdb475349f8163ff1f8d5bf98165cc9a58d533","unstructured":"unresolved","targets":["method_result:list_packages#/methods/list_packages/returns/properties/packages/items"]},
"group#56c65d9cbe77cf9b66c3dcd716bdef7471e9c2c14364526ff16e3d0751f9b7fd":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"56c65d9cbe77cf9b66c3dcd716bdef7471e9c2c14364526ff16e3d0751f9b7fd","unstructured":"no","targets":["method_input:list_renderers#/methods/list_renderers/args"]},
"group#c8fb6d4e6b423ad5226d157d7a084fdd55df5c8d24de64841fd560a4ac52c858":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c8fb6d4e6b423ad5226d157d7a084fdd55df5c8d24de64841fd560a4ac52c858","unstructured":"no","targets":["method_input:list_renderers#/methods/list_renderers/args/additionalProperties"]},
"group#ba7cfdaf47aebcb062670fafc7ae662334b4b1356c560ad0dff4bffc4eaec6f5":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ba7cfdaf47aebcb062670fafc7ae662334b4b1356c560ad0dff4bffc4eaec6f5","unstructured":"unresolved","targets":["method_result:list_renderers#/methods/list_renderers/returns"]},
"group#4d23f7b003bf249fccbc1711feca2fd253998078c807c5911dfcc760244ea948":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4d23f7b003bf249fccbc1711feca2fd253998078c807c5911dfcc760244ea948","unstructured":"unresolved","targets":["method_result:list_renderers#/methods/list_renderers/returns/$defs/RendererSurface"]},
"group#dbe89a0baf83aa1dbb94a65db332de302d13e26d2d888df17145a428e363f191":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dbe89a0baf83aa1dbb94a65db332de302d13e26d2d888df17145a428e363f191","unstructured":"yes","targets":["method_result:list_renderers#/methods/list_renderers/returns/$defs/RendererSurface/properties/exports/items"]},
"group#5cbb19c26aebc0cdbec15397a0bc7d33e45bbb9fd0312f5368bd0c47cdcf02aa":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5cbb19c26aebc0cdbec15397a0bc7d33e45bbb9fd0312f5368bd0c47cdcf02aa","unstructured":"yes","targets":["method_result:list_renderers#/methods/list_renderers/returns/properties/renderers"]},
"group#46fc49016989df98cc804bc0448c1cdc55be077b7d98a3fc5a7762f43b758239":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"46fc49016989df98cc804bc0448c1cdc55be077b7d98a3fc5a7762f43b758239","unstructured":"unresolved","targets":["method_result:list_renderers#/methods/list_renderers/returns/properties/renderers/items"]},
"group#97f530ba9d32a93e7adb8efc6e10d45ac79db6e6531778e562f7aa2c71c7ad15":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"97f530ba9d32a93e7adb8efc6e10d45ac79db6e6531778e562f7aa2c71c7ad15","unstructured":"no","targets":["method_input:list_tools#/methods/list_tools/args"]},
"group#9a6251c24b035b233cd20c6f6717edb4e75b9725f22cb16a9e4c39248ebb4fe2":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9a6251c24b035b233cd20c6f6717edb4e75b9725f22cb16a9e4c39248ebb4fe2","unstructured":"no","targets":["method_input:list_tools#/methods/list_tools/args/additionalProperties"]},
"group#c59434ae0cd83663c541f6af52fd0a76b3747053b15b48053ef01ea6f0fb9a76":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c59434ae0cd83663c541f6af52fd0a76b3747053b15b48053ef01ea6f0fb9a76","unstructured":"unresolved","targets":["method_result:list_tools#/methods/list_tools/returns"]},
"group#a32f5ba93e87e98c434a4e37a879191f6a75bddf89ac740f1bbaa1a15feb6000":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a32f5ba93e87e98c434a4e37a879191f6a75bddf89ac740f1bbaa1a15feb6000","unstructured":"unresolved","targets":["method_result:list_tools#/methods/list_tools/returns/$defs/MethodSurface"]},
"group#48060dd5bbcae56c4818178d2a802f4721f2caf3bb0781c7a744f7e82459320c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"48060dd5bbcae56c4818178d2a802f4721f2caf3bb0781c7a744f7e82459320c","unstructured":"yes","targets":["method_result:list_tools#/methods/list_tools/returns/properties/tools"]},
"group#af2aa50ceda0fe36a2a2c86e5588c01f624d8993a0be8167f4f044768e93b79b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"af2aa50ceda0fe36a2a2c86e5588c01f624d8993a0be8167f4f044768e93b79b","unstructured":"unresolved","targets":["method_result:list_tools#/methods/list_tools/returns/properties/tools/items"]},
"group#dc6b3be8261e4d32a4e4ffcb072c6c8934fa08685832278805cfcb5e333a47d1":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"dc6b3be8261e4d32a4e4ffcb072c6c8934fa08685832278805cfcb5e333a47d1","unstructured":"no","targets":["method_input:promote_candidate#/methods/promote_candidate/args"]},
"group#fbb98e20ecb76ee27d9d6e80b49ec4d0cb4adbc93eaa7c8a39c4a59c83155e11":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fbb98e20ecb76ee27d9d6e80b49ec4d0cb4adbc93eaa7c8a39c4a59c83155e11","unstructured":"no","targets":["method_input:promote_candidate#/methods/promote_candidate/args/additionalProperties"]},
"group#f0d2e036bca53e6d5dcfbee844153787ec77b54ac1da3a81376597c133851b51":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f0d2e036bca53e6d5dcfbee844153787ec77b54ac1da3a81376597c133851b51","unstructured":"yes","targets":["method_input:promote_candidate#/methods/promote_candidate/args/properties/candidate_id"]},
"group#63507707c9b708a4bc9e7fa8b4c23c8c8f21ca2dd143d50265c29a6564b44b01":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"63507707c9b708a4bc9e7fa8b4c23c8c8f21ca2dd143d50265c29a6564b44b01","unstructured":"unresolved","targets":["method_result:promote_candidate#/methods/promote_candidate/returns"]},
"group#588d6654760411fb88deae7c0c62ae21b898e8859b2c1ee75cf707c7c5302316":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"588d6654760411fb88deae7c0c62ae21b898e8859b2c1ee75cf707c7c5302316","unstructured":"no","targets":["method_result:promote_candidate#/methods/promote_candidate/returns/additionalProperties"]},
"group#ecec570708d724613076c23d5b2f5a19eb0be26b433026f59f96c09a78859d2b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ecec570708d724613076c23d5b2f5a19eb0be26b433026f59f96c09a78859d2b","unstructured":"yes","targets":["method_result:promote_candidate#/methods/promote_candidate/returns/properties/entry"]},
"group#44ce09ba5f128cc845c654d6c5647e67225341f62a8daf010dca8620e5e3e8f6":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"44ce09ba5f128cc845c654d6c5647e67225341f62a8daf010dca8620e5e3e8f6","unstructured":"unresolved","targets":["method_input:retire_catalog_entry#/methods/retire_catalog_entry/args"]},
"group#62ea810f0b2e6bbda97e3e8ec94d972e8481a8aa8866eac17fa04f9d9fcbca91":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"62ea810f0b2e6bbda97e3e8ec94d972e8481a8aa8866eac17fa04f9d9fcbca91","unstructured":"no","targets":["method_input:retire_catalog_entry#/methods/retire_catalog_entry/args/additionalProperties"]},
"group#5de327e50b256068937b16832af67b48093b3b11742bfc6e74e463857e3fc9ef":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5de327e50b256068937b16832af67b48093b3b11742bfc6e74e463857e3fc9ef","unstructured":"yes","targets":["method_input:retire_catalog_entry#/methods/retire_catalog_entry/args/properties/entry_id"]},
"group#701e3b30b6f604aba420e55679061d9c4644a35979ebc1de161f173e311c67cb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"701e3b30b6f604aba420e55679061d9c4644a35979ebc1de161f173e311c67cb","unstructured":"yes","targets":["method_input:retire_catalog_entry#/methods/retire_catalog_entry/args/properties/reason"]},
"group#21f49d6a427ceff405d10852031f78208fca3f11ff140f81cc9f68453d146da3":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"21f49d6a427ceff405d10852031f78208fca3f11ff140f81cc9f68453d146da3","unstructured":"unresolved","targets":["method_result:retire_catalog_entry#/methods/retire_catalog_entry/returns"]},
"group#8c7f84100ca51766c6305dc0c00f9bc94d5ee71351d1cc1d8457ebd7c92e4a3c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8c7f84100ca51766c6305dc0c00f9bc94d5ee71351d1cc1d8457ebd7c92e4a3c","unstructured":"no","targets":["method_result:retire_catalog_entry#/methods/retire_catalog_entry/returns/additionalProperties"]},
"group#e3b12a7204fae639b7bcc139dbba4561a5a40472a0b97a53d598d7f54bffe701":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e3b12a7204fae639b7bcc139dbba4561a5a40472a0b97a53d598d7f54bffe701","unstructured":"yes","targets":["method_result:retire_catalog_entry#/methods/retire_catalog_entry/returns/properties/entry"]},
"group#8c22d26f927f5016508bcee21980030b360ef063560739b47c006195931b51f9":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8c22d26f927f5016508bcee21980030b360ef063560739b47c006195931b51f9","unstructured":"unresolved","targets":["method_input:save_candidate#/methods/save_candidate/args"]},
"group#f10c69ef835a2954f141fb4915031320e005d2bddcb683f9524c9218e61bf272":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f10c69ef835a2954f141fb4915031320e005d2bddcb683f9524c9218e61bf272","unstructured":"no","targets":["method_input:save_candidate#/methods/save_candidate/args/additionalProperties"]},
"group#bfa4ecf97c9598ea4c78d541d934fc89337c2913f4c8207fba544934a59ff217":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bfa4ecf97c9598ea4c78d541d934fc89337c2913f4c8207fba544934a59ff217","unstructured":"yes","targets":["method_input:save_candidate#/methods/save_candidate/args/properties/compiled_output"]},
"group#5bb68d20447a279be43f325ac8eab149d7e97e5168e6f6ac4d6ed9d946e81a0a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"relationship","source_fingerprint":"5bb68d20447a279be43f325ac8eab149d7e97e5168e6f6ac4d6ed9d946e81a0a","unstructured":"yes","targets":["method_input:save_candidate#/methods/save_candidate/args/properties/cozo_relations"]},
"group#dd5b340c37b819fb94aa1ee72f47b9c1a23048a155203efbcec9f5428df240d4":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"relationship","source_fingerprint":"dd5b340c37b819fb94aa1ee72f47b9c1a23048a155203efbcec9f5428df240d4","unstructured":"yes","targets":["method_input:save_candidate#/methods/save_candidate/args/properties/cozo_relations/additionalProperties"]},
"group#6631c537242c9eab29dfd3d5715256c1d889d97fb6e2e9a575d2598a6180e08f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6631c537242c9eab29dfd3d5715256c1d889d97fb6e2e9a575d2598a6180e08f","unstructured":"yes","targets":["method_input:save_candidate#/methods/save_candidate/args/properties/cozo_relations/additionalProperties/items"]},
"group#9722330e4a289f31d157ac422b6287b362ed344ba97e1ad0a65b68e7d92a6f4e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"9722330e4a289f31d157ac422b6287b362ed344ba97e1ad0a65b68e7d92a6f4e","unstructured":"yes","targets":["method_input:save_candidate#/methods/save_candidate/args/properties/description"]},
"group#34c7bd0c7f265506758a317ac18164612adb9bee86703f494f6d797f7a3f58ef":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"34c7bd0c7f265506758a317ac18164612adb9bee86703f494f6d797f7a3f58ef","unstructured":"yes","targets":["method_input:save_candidate#/methods/save_candidate/args/properties/name"]},
"group#8589c1f608f9807e3f917e692e805fd0c24cb71587bfe20451f00ee56639cefc":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"8589c1f608f9807e3f917e692e805fd0c24cb71587bfe20451f00ee56639cefc","unstructured":"yes","targets":["method_input:save_candidate#/methods/save_candidate/args/properties/svelte_source"]},
"group#0af089aae79d9171bc3e6ef3d63aaa96e7ac2682aec8eaa5e97a758a544fb775":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0af089aae79d9171bc3e6ef3d63aaa96e7ac2682aec8eaa5e97a758a544fb775","unstructured":"unresolved","targets":["method_result:save_candidate#/methods/save_candidate/returns"]},
"group#1e1568a557500311dcfc53914cdd8d99f3cf0fecae13fe6d5318d89f8b728681":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1e1568a557500311dcfc53914cdd8d99f3cf0fecae13fe6d5318d89f8b728681","unstructured":"no","targets":["method_result:save_candidate#/methods/save_candidate/returns/additionalProperties"]},
"group#8a9931fa30a299b09ba03fd6e331308302670f86169626bb6d07a20a1ce3ebd2":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8a9931fa30a299b09ba03fd6e331308302670f86169626bb6d07a20a1ce3ebd2","unstructured":"yes","targets":["method_result:save_candidate#/methods/save_candidate/returns/properties/candidate"]},
"group#571255c40236cf48279e516484dee0f8a18196452e594c54aebc806ea7df28c3":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"571255c40236cf48279e516484dee0f8a18196452e594c54aebc806ea7df28c3","unstructured":"unresolved","targets":["method_input:set_config#/methods/set_config/args"]},
"group#402117c5798bd544b8b4d1c272880af40c2852dcb4a19e1d125510ad38af7ff7":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"402117c5798bd544b8b4d1c272880af40c2852dcb4a19e1d125510ad38af7ff7","unstructured":"no","targets":["method_input:set_config#/methods/set_config/args/additionalProperties"]},
"group#61b2b38772665612fd986c9a37f67232f710a57035ee87fb9063a20d91977094":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"61b2b38772665612fd986c9a37f67232f710a57035ee87fb9063a20d91977094","unstructured":"unresolved","targets":["method_input:set_config#/methods/set_config/args/properties/config"]},
"group#bb98f6ffd714f4838e56a332b8f9981752d107f59cd7f9a25eed94a5bd7f358a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bb98f6ffd714f4838e56a332b8f9981752d107f59cd7f9a25eed94a5bd7f358a","unstructured":"yes","targets":["method_result:set_config#/methods/set_config/returns"]},
"group#14b227523979b69d2cc7d1d717dc6b10dc082cececce1b141caf8c0ff7bf854f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"14b227523979b69d2cc7d1d717dc6b10dc082cececce1b141caf8c0ff7bf854f","unstructured":"no","targets":["method_result:set_config#/methods/set_config/returns/properties/changed"]},
"group#7c42354f0ca9bea2e60e79e1a8ee766896e10544b994aa2ba9ba1a7741ef8506":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"7c42354f0ca9bea2e60e79e1a8ee766896e10544b994aa2ba9ba1a7741ef8506","unstructured":"unresolved","targets":["method_result:set_config#/methods/set_config/returns/properties/config"]},
"group#e1558e018d036bbd3370bee515eb62c5cea1aeb7b4542450372204e850ba569c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e1558e018d036bbd3370bee515eb62c5cea1aeb7b4542450372204e850ba569c","unstructured":"no","targets":["method_result:set_config#/methods/set_config/returns/properties/revision"]},
"group#eca80161566829b3840014a18afc3b363b742486b7de4c31ca36bbf0e45491d4":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"eca80161566829b3840014a18afc3b363b742486b7de4c31ca36bbf0e45491d4","unstructured":"yes","targets":["method_input:validate_spec#/methods/validate_spec/args"]},
"group#7cbb34fba082854fa799640c8ee5a11b1aec42cfef1403786cefec00ffeee193":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7cbb34fba082854fa799640c8ee5a11b1aec42cfef1403786cefec00ffeee193","unstructured":"no","targets":["method_input:validate_spec#/methods/validate_spec/args/additionalProperties"]},
"group#5cbaf3c5bb72c9905be6d953889a861c196c4b51613799b8ebfa64f0008f4e37":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5cbaf3c5bb72c9905be6d953889a861c196c4b51613799b8ebfa64f0008f4e37","unstructured":"yes","targets":["method_input:validate_spec#/methods/validate_spec/args/properties/spec"]},
"group#d74ad8101e88eb2dd854f54ee5aea246c63a2033c54492500e5f06a84424c4e8":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d74ad8101e88eb2dd854f54ee5aea246c63a2033c54492500e5f06a84424c4e8","unstructured":"unresolved","targets":["method_result:validate_spec#/methods/validate_spec/returns"]},
"group#a40cbfbaa430beca94d619945412459ee97a91a4721a003a103b2f48fcf1159c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"a40cbfbaa430beca94d619945412459ee97a91a4721a003a103b2f48fcf1159c","unstructured":"no","targets":["method_result:validate_spec#/methods/validate_spec/returns/properties/checked_elements"]},
"group#104931310c1313c6cb25b588ad5daaa58b06629ad340a8bed44d8a1a2b5d21c8":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"104931310c1313c6cb25b588ad5daaa58b06629ad340a8bed44d8a1a2b5d21c8","unstructured":"yes","targets":["method_result:validate_spec#/methods/validate_spec/returns/properties/issues"]},
"group#c4b464ba567ffc019b72443fff83d572be3b988b9597da5f75a057cdcb668c9f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c4b464ba567ffc019b72443fff83d572be3b988b9597da5f75a057cdcb668c9f","unstructured":"yes","targets":["method_result:validate_spec#/methods/validate_spec/returns/properties/issues/items"]},
"group#84caf333e0d81ef415d400602bb004f0a4e54321f2b0e0dad4fed05c7e317e6f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"84caf333e0d81ef415d400602bb004f0a4e54321f2b0e0dad4fed05c7e317e6f","unstructured":"no","targets":["method_result:validate_spec#/methods/validate_spec/returns/properties/valid"]}
}"####,
    }
}
// End source-owned Jev field context.
