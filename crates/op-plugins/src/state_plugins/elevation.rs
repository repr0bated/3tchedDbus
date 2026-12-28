//! elevation — per-task root-password elevation for protected operations.
//!
//! Some operations change what every user gets: the Control Plane model and
//! the router's provider profiles, and the system-wide UI catalog. Each of
//! these is a *protected task*. Besides the caller's verified identity (the
//! stored SID1 session) and exact grant, a protected task needs a one-time
//! elevation ticket for that exact call: the caller enters the root
//! password through `authorize_task`, which binds the ticket to the
//! target plugin, method and canonical arguments. The ticket is consumed by
//! the call it names and expires shortly after; nothing stays unlocked.
//!
//! Host polkit must independently authorize the container. Direct grant
//! administration uses an administrative role and its own polkit action,
//! never a shared host password or a transferable elevation ticket.

use anyhow::{Result, ensure};
use async_trait::async_trait;
use op_state::{ApplyResult, Checkpoint, DiffMetadata, PluginCapabilities, StateDiff, StatePlugin};
use op_state_store::{PluginSchema, SideEffect};
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use simd_json::OwnedValue as Value;

use super::plugin_scaffold_helpers::method_decl_from_schemars_with_output;

pub const PLUGIN_ID: &str = "elevation";
const PLUGIN_VERSION: &str = "1.1.0";
pub const INSPECT_GRANTS: &str = "inspect_grants";
pub const CHANGE_GRANT: &str = "change_grant";
pub const GRANT_ACTION: &str = "org.opdbus.v1.grants.change";

pub fn private_approval_method(plugin: &str, method: &str) -> bool {
    plugin == PLUGIN_ID && matches!(method, "authorize_task" | INSPECT_GRANTS | CHANGE_GRANT)
}

#[derive(Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GrantChange {
    pub generation: String,
    pub catalog: String,
    pub target: String,
    pub capability: String,
    pub grant: bool,
}

#[derive(Serialize, schemars::JsonSchema)]
pub struct GrantSubject {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"720c69fba1f0b6563e3c6e4b3a9d966c1ce43e8b4313463cb457590effd1e63e","st":[72,720,3],"unstructured":"no","semantic_type_hint":"user_identifier"} */ pub id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b841b8a20a3922680d663c36bcfd0fccb0329dd1056043c61fe23260ecc3b99b","st":[73,650,3],"unstructured":"no","semantic_type_hint":"username"} */ pub alias: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"relationship","source_fingerprint":"bc2c7ed23a9e87a85667fbb19bc3b90fc781848c52064517e88ed1dfc01e7884","st":[3,800,3],"unstructured":"no","semantic_type_hint":"collection"} */ pub groups: Vec<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e3bd3f561ce64e3811a8df36216cc8ffacd6c9050b6aa7ece847abb67aacd467","st":[3,800,3],"unstructured":"no","semantic_type_hint":"collection"} */ pub direct: Vec<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d05f41cf438694c7e041a698754436f9f2194a28c41cd4177b71bb0553f21b34","st":[1,950,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ pub editable: bool,
}

#[derive(Serialize, schemars::JsonSchema)]
pub struct GrantCapability {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"31654f67e6ed1b4420dfaa2a6ef5378e1b0618737bd97431b22dab4bfba09f0f","st":[24,750,3],"unstructured":"no","semantic_type_hint":"generic_identifier"} */ pub id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"78ab0deded51cc2f34d953d122cecf2badd71782dbec5c2f02455bc7d2c4d700","st":[57,700,3],"unstructured":"no","semantic_type_hint":"resource_identifier"} */ pub plugin: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"ac2b0925415ea2ff68d53d1c7b228e71d3b797061c0bff7ad940004abf3361d3","st":[14,960,1],"unstructured":"yes","semantic_type_hint":"description"} */ pub description: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"125cdbdf47258154c1d827142377191df6ed3c937fb0fd8be4114242ccbe2599","st":[14,800,3],"unstructured":"yes","semantic_type_hint":"description"} */ pub purpose: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6b11402275fe27e042e2740fd63a1fca859cd878014c20709176409738a28061","st":[1,950,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ pub subsidiary: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"74d4b71d174d9c3f4a4ccdc0997f79c96ce91addcac1ecc8b109d97f0d4b54b6","st":[1,950,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ pub delegable: bool,
}

#[derive(Serialize, schemars::JsonSchema)]
pub struct GrantView {
    pub generation: String,
    pub catalog: String,
    pub subjects: Vec<GrantSubject>,
    pub capabilities: Vec<GrantCapability>,
}

#[derive(Serialize, schemars::JsonSchema)]
pub struct GrantResult {
    pub generation: String,
    pub direct: bool,
}
pub const AUTHORIZE_CAPABILITY: &str = "elevation.authorize";
pub const READ_CAPABILITY: &str = "elevation.read";
/// Seconds an unused ticket stays valid.
pub const TICKET_TTL_SECONDS: i64 = 60;
pub const MAX_PASSWORD_BYTES: usize = 1024;

pub const CONTROL_PLANE_CONFIGURE: &str = "org.opdbus.v1.control-plane.configure";
pub const ROUTER_PROVIDERS_CONFIGURE: &str = "org.opdbus.v1.router.providers.configure";
pub const ROUTER_CONFIG_MIGRATE: &str = "org.opdbus.v1.router.config.migrate";
pub const CATALOG_PROMOTE: &str = "org.opdbus.v1.catalog.promote";
pub const CATALOG_RETIRE: &str = "org.opdbus.v1.catalog.retire";

/// One protected task class.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(extend("x-oscal-subid" = "sch.service.elevation.protected-action.schema@v1"))]
pub struct ProtectedAction {
    /* x-3tched-field-context: {"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_127","chunk_sha256":"da3e8e850c11045a6e1e81e67d064f9e4b0a5d7b7f70a6f09434c0d93107af3c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"action","source_fingerprint":"f2b295d4adbe427f12939df2fad121fe6cdd3f56f48d9937126630902ce037de","st":[47,750,3],"unstructured":"no","semantic_type_hint":"permission_role"} */ /// polkit-style action id.
    pub action_id: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_127","chunk_sha256":"da3e8e850c11045a6e1e81e67d064f9e4b0a5d7b7f70a6f09434c0d93107af3c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"action","source_fingerprint":"a3098ab6f648563d4e9df9ff098b29280b23d344b35ad403a4aff654fa7822c0","st":[57,700,3],"unstructured":"no","semantic_type_hint":"resource_identifier"} */ pub plugin: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_127","chunk_sha256":"da3e8e850c11045a6e1e81e67d064f9e4b0a5d7b7f70a6f09434c0d93107af3c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"action","source_fingerprint":"ca6553389c6658959cb5e182046d29849f428cb2ecaa8807f14c1c5ac34e3c22","st":[3,800,3],"unstructured":"no","semantic_type_hint":"collection"} */ pub methods: Vec<String>,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_127","chunk_sha256":"da3e8e850c11045a6e1e81e67d064f9e4b0a5d7b7f70a6f09434c0d93107af3c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"content","source_fingerprint":"53c34953e63f5d64906cc089ef3c0a474933a4e220656cf9c36b0b0acdaf2293","st":[14,960,1],"unstructured":"yes","semantic_type_hint":"description"} */ pub description: String,
}

pub fn protected_actions() -> Vec<ProtectedAction> {
    let router = |action: &str, methods: &[&str], description: &str| ProtectedAction {
        action_id: action.into(),
        plugin: "threetched".into(),
        methods: methods.iter().map(|m| m.to_string()).collect(),
        description: description.into(),
    };
    vec![
        router(
            CONTROL_PLANE_CONFIGURE,
            &["config_set", "config_patch", "PatchConfig", "config_init"],
            "Change the Control Plane agent's configuration, including its model.",
        ),
        router(
            ROUTER_PROVIDERS_CONFIGURE,
            &["config_set", "config_patch", "PatchConfig", "config_init"],
            "Change the router's provider profiles, their models and endpoints.",
        ),
        router(
            ROUTER_CONFIG_MIGRATE,
            &["config_migrate"],
            "Migrate the router configuration.",
        ),
        ProtectedAction {
            action_id: CATALOG_PROMOTE.into(),
            plugin: "json_render".into(),
            methods: vec!["promote_candidate".into()],
            description: "Promote a gallery candidate into the system-wide UI catalog.".into(),
        },
        ProtectedAction {
            action_id: CATALOG_RETIRE.into(),
            plugin: "json_render".into(),
            methods: vec!["retire_catalog_entry".into()],
            description: "Retire an entry from the system-wide UI catalog.".into(),
        },
    ]
}

/// Which protected configuration area a dotted config path or a JSON Pointer
/// reaches. A path that names a parent of a protected area (the root,
/// `agents`, `providers`) reaches it too.
fn config_area(path: &str, pointer: bool) -> Option<&'static str> {
    let segments: Vec<&str> = if pointer {
        path.strip_prefix('/')
            .unwrap_or(path)
            .split('/')
            .filter(|segment| !segment.is_empty())
            .collect()
    } else {
        path.split('.')
            .filter(|segment| !segment.is_empty())
            .collect()
    };
    match segments.as_slice() {
        [] => Some(CONTROL_PLANE_CONFIGURE),
        ["agents"] | ["agents", "control_plane", ..] => Some(CONTROL_PLANE_CONFIGURE),
        ["providers"] | ["providers", "models", ..] => Some(ROUTER_PROVIDERS_CONFIGURE),
        _ => None,
    }
}

/// The protected action a call performs, if any. `args` are the call's
/// admitted arguments; a malformed shape is treated as protected so it cannot
/// slip past the check.
pub fn protected_action(plugin: &str, method: &str, args: &JsonValue) -> Option<&'static str> {
    match (plugin, method) {
        ("json_render", "promote_candidate") => Some(CATALOG_PROMOTE),
        ("json_render", "retire_catalog_entry") => Some(CATALOG_RETIRE),
        _ => None,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AuthorizeTaskInput {
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_234957b91528e9e80d561836_structured-v3_3","chunk_sha256":"dc6846c0ae591127a15997888a555b768a40924b189e904e906857f161a6840a","source_sha256":"dee0eb55c0ebab7d00dd39a38557ae335f1f2e3745497f5cf3b6a9d46227f7e4","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/ra/ra-2.md","version_id":"ver_234957b91528e9e80d561836"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"action","source_fingerprint":"e18fba3baea735b6f1787c6a95222b6922aa2c8c206b0790a8d86c5c805e2dc2","st":[57,700,3],"unstructured":"no","semantic_type_hint":"resource_identifier"} */ /// The protected call this ticket is for: its plugin, method and the
    /// exact arguments it will be sent with.
    pub plugin: String,
    pub method: String,
    pub args: JsonValue,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_13420","chunk_sha256":"ad2c6b5a9077509dec141cbd8b183201698ff1e3db6f0e2995e132f48559afa4","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"yes","semantic_role":"credential","source_fingerprint":"f07b0f1cc57cef83355759e9dbecef393bfa411613932e9e10c03602d6eec9da","st":[44,960,1],"unstructured":"no","semantic_type_hint":"password"} */ /// The root password. Checked once and discarded; no user map is used.
    #[schemars(extend("x-secret" = true))]
    pub password: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AuthorizeTaskOutput {
    pub action_id: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_127","chunk_sha256":"da3e8e850c11045a6e1e81e67d064f9e4b0a5d7b7f70a6f09434c0d93107af3c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"9f45ac2215a30ccc48035fe459419235123604b51bbf52f9a9990914f856c2fb","st":[68,950,3],"unstructured":"no","semantic_type_hint":"timestamp"} */ /// RFC 3339 time after which the unused ticket is void.
    pub expires_at: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListProtectedActionsInput {}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListProtectedActionsOutput {
    pub actions: Vec<ProtectedAction>,
    pub ticket_ttl_seconds: i64,
}

pub fn validate_authorize_input(input: &AuthorizeTaskInput) -> Result<&'static str> {
    ensure!(
        !input.password.is_empty() && input.password.len() <= MAX_PASSWORD_BYTES,
        "password must be 1 to {MAX_PASSWORD_BYTES} bytes"
    );
    ensure!(input.args.is_object(), "task arguments must be an object");
    protected_action(&input.plugin, &input.method, &input.args).ok_or_else(|| {
        anyhow::anyhow!(
            "{}.{} with these arguments is not a protected task",
            input.plugin,
            input.method
        )
    })
}

/// The protected-task policy, sealed in this plugin's blob.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.service.plugin.elevation.schema@v1"))]
#[schemars(extend("x-oscal-category" = "service"))]
pub struct ElevationState {
    #[schemars(extend("x-oscal-subid" = "obs.service.elevation.protected-actions@v1"))]
    pub protected_actions: Vec<ProtectedAction>,
    #[schemars(extend("x-oscal-subid" = "obs.service.elevation.ticket-ttl@v1"))]
    pub ticket_ttl_seconds: i64,
}

impl Default for ElevationState {
    fn default() -> Self {
        Self {
            protected_actions: protected_actions(),
            ticket_ttl_seconds: TICKET_TTL_SECONDS,
        }
    }
}

pub fn elevation_schema() -> PluginSchema {
    let root = serde_json::to_value(schemars::schema_for!(ElevationState))
        .expect("schemars schema serializes to JSON");
    let mut schema = super::schemars_adapter::plugin_schema_from_json(
        PLUGIN_ID,
        PLUGIN_VERSION,
        "Protected task approvals and direct capability grant administration",
        &root,
    );
    schema.category = "service".to_string();
    schema.display_name = Some("Task Elevation".to_string());
    let state = simd_json::serde::to_owned_value(&ElevationState::default())
        .expect("ElevationState default serializes");
    super::schemars_adapter::apply_state_defaults(&mut schema, &state);
    schema.methods.insert(
        INSPECT_GRANTS.into(),
        method_decl_from_schemars_with_output::<ListProtectedActionsInput, GrantView>(
            INSPECT_GRANTS, SideEffect::Read, true, READ_CAPABILITY,
            "obs.service.elevation.grants.inspect@v1",
        ),
    );
    schema.methods.insert(
        CHANGE_GRANT.into(),
        method_decl_from_schemars_with_output::<GrantChange, GrantResult>(
            CHANGE_GRANT, SideEffect::Mutation, false, AUTHORIZE_CAPABILITY,
            "mut.service.elevation.grant.change@v1",
        ),
    );
    schema.methods.insert(
        "authorize_task".to_string(),
        method_decl_from_schemars_with_output::<AuthorizeTaskInput, AuthorizeTaskOutput>(
            "authorize_task",
            SideEffect::Mutation,
            false,
            AUTHORIZE_CAPABILITY,
            "mut.service.elevation.task.authorize@v1",
        ),
    );
    schema.methods.insert(
        "list_protected_actions".to_string(),
        method_decl_from_schemars_with_output::<
            ListProtectedActionsInput,
            ListProtectedActionsOutput,
        >(
            "list_protected_actions",
            SideEffect::Read,
            true,
            READ_CAPABILITY,
            "obs.service.elevation.actions.list@v1",
        ),
    );
    schema.capabilities.insert(
        AUTHORIZE_CAPABILITY.to_string(),
        op_state_store::CapabilityDecl {
            id: AUTHORIZE_CAPABILITY.to_string(),
            description:
                "Authorize a protected task with PAM and polkit or change direct grants as a policy-approved administrator."
                    .to_string(),
        },
    );
    schema.capabilities.insert(
        READ_CAPABILITY.to_string(),
        op_state_store::CapabilityDecl {
            id: READ_CAPABILITY.to_string(),
            description: "List protected actions or inspect grants as an administrator.".to_string(),
        },
    );
    schema
}

pub struct ElevationPlugin;

impl ElevationPlugin {
    pub fn new() -> Self {
        Self
    }
}

impl Default for ElevationPlugin {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl StatePlugin for ElevationPlugin {
    fn name(&self) -> &str {
        PLUGIN_ID
    }

    fn version(&self) -> &str {
        PLUGIN_VERSION
    }

    fn schema(&self) -> Option<PluginSchema> {
        let mut schema = elevation_schema();
        super::common::oscal::ensure_category_metadata_fields(&mut schema);
        Some(schema.subsidiary(|capability| matches!(capability, "elevation.read")))
    }

    async fn calculate_diff(&self, _current: &Value, _desired: &Value) -> Result<StateDiff> {
        Ok(StateDiff {
            plugin: PLUGIN_ID.to_string(),
            actions: vec![],
            metadata: DiffMetadata {
                timestamp: chrono::Utc::now().timestamp(),
                current_hash: "schema".to_string(),
                desired_hash: "schema".to_string(),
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
            plugin: PLUGIN_ID.to_string(),
            timestamp: chrono::Utc::now().timestamp(),
            state_snapshot: simd_json::serde::to_owned_value(ElevationState::default())?,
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

inventory::submit! {
    crate::default_registry::PluginReg::new(PLUGIN_ID, |_ctx| std::sync::Arc::new(ElevationPlugin::new()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use op_blob::subid::validate_subid;
    use serde_json::json;

    #[test]
    fn control_plane_and_provider_changes_are_protected() {
        let set = |path: &str| {
            protected_action(
                "threetched",
                "config_set",
                &json!({"path": path, "value": "x"}),
            )
        };
        assert_eq!(
            set("agents.control_plane.model_provider"),
            Some(CONTROL_PLANE_CONFIGURE)
        );
        assert_eq!(set("agents"), Some(CONTROL_PLANE_CONFIGURE));
        assert_eq!(set(""), Some(CONTROL_PLANE_CONFIGURE));
        assert_eq!(
            set("providers.models.opencode.go_control_plane.model"),
            Some(ROUTER_PROVIDERS_CONFIGURE)
        );
        assert_eq!(set("providers"), Some(ROUTER_PROVIDERS_CONFIGURE));
        assert_eq!(set("agents.dashboard.model_provider"), None);
        assert_eq!(set("gateway.request_timeout_secs"), None);
        assert_eq!(
            protected_action("threetched", "config_set", &json!({"value": 1})),
            Some(CONTROL_PLANE_CONFIGURE),
            "a malformed call is treated as protected"
        );
    }

    #[test]
    fn patches_are_protected_when_any_operation_reaches_an_area() {
        let patch = |ops: JsonValue| {
            protected_action("threetched", "PatchConfig", &json!({"operations": ops}))
        };
        assert_eq!(
            patch(
                json!([{"op": "replace", "path": "/agents/dashboard/model_provider", "value": "x"}])
            ),
            None
        );
        assert_eq!(
            patch(json!([
                {"op": "replace", "path": "/agents/dashboard/model_provider", "value": "x"},
                {"op": "replace", "path": "/providers/models/opencode/go_x/model", "value": "y"}
            ])),
            Some(ROUTER_PROVIDERS_CONFIGURE)
        );
        assert_eq!(
            patch(json!([{"op": "add", "path": "/agents", "value": {}}])),
            Some(CONTROL_PLANE_CONFIGURE)
        );
        assert_eq!(
            protected_action(
                "threetched",
                "config_patch",
                &json!({"operations": [{"op": "remove", "path": "/agents/control_plane"}]})
            ),
            Some(CONTROL_PLANE_CONFIGURE)
        );
        assert_eq!(
            protected_action("threetched", "config_init", &json!({})),
            Some(CONTROL_PLANE_CONFIGURE)
        );
        assert_eq!(
            protected_action("threetched", "config_init", &json!({"section": "gateway"})),
            None
        );
        assert_eq!(
            protected_action("threetched", "config_migrate", &json!({})),
            Some(ROUTER_CONFIG_MIGRATE)
        );
        assert_eq!(
            protected_action("threetched", "SetSelection", &json!({})),
            None
        );
    }

    #[test]
    fn catalog_changes_are_protected_and_reads_are_not() {
        assert_eq!(
            protected_action("json_render", "promote_candidate", &json!({})),
            Some(CATALOG_PROMOTE)
        );
        assert_eq!(
            protected_action("json_render", "retire_catalog_entry", &json!({})),
            Some(CATALOG_RETIRE)
        );
        assert_eq!(
            protected_action("json_render", "save_candidate", &json!({})),
            None
        );
        assert_eq!(
            protected_action("json_render", "list_catalog", &json!({})),
            None
        );
    }

    #[test]
    fn authorize_input_names_a_protected_task_and_a_password() {
        let input = AuthorizeTaskInput {
            plugin: "threetched".into(),
            method: "config_set".into(),
            args: json!({"path": "agents.control_plane.model_provider", "value": "opencode.go_x"}),
            password: "secret".into(),
        };
        assert_eq!(
            validate_authorize_input(&input).unwrap(),
            CONTROL_PLANE_CONFIGURE
        );
        let mut empty = input.clone();
        empty.password.clear();
        assert!(validate_authorize_input(&empty).is_err());
        let mut unprotected = input.clone();
        unprotected.args = json!({"path": "gateway.port", "value": 1});
        assert!(validate_authorize_input(&unprotected).is_err());
    }

    #[test]
    fn schema_declares_methods_grants_and_policy() {
        let schema = elevation_schema();
        assert_eq!(
            schema.methods["authorize_task"]
                .required_capability
                .as_deref(),
            Some(AUTHORIZE_CAPABILITY)
        );
        assert_eq!(
            schema.methods["list_protected_actions"]
                .required_capability
                .as_deref(),
            Some(READ_CAPABILITY)
        );
        assert_eq!(schema.methods[INSPECT_GRANTS].required_capability.as_deref(), Some(READ_CAPABILITY));
        assert_eq!(schema.methods[CHANGE_GRANT].required_capability.as_deref(), Some(AUTHORIZE_CAPABILITY));
        assert_eq!(schema.methods[CHANGE_GRANT].side_effect, SideEffect::Mutation);
        assert!(schema.fields.contains_key("protected_actions"));
        let actions = protected_actions();
        for action in &actions {
            assert!(action.action_id.starts_with("org.opdbus.v1."));
        }
    }

    #[test]
    fn all_subids_are_valid() {
        let raw = serde_json::to_value(schemars::schema_for!(ElevationState)).unwrap();
        let mut stack = vec![&raw];
        while let Some(node) = stack.pop() {
            if let Some(subid) = node.get("x-oscal-subid").and_then(|v| v.as_str()) {
                validate_subid(subid).unwrap();
            }
            if let Some(object) = node.as_object() {
                stack.extend(object.values());
            }
        }
        for method in elevation_schema().methods.values() {
            validate_subid(&method.subid).unwrap();
        }
    }
}

// Source-owned Jev field context. Candidate classifications require review.
inventory::submit! {
    op_blob::field_context::PluginFieldContexts {
        plugin_id: "elevation",
        contract_sha256: "6b24b29c2596c30b2f154a8d319bca0a4d72c80514865f33b2d0395fc9c6339a",
        annotations_json: r####"{
"group#720c69fba1f0b6563e3c6e4b3a9d966c1ce43e8b4313463cb457590effd1e63e":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"720c69fba1f0b6563e3c6e4b3a9d966c1ce43e8b4313463cb457590effd1e63e","st":[72,720,3],"unstructured":"no","targets":["method_result:inspect_grants#/methods/inspect_grants/returns/$defs/GrantSubject/properties/id"]},
"group#b841b8a20a3922680d663c36bcfd0fccb0329dd1056043c61fe23260ecc3b99b":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b841b8a20a3922680d663c36bcfd0fccb0329dd1056043c61fe23260ecc3b99b","st":[73,650,3],"unstructured":"no","targets":["method_result:inspect_grants#/methods/inspect_grants/returns/$defs/GrantSubject/properties/alias"]},
"group#bc2c7ed23a9e87a85667fbb19bc3b90fc781848c52064517e88ed1dfc01e7884":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"relationship","source_fingerprint":"bc2c7ed23a9e87a85667fbb19bc3b90fc781848c52064517e88ed1dfc01e7884","st":[3,800,3],"unstructured":"no","targets":["method_result:inspect_grants#/methods/inspect_grants/returns/$defs/GrantSubject/properties/groups"]},
"group#e3bd3f561ce64e3811a8df36216cc8ffacd6c9050b6aa7ece847abb67aacd467":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e3bd3f561ce64e3811a8df36216cc8ffacd6c9050b6aa7ece847abb67aacd467","st":[3,800,3],"unstructured":"no","targets":["method_result:inspect_grants#/methods/inspect_grants/returns/$defs/GrantSubject/properties/direct"]},
"group#d05f41cf438694c7e041a698754436f9f2194a28c41cd4177b71bb0553f21b34":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d05f41cf438694c7e041a698754436f9f2194a28c41cd4177b71bb0553f21b34","st":[1,950,3],"unstructured":"no","targets":["method_result:inspect_grants#/methods/inspect_grants/returns/$defs/GrantSubject/properties/editable"]},
"group#31654f67e6ed1b4420dfaa2a6ef5378e1b0618737bd97431b22dab4bfba09f0f":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"31654f67e6ed1b4420dfaa2a6ef5378e1b0618737bd97431b22dab4bfba09f0f","st":[24,750,3],"unstructured":"no","targets":["method_result:inspect_grants#/methods/inspect_grants/returns/$defs/GrantCapability/properties/id"]},
"group#78ab0deded51cc2f34d953d122cecf2badd71782dbec5c2f02455bc7d2c4d700":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"78ab0deded51cc2f34d953d122cecf2badd71782dbec5c2f02455bc7d2c4d700","st":[57,700,3],"unstructured":"no","targets":["method_result:inspect_grants#/methods/inspect_grants/returns/$defs/GrantCapability/properties/plugin"]},
"group#ac2b0925415ea2ff68d53d1c7b228e71d3b797061c0bff7ad940004abf3361d3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"ac2b0925415ea2ff68d53d1c7b228e71d3b797061c0bff7ad940004abf3361d3","st":[14,960,1],"unstructured":"yes","targets":["method_result:inspect_grants#/methods/inspect_grants/returns/$defs/GrantCapability/properties/description"]},
"group#125cdbdf47258154c1d827142377191df6ed3c937fb0fd8be4114242ccbe2599":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"125cdbdf47258154c1d827142377191df6ed3c937fb0fd8be4114242ccbe2599","st":[14,800,3],"unstructured":"yes","targets":["method_result:inspect_grants#/methods/inspect_grants/returns/$defs/GrantCapability/properties/purpose"]},
"group#6b11402275fe27e042e2740fd63a1fca859cd878014c20709176409738a28061":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6b11402275fe27e042e2740fd63a1fca859cd878014c20709176409738a28061","st":[1,950,3],"unstructured":"no","targets":["method_result:inspect_grants#/methods/inspect_grants/returns/$defs/GrantCapability/properties/subsidiary"]},
"group#74d4b71d174d9c3f4a4ccdc0997f79c96ce91addcac1ecc8b109d97f0d4b54b6":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"74d4b71d174d9c3f4a4ccdc0997f79c96ce91addcac1ecc8b109d97f0d4b54b6","st":[1,950,3],"unstructured":"no","targets":["method_result:inspect_grants#/methods/inspect_grants/returns/$defs/GrantCapability/properties/delegable"]},
"group#f2b295d4adbe427f12939df2fad121fe6cdd3f56f48d9937126630902ce037de":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_127","chunk_sha256":"da3e8e850c11045a6e1e81e67d064f9e4b0a5d7b7f70a6f09434c0d93107af3c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"action","source_fingerprint":"f2b295d4adbe427f12939df2fad121fe6cdd3f56f48d9937126630902ce037de","st":[47,750,3],"unstructured":"no","targets":["method_result:list_protected_actions#/methods/list_protected_actions/returns/$defs/ProtectedAction/properties/action_id","state#/fields/protected_actions/field_type/array/object/action_id"]},
"group#a3098ab6f648563d4e9df9ff098b29280b23d344b35ad403a4aff654fa7822c0":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_127","chunk_sha256":"da3e8e850c11045a6e1e81e67d064f9e4b0a5d7b7f70a6f09434c0d93107af3c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"action","source_fingerprint":"a3098ab6f648563d4e9df9ff098b29280b23d344b35ad403a4aff654fa7822c0","st":[57,700,3],"unstructured":"no","targets":["method_result:list_protected_actions#/methods/list_protected_actions/returns/$defs/ProtectedAction/properties/plugin"]},
"group#ca6553389c6658959cb5e182046d29849f428cb2ecaa8807f14c1c5ac34e3c22":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_127","chunk_sha256":"da3e8e850c11045a6e1e81e67d064f9e4b0a5d7b7f70a6f09434c0d93107af3c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"action","source_fingerprint":"ca6553389c6658959cb5e182046d29849f428cb2ecaa8807f14c1c5ac34e3c22","st":[3,800,3],"unstructured":"no","targets":["method_result:list_protected_actions#/methods/list_protected_actions/returns/$defs/ProtectedAction/properties/methods"]},
"group#53c34953e63f5d64906cc089ef3c0a474933a4e220656cf9c36b0b0acdaf2293":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_127","chunk_sha256":"da3e8e850c11045a6e1e81e67d064f9e4b0a5d7b7f70a6f09434c0d93107af3c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"content","source_fingerprint":"53c34953e63f5d64906cc089ef3c0a474933a4e220656cf9c36b0b0acdaf2293","st":[14,960,1],"unstructured":"yes","targets":["method_result:list_protected_actions#/methods/list_protected_actions/returns/$defs/ProtectedAction/properties/description"]},
"group#e18fba3baea735b6f1787c6a95222b6922aa2c8c206b0790a8d86c5c805e2dc2":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_234957b91528e9e80d561836_structured-v3_3","chunk_sha256":"dc6846c0ae591127a15997888a555b768a40924b189e904e906857f161a6840a","source_sha256":"dee0eb55c0ebab7d00dd39a38557ae335f1f2e3745497f5cf3b6a9d46227f7e4","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/ra/ra-2.md","version_id":"ver_234957b91528e9e80d561836"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"action","source_fingerprint":"e18fba3baea735b6f1787c6a95222b6922aa2c8c206b0790a8d86c5c805e2dc2","st":[57,700,3],"unstructured":"no","targets":["method_input:authorize_task#/methods/authorize_task/args/properties/plugin"]},
"group#f07b0f1cc57cef83355759e9dbecef393bfa411613932e9e10c03602d6eec9da":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_13420","chunk_sha256":"ad2c6b5a9077509dec141cbd8b183201698ff1e3db6f0e2995e132f48559afa4","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"yes","semantic_role":"credential","source_fingerprint":"f07b0f1cc57cef83355759e9dbecef393bfa411613932e9e10c03602d6eec9da","st":[44,960,1],"unstructured":"no","targets":["method_input:authorize_task#/methods/authorize_task/args/properties/password"]},
"group#9f45ac2215a30ccc48035fe459419235123604b51bbf52f9a9990914f856c2fb":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_127","chunk_sha256":"da3e8e850c11045a6e1e81e67d064f9e4b0a5d7b7f70a6f09434c0d93107af3c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"9f45ac2215a30ccc48035fe459419235123604b51bbf52f9a9990914f856c2fb","st":[68,950,3],"unstructured":"no","targets":["method_result:authorize_task#/methods/authorize_task/returns/properties/expires_at"]},
"group#a0bce5399a9031fce9d20a01b7cebae40e0658df7504793a0382234a3b329930":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"a0bce5399a9031fce9d20a01b7cebae40e0658df7504793a0382234a3b329930","st":[3,900,3],"unstructured":"unresolved","targets":["state#/fields/protected_actions"]},
"group#22e23ac495a3c062abac79ca04828ed9886a1cb0c3cf50c0344d6bcc5ee53cc0":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_127","chunk_sha256":"da3e8e850c11045a6e1e81e67d064f9e4b0a5d7b7f70a6f09434c0d93107af3c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"22e23ac495a3c062abac79ca04828ed9886a1cb0c3cf50c0344d6bcc5ee53cc0","st":[65,800,3],"unstructured":"no","targets":["state#/fields/protected_actions/field_type/array"]},
"group#ad50def155a26ae803846361c94f2af2d783e950bf8a378dbf5978d6dffc2e8d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"ad50def155a26ae803846361c94f2af2d783e950bf8a378dbf5978d6dffc2e8d","st":[14,960,1],"unstructured":"yes","targets":["state#/fields/protected_actions/field_type/array/object/description"]},
"group#e2d7b3a1c57701595ced6b627cdc1d8e01182dbb3be4268379bc3501bc974d81":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e2d7b3a1c57701595ced6b627cdc1d8e01182dbb3be4268379bc3501bc974d81","st":[3,900,3],"unstructured":"unresolved","targets":["state#/fields/protected_actions/field_type/array/object/methods"]},
"group#b5ee3296ed0205f4a9a4d868f266c2f61175a70f967ba93b60db6f17fb035452":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b5ee3296ed0205f4a9a4d868f266c2f61175a70f967ba93b60db6f17fb035452","st":[66,600,3],"unstructured":"unresolved","targets":["state#/fields/protected_actions/field_type/array/object/methods/field_type/array"]},
"group#74308c49fc9ba59c06757acc5a538a7b1e78ef5fad64b9bc584b32ffbf0dc21a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"74308c49fc9ba59c06757acc5a538a7b1e78ef5fad64b9bc584b32ffbf0dc21a","st":[66,550,3],"unstructured":"unresolved","targets":["state#/fields/protected_actions/field_type/array/object/plugin"]},
"group#48a950d85d03524e13244879e97f2efad3547774ef581b39bde16bdd9bb9d721":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"48a950d85d03524e13244879e97f2efad3547774ef581b39bde16bdd9bb9d721","st":[17,900,3],"unstructured":"no","targets":["state#/fields/ticket_ttl_seconds"]},
"group#9edb50fe12117dcd587c3d197fabf6c9afd3a9698508461b9206eb70e4f4dc93":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9edb50fe12117dcd587c3d197fabf6c9afd3a9698508461b9206eb70e4f4dc93","st":[65,1000,2],"unstructured":"yes","targets":["method_input:authorize_task#/methods/authorize_task/args"]},
"group#27ffcb90bd2bbe87ad401f4422cacb311ed6c85dae43672864486f5fb926681d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"27ffcb90bd2bbe87ad401f4422cacb311ed6c85dae43672864486f5fb926681d","st":[58,1000,2],"unstructured":"no","targets":["method_input:authorize_task#/methods/authorize_task/args/additionalProperties"]},
"group#64c904aec1f3f3c4a5ab22a6acdf2a3742fa78193f462ac6c6f973a127bf4344":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"64c904aec1f3f3c4a5ab22a6acdf2a3742fa78193f462ac6c6f973a127bf4344","st":[6,750,3],"unstructured":"yes","targets":["method_input:authorize_task#/methods/authorize_task/args/properties/args"]},
"group#83f3acec41707e57b8aa521a02481fd2b60eceec25e85f92b9fcbc44eda469e3":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"83f3acec41707e57b8aa521a02481fd2b60eceec25e85f92b9fcbc44eda469e3","st":[4,600,3],"unstructured":"no","targets":["method_input:authorize_task#/methods/authorize_task/args/properties/method"]},
"group#7b5c377aafaf60719b07c8b415084aa5d349a6538b8d3f4708c9c7f4c0977b0c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7b5c377aafaf60719b07c8b415084aa5d349a6538b8d3f4708c9c7f4c0977b0c","st":[65,1000,2],"unstructured":"no","targets":["method_result:authorize_task#/methods/authorize_task/returns"]},
"group#745ce387b25eb0b0c75352c3bb8ae3018c0dcb4049538a47eb0b5ebc9c955b3b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"745ce387b25eb0b0c75352c3bb8ae3018c0dcb4049538a47eb0b5ebc9c955b3b","st":[58,1000,2],"unstructured":"no","targets":["method_result:authorize_task#/methods/authorize_task/returns/additionalProperties"]},
"group#ae9d5d8ffee3042b63fd321fa68a907d068421fb8c31144cfa4b2549b4c7ef04":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"ae9d5d8ffee3042b63fd321fa68a907d068421fb8c31144cfa4b2549b4c7ef04","st":[24,750,3],"unstructured":"no","targets":["method_result:authorize_task#/methods/authorize_task/returns/properties/action_id"]},
"group#dc5244ee98b50a37c3187e8ae7643ef0aea41eb87d7504404ef9b31404e0adc3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"dc5244ee98b50a37c3187e8ae7643ef0aea41eb87d7504404ef9b31404e0adc3","st":[65,1000,2],"unstructured":"no","targets":["method_input:change_grant#/methods/change_grant/args"]},
"group#6d0aab0c9801f857a96a0237371fa9ae304b1bf3f47ce8b377857fb9e87208a8":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6d0aab0c9801f857a96a0237371fa9ae304b1bf3f47ce8b377857fb9e87208a8","st":[58,1000,2],"unstructured":"no","targets":["method_input:change_grant#/methods/change_grant/args/additionalProperties"]},
"group#4ffc7b76ef9c24c1d8987342d912e80ad1829e80befc219d5b0dcd819028480c":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4ffc7b76ef9c24c1d8987342d912e80ad1829e80befc219d5b0dcd819028480c","st":[47,900,3],"unstructured":"no","targets":["method_input:change_grant#/methods/change_grant/args/properties/capability"]},
"group#e1a805fcb09befbfc7a2adf5bf62718ddd9d47457655aa490b8ea8721284d715":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e1a805fcb09befbfc7a2adf5bf62718ddd9d47457655aa490b8ea8721284d715","st":[66,550,3],"unstructured":"no","targets":["method_input:change_grant#/methods/change_grant/args/properties/catalog"]},
"group#07900607cb70baa6c2dbf240f40a42f15014dd7e9a9eb1cbfee21aefcbe37782":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"07900607cb70baa6c2dbf240f40a42f15014dd7e9a9eb1cbfee21aefcbe37782","st":[76,700,3],"unstructured":"unresolved","targets":["method_input:change_grant#/methods/change_grant/args/properties/generation"]},
"group#96fa9d2252ec0743458e3a4ddc37aa63ef8dc6fb44303caff53ebb1befc5733b":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"96fa9d2252ec0743458e3a4ddc37aa63ef8dc6fb44303caff53ebb1befc5733b","st":[1,950,3],"unstructured":"no","targets":["method_input:change_grant#/methods/change_grant/args/properties/grant"]},
"group#75ae9602592728f5f4ea3e821435e5069506549254b35ff15851ea3afc19b328":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"75ae9602592728f5f4ea3e821435e5069506549254b35ff15851ea3afc19b328","st":[24,600,3],"unstructured":"unresolved","targets":["method_input:change_grant#/methods/change_grant/args/properties/target"]},
"group#00baa6abbbaa77486857fb8aa3f49cc5b47b62cc002caa20fe473a548f54335a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"00baa6abbbaa77486857fb8aa3f49cc5b47b62cc002caa20fe473a548f54335a","st":[65,1000,2],"unstructured":"yes","targets":["method_result:change_grant#/methods/change_grant/returns"]},
"group#145e02282dab27de534238a3c2a24a7f1a3338eceb21f32ad0f5b80ff82ff435":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_127","chunk_sha256":"da3e8e850c11045a6e1e81e67d064f9e4b0a5d7b7f70a6f09434c0d93107af3c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"145e02282dab27de534238a3c2a24a7f1a3338eceb21f32ad0f5b80ff82ff435","st":[1,950,3],"unstructured":"no","targets":["method_result:change_grant#/methods/change_grant/returns/properties/direct"]},
"group#7bf7f159b25e50b409df56ef0914d528a8ef8c256d10dde27614396331beaed4":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7bf7f159b25e50b409df56ef0914d528a8ef8c256d10dde27614396331beaed4","st":[76,700,3],"unstructured":"unresolved","targets":["method_result:change_grant#/methods/change_grant/returns/properties/generation"]},
"group#24dca381e9975b19c8a797b138f6c805329782f7d2954a3283a15e2c82ab6360":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"24dca381e9975b19c8a797b138f6c805329782f7d2954a3283a15e2c82ab6360","st":[65,1000,2],"unstructured":"no","targets":["method_input:inspect_grants#/methods/inspect_grants/args"]},
"group#1888c18c156156420de2ce46df59ad1e29fa73c875cffee8d566f38b6809dd23":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_234957b91528e9e80d561836_structured-v3_3","chunk_sha256":"dc6846c0ae591127a15997888a555b768a40924b189e904e906857f161a6840a","source_sha256":"dee0eb55c0ebab7d00dd39a38557ae335f1f2e3745497f5cf3b6a9d46227f7e4","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/ra/ra-2.md","version_id":"ver_234957b91528e9e80d561836"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"1888c18c156156420de2ce46df59ad1e29fa73c875cffee8d566f38b6809dd23","st":[58,1000,2],"unstructured":"no","targets":["method_input:inspect_grants#/methods/inspect_grants/args/additionalProperties"]},
"group#e67509f75de90476ea5b8ebbc3e18b2c16880cc396feb222c2d1527461534d1f":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e67509f75de90476ea5b8ebbc3e18b2c16880cc396feb222c2d1527461534d1f","st":[65,1000,2],"unstructured":"no","targets":["method_result:inspect_grants#/methods/inspect_grants/returns"]},
"group#0e1a87be84dfdfdff499ab5050592ec56e221420a84b89e9f88dc262b09a3087":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"0e1a87be84dfdfdff499ab5050592ec56e221420a84b89e9f88dc262b09a3087","st":[65,800,3],"unstructured":"no","targets":["method_result:inspect_grants#/methods/inspect_grants/returns/$defs/GrantCapability"]},
"group#18c1576834e5117802e7414a27e6c07f226f426454d54bd48ed506fb042cc792":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"18c1576834e5117802e7414a27e6c07f226f426454d54bd48ed506fb042cc792","st":[65,900,3],"unstructured":"no","targets":["method_result:inspect_grants#/methods/inspect_grants/returns/$defs/GrantSubject"]},
"group#749dd5057ccf3f22c0b86a6b396f009a4abb4f443aa812af1f63fbb142112750":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"749dd5057ccf3f22c0b86a6b396f009a4abb4f443aa812af1f63fbb142112750","st":[72,700,3],"unstructured":"no","targets":["method_result:inspect_grants#/methods/inspect_grants/returns/$defs/GrantSubject/properties/direct/items"]},
"group#9700fc39190e9e30910d6b70c2371ffdcd90c72b30603ec239937cb9de3b0968":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9700fc39190e9e30910d6b70c2371ffdcd90c72b30603ec239937cb9de3b0968","st":[24,600,3],"unstructured":"no","targets":["method_result:inspect_grants#/methods/inspect_grants/returns/$defs/GrantSubject/properties/groups/items"]},
"group#0c7fe4c0a820951ce584a3582955e06aa0e71dab833e02296f5a47103bbdcd59":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0c7fe4c0a820951ce584a3582955e06aa0e71dab833e02296f5a47103bbdcd59","st":[3,950,3],"unstructured":"no","targets":["method_result:inspect_grants#/methods/inspect_grants/returns/properties/capabilities"]},
"group#568b1fd06b56f2851a21a806f9a7a8ff17d09ef32405d1704bacf7d0529007f5":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"568b1fd06b56f2851a21a806f9a7a8ff17d09ef32405d1704bacf7d0529007f5","st":[59,1000,2],"unstructured":"no","targets":["method_result:inspect_grants#/methods/inspect_grants/returns/properties/capabilities/items"]},
"group#1c3e3eb2e0945e2eb8be2d0d758bb4351d6b12bda581d32b7719b71f4b344757":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1c3e3eb2e0945e2eb8be2d0d758bb4351d6b12bda581d32b7719b71f4b344757","st":[24,550,3],"unstructured":"no","targets":["method_result:inspect_grants#/methods/inspect_grants/returns/properties/catalog"]},
"group#b13b6f06dc574184a9fffa640769e346755bb0afbd2da41fb8d04c860199ffb1":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_127","chunk_sha256":"da3e8e850c11045a6e1e81e67d064f9e4b0a5d7b7f70a6f09434c0d93107af3c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"b13b6f06dc574184a9fffa640769e346755bb0afbd2da41fb8d04c860199ffb1","st":[76,700,3],"unstructured":"no","targets":["method_result:inspect_grants#/methods/inspect_grants/returns/properties/generation"]},
"group#064d87548e6da3b3de0569b18e25a65d701fcbf60ec5aa7c587ed0d0a7b0d202":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"064d87548e6da3b3de0569b18e25a65d701fcbf60ec5aa7c587ed0d0a7b0d202","st":[3,950,3],"unstructured":"no","targets":["method_result:inspect_grants#/methods/inspect_grants/returns/properties/subjects"]},
"group#6adcadafca5e958955f84a6d19457c4ce10dd9014152305b4c491179020fa0db":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6adcadafca5e958955f84a6d19457c4ce10dd9014152305b4c491179020fa0db","st":[59,1000,2],"unstructured":"no","targets":["method_result:inspect_grants#/methods/inspect_grants/returns/properties/subjects/items"]},
"group#2b8a00e07163c6dae9c45f8d5eebcc998ad88c6d7f4a790bd97efeaf4c0697b8":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2b8a00e07163c6dae9c45f8d5eebcc998ad88c6d7f4a790bd97efeaf4c0697b8","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:list_protected_actions#/methods/list_protected_actions/args"]},
"group#ec9f7d04580307402ee37d7412dc1d6966d3755f072eaea153d8c0c059047bc9":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_234957b91528e9e80d561836_structured-v3_3","chunk_sha256":"dc6846c0ae591127a15997888a555b768a40924b189e904e906857f161a6840a","source_sha256":"dee0eb55c0ebab7d00dd39a38557ae335f1f2e3745497f5cf3b6a9d46227f7e4","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/ra/ra-2.md","version_id":"ver_234957b91528e9e80d561836"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"ec9f7d04580307402ee37d7412dc1d6966d3755f072eaea153d8c0c059047bc9","st":[58,1000,2],"unstructured":"no","targets":["method_input:list_protected_actions#/methods/list_protected_actions/args/additionalProperties"]},
"group#1ce93a4829bad533f59bf67112b8d813aff9b7dca19ac398d9114f395e203afd":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_127","chunk_sha256":"da3e8e850c11045a6e1e81e67d064f9e4b0a5d7b7f70a6f09434c0d93107af3c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"1ce93a4829bad533f59bf67112b8d813aff9b7dca19ac398d9114f395e203afd","st":[65,1000,2],"unstructured":"no","targets":["method_result:list_protected_actions#/methods/list_protected_actions/returns"]},
"group#2f195e4ce14a4b007c92a989e0a42f5b2d3e57c6430a395bcd7b1e64437bde76":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_127","chunk_sha256":"da3e8e850c11045a6e1e81e67d064f9e4b0a5d7b7f70a6f09434c0d93107af3c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"2f195e4ce14a4b007c92a989e0a42f5b2d3e57c6430a395bcd7b1e64437bde76","st":[65,900,3],"unstructured":"no","targets":["method_result:list_protected_actions#/methods/list_protected_actions/returns/$defs/ProtectedAction"]},
"group#599d029ceb4704b2c065e18a4b9cb16e9c634d40a7547d49931ddf3811f1ce9f":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_127","chunk_sha256":"da3e8e850c11045a6e1e81e67d064f9e4b0a5d7b7f70a6f09434c0d93107af3c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"599d029ceb4704b2c065e18a4b9cb16e9c634d40a7547d49931ddf3811f1ce9f","st":[58,1000,2],"unstructured":"no","targets":["method_result:list_protected_actions#/methods/list_protected_actions/returns/$defs/ProtectedAction/additionalProperties"]},
"group#a3b7bda56b14c726ebcea8d8b7c9629dde9e467c7726965a1fa030097d10c7c5":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"a3b7bda56b14c726ebcea8d8b7c9629dde9e467c7726965a1fa030097d10c7c5","st":[47,550,3],"unstructured":"no","targets":["method_result:list_protected_actions#/methods/list_protected_actions/returns/$defs/ProtectedAction/properties/methods/items"]},
"group#ecae2bd94051fb3f6b9afd4bd93917cc094ad3ff02bb572d93d63edc052f0da2":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_127","chunk_sha256":"da3e8e850c11045a6e1e81e67d064f9e4b0a5d7b7f70a6f09434c0d93107af3c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"ecae2bd94051fb3f6b9afd4bd93917cc094ad3ff02bb572d93d63edc052f0da2","st":[58,1000,2],"unstructured":"no","targets":["method_result:list_protected_actions#/methods/list_protected_actions/returns/additionalProperties"]},
"group#755ef8f327ca8458548ca6f2192b78fe7d0abfb0396aa80de84e4df5042959e3":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_127","chunk_sha256":"da3e8e850c11045a6e1e81e67d064f9e4b0a5d7b7f70a6f09434c0d93107af3c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"755ef8f327ca8458548ca6f2192b78fe7d0abfb0396aa80de84e4df5042959e3","st":[3,950,3],"unstructured":"no","targets":["method_result:list_protected_actions#/methods/list_protected_actions/returns/properties/actions"]},
"group#d62ea89d05f380894e4d2c7b0e730442371ec59f195f9dc0ddf2014250af2d59":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_8a7c1cd4af7964e33b9b6e46_structured-v3_8","chunk_sha256":"81a463ba7ea8c64773ad709cefad9457bc883742e5ad1a7857a349cdaf032321","source_sha256":"5b8f6f9b8117bb42ad8466d11d1695f0be9cc31350c2a3aea770614d96d70d3f","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_mapping_schema.json","version_id":"ver_8a7c1cd4af7964e33b9b6e46"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"d62ea89d05f380894e4d2c7b0e730442371ec59f195f9dc0ddf2014250af2d59","st":[59,1000,2],"unstructured":"no","targets":["method_result:list_protected_actions#/methods/list_protected_actions/returns/properties/actions/items"]},
"group#2c65c5f2d5f54a58404f41ff7a71ab7df19467d0ef3a2584adfae9991db10a58":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"2c65c5f2d5f54a58404f41ff7a71ab7df19467d0ef3a2584adfae9991db10a58","st":[17,900,3],"unstructured":"no","targets":["method_result:list_protected_actions#/methods/list_protected_actions/returns/properties/ticket_ttl_seconds"]}
}"####,
    }
}
// End source-owned Jev field context.
