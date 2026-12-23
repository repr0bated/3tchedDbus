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
//! Protected tasks carry polkit-style action ids so a polkit-backed authority
//! can later replace the password check without touching the protected
//! methods; `deploy/polkit/org.opdbus.v1.policy` declares the same ids for
//! local D-Bus callers. This plugin is the schema of record and owns the
//! protected-task policy; MutationEngine enforces it at its single dispatch
//! choke point (op-grpc-bridge `task_elevation`).

use anyhow::{Result, ensure};
use async_trait::async_trait;
use op_state::{ApplyResult, Checkpoint, DiffMetadata, PluginCapabilities, StateDiff, StatePlugin};
use op_state_store::{PluginSchema, SideEffect};
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use simd_json::OwnedValue as Value;

use super::plugin_scaffold_helpers::method_decl_from_schemars_with_output;

pub const PLUGIN_ID: &str = "elevation";
const PLUGIN_VERSION: &str = "1.0.1";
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"26198f23a1746ac8fb6082f3553272f1b113e6d23c4ecb2e3f69b274a3cff2a1","unstructured":"yes"} */ /// polkit-style action id.
    pub action_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f39fb5c761a81c818794c1c52deabca504517b3cc4b91af5db57ea320e26fbb7","unstructured":"yes"} */ pub plugin: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"654615c611bc4c924c85fbcbc7f0c1f880563da5dbb587560cce3ea6d29ac226","unstructured":"yes"} */ pub methods: Vec<String>,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_c975e34eb8757ad80f40a5a0_structured-v3_14","chunk_sha256":"b69613cf24e3265a1f349b352ed6c1697090c6dd61cb74540fc003815696f211","source_sha256":"c02062bbc6f5092012286cbc6161b643eb6aecfbb918cb5790be777860da2c11","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_poam_schema.json","version_id":"ver_c975e34eb8757ad80f40a5a0"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"content","source_fingerprint":"1ea1ce4653e9ce8d91829d0065d1cf5bdead123e2307a104c5714431e5d7cef8","unstructured":"yes"} */ pub description: String,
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"468b81f9d9ec5a18cd4ebbe6f19d5278c1486e09d2bd4de320128d1fe9c3d4aa","unstructured":"yes"} */ /// The protected call this ticket is for: its plugin, method and the
    /// exact arguments it will be sent with.
    pub plugin: String,
    pub method: String,
    pub args: JsonValue,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_425","chunk_sha256":"7d50d20336887c367c62f6737d24825bdea51f1a6f4729125c7013a899afb8b5","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"yes","semantic_role":"credential","source_fingerprint":"b1e4d6e90b3236037fad79aafda8f769868836df4f4e9351be971b0e53133f8c","unstructured":"yes"} */ /// The root password. Checked once and discarded; no user map is used.
    #[schemars(extend("x-secret" = true))]
    pub password: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AuthorizeTaskOutput {
    pub action_id: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_da610c8e1689cfaee8c9e933_structured-v3_666","chunk_sha256":"ed38aa67514ed42fe00ce79448c7dcfdfc0a98fac3754cf3a0ff9c0176e53bed","source_sha256":"694a5a3ea7bf1f78af112f5634af33fca9c22f6044c2bc824565876e5126e893","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-172/rev3/json/NIST_SP800-172_rev3_catalog.json","version_id":"ver_da610c8e1689cfaee8c9e933"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"cbcfe3c743e3f933f8b884b3d057f75f45946fba2024652af8ff9686d6bbfb43","unstructured":"yes"} */ /// RFC 3339 time after which the unused ticket is void.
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
        "Per-task root-password elevation for protected operations",
        &root,
    );
    schema.category = "service".to_string();
    schema.display_name = Some("Task Elevation".to_string());
    let state = simd_json::serde::to_owned_value(&ElevationState::default())
        .expect("ElevationState default serializes");
    super::schemars_adapter::apply_state_defaults(&mut schema, &state);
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
                "Grants: authorize_task (one protected call, verified with the root password)."
                    .to_string(),
        },
    );
    schema.capabilities.insert(
        READ_CAPABILITY.to_string(),
        op_state_store::CapabilityDecl {
            id: READ_CAPABILITY.to_string(),
            description: "Grants: list_protected_actions.".to_string(),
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
        contract_sha256: "e9c4b720a093f92aa9c3780054b4c409da3f978335c760336771174ce385107b",
        annotations_json: r####"{
"group#26198f23a1746ac8fb6082f3553272f1b113e6d23c4ecb2e3f69b274a3cff2a1":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"26198f23a1746ac8fb6082f3553272f1b113e6d23c4ecb2e3f69b274a3cff2a1","unstructured":"yes","targets":["method_result:list_protected_actions#/methods/list_protected_actions/returns/$defs/ProtectedAction/properties/action_id","state#/fields/protected_actions/field_type/array/object/action_id"]},
"group#f39fb5c761a81c818794c1c52deabca504517b3cc4b91af5db57ea320e26fbb7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f39fb5c761a81c818794c1c52deabca504517b3cc4b91af5db57ea320e26fbb7","unstructured":"yes","targets":["method_result:list_protected_actions#/methods/list_protected_actions/returns/$defs/ProtectedAction/properties/plugin"]},
"group#654615c611bc4c924c85fbcbc7f0c1f880563da5dbb587560cce3ea6d29ac226":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"654615c611bc4c924c85fbcbc7f0c1f880563da5dbb587560cce3ea6d29ac226","unstructured":"yes","targets":["method_result:list_protected_actions#/methods/list_protected_actions/returns/$defs/ProtectedAction/properties/methods"]},
"group#1ea1ce4653e9ce8d91829d0065d1cf5bdead123e2307a104c5714431e5d7cef8":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_c975e34eb8757ad80f40a5a0_structured-v3_14","chunk_sha256":"b69613cf24e3265a1f349b352ed6c1697090c6dd61cb74540fc003815696f211","source_sha256":"c02062bbc6f5092012286cbc6161b643eb6aecfbb918cb5790be777860da2c11","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_poam_schema.json","version_id":"ver_c975e34eb8757ad80f40a5a0"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"content","source_fingerprint":"1ea1ce4653e9ce8d91829d0065d1cf5bdead123e2307a104c5714431e5d7cef8","unstructured":"yes","targets":["method_result:list_protected_actions#/methods/list_protected_actions/returns/$defs/ProtectedAction/properties/description"]},
"group#468b81f9d9ec5a18cd4ebbe6f19d5278c1486e09d2bd4de320128d1fe9c3d4aa":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"468b81f9d9ec5a18cd4ebbe6f19d5278c1486e09d2bd4de320128d1fe9c3d4aa","unstructured":"yes","targets":["method_input:authorize_task#/methods/authorize_task/args/properties/plugin"]},
"group#b1e4d6e90b3236037fad79aafda8f769868836df4f4e9351be971b0e53133f8c":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_425","chunk_sha256":"7d50d20336887c367c62f6737d24825bdea51f1a6f4729125c7013a899afb8b5","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"yes","semantic_role":"credential","source_fingerprint":"b1e4d6e90b3236037fad79aafda8f769868836df4f4e9351be971b0e53133f8c","unstructured":"yes","targets":["method_input:authorize_task#/methods/authorize_task/args/properties/password"]},
"group#cbcfe3c743e3f933f8b884b3d057f75f45946fba2024652af8ff9686d6bbfb43":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_da610c8e1689cfaee8c9e933_structured-v3_666","chunk_sha256":"ed38aa67514ed42fe00ce79448c7dcfdfc0a98fac3754cf3a0ff9c0176e53bed","source_sha256":"694a5a3ea7bf1f78af112f5634af33fca9c22f6044c2bc824565876e5126e893","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-172/rev3/json/NIST_SP800-172_rev3_catalog.json","version_id":"ver_da610c8e1689cfaee8c9e933"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"cbcfe3c743e3f933f8b884b3d057f75f45946fba2024652af8ff9686d6bbfb43","unstructured":"yes","targets":["method_result:authorize_task#/methods/authorize_task/returns/properties/expires_at"]},
"group#17c8455f618099b4d8753822bb5a83e189232c71e93e10f66dbb8a8503de0219":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_275","chunk_sha256":"f30f548ca6af0a630c1453f86dc895e14252b082273838180f698aafb9e80cb5","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"17c8455f618099b4d8753822bb5a83e189232c71e93e10f66dbb8a8503de0219","unstructured":"yes","targets":["state#/fields/protected_actions"]},
"group#01d7ee6336fcc5e657e0384132ea9e7edff31ecdd396e73e7a18f06b78bf10e3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"01d7ee6336fcc5e657e0384132ea9e7edff31ecdd396e73e7a18f06b78bf10e3","unstructured":"yes","targets":["state#/fields/protected_actions/field_type/array"]},
"group#77ae65b50e3129f2e33fb780d1b822a84144f1444640367da17bc793f79c5d70":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"77ae65b50e3129f2e33fb780d1b822a84144f1444640367da17bc793f79c5d70","unstructured":"yes","targets":["state#/fields/protected_actions/field_type/array/object/description"]},
"group#7a3c6ae474d46a79cda6c326c47a88fa4becfb7178cc2451cccc04e0b7d0e2ec":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7a3c6ae474d46a79cda6c326c47a88fa4becfb7178cc2451cccc04e0b7d0e2ec","unstructured":"yes","targets":["state#/fields/protected_actions/field_type/array/object/methods"]},
"group#cef9596de0418025628f5f476c17a69f7b97877b1773c4245d0f94536bf2c09c":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cef9596de0418025628f5f476c17a69f7b97877b1773c4245d0f94536bf2c09c","unstructured":"yes","targets":["state#/fields/protected_actions/field_type/array/object/methods/field_type/array"]},
"group#ce083075c47179ce7cf40430e1d4718b402222d0be40d9b56eb179ef339cd877":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ce083075c47179ce7cf40430e1d4718b402222d0be40d9b56eb179ef339cd877","unstructured":"yes","targets":["state#/fields/protected_actions/field_type/array/object/plugin"]},
"group#3b93585829046c1d40db0be7bcd94886175cf0e0916d72a879664c873b145ad8":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_01d18761d7cb85f2dbb438fe_structured-v2_666","chunk_sha256":"ed38aa67514ed42fe00ce79448c7dcfdfc0a98fac3754cf3a0ff9c0176e53bed","source_sha256":"694a5a3ea7bf1f78af112f5634af33fca9c22f6044c2bc824565876e5126e893","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-172/rev3/json/NIST_SP800-172_rev3_catalog.json","version_id":"ver_01d18761d7cb85f2dbb438fe"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"3b93585829046c1d40db0be7bcd94886175cf0e0916d72a879664c873b145ad8","unstructured":"no","targets":["state#/fields/ticket_ttl_seconds"]},
"group#0126278b92a0dd9175e2d8c1ffc37897f33e7ab255c534e8d08c33c6de4deeb2":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0126278b92a0dd9175e2d8c1ffc37897f33e7ab255c534e8d08c33c6de4deeb2","unstructured":"yes","targets":["method_input:authorize_task#/methods/authorize_task/args"]},
"group#2488dc7688a82b6a6b37c1dca9ff6e308f39cfdf1ef13296115278858f942279":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2488dc7688a82b6a6b37c1dca9ff6e308f39cfdf1ef13296115278858f942279","unstructured":"no","targets":["method_input:authorize_task#/methods/authorize_task/args/additionalProperties"]},
"group#c7e55bf3c5924c7e2e3d013fbdd22df41850663df1c406c15f551150491ed325":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c7e55bf3c5924c7e2e3d013fbdd22df41850663df1c406c15f551150491ed325","unstructured":"yes","targets":["method_input:authorize_task#/methods/authorize_task/args/properties/args"]},
"group#14aa7451955720056da1d5d871689627107ddf617cb182cfe2094732e1ee7bd3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"14aa7451955720056da1d5d871689627107ddf617cb182cfe2094732e1ee7bd3","unstructured":"yes","targets":["method_input:authorize_task#/methods/authorize_task/args/properties/method"]},
"group#4123e5fe499a9ef873f7392eee681f5183a2418bfa7e0767f249cf4a51a29a40":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4123e5fe499a9ef873f7392eee681f5183a2418bfa7e0767f249cf4a51a29a40","unstructured":"unresolved","targets":["method_result:authorize_task#/methods/authorize_task/returns"]},
"group#f11d11aa8d0ba4f6c8ac07cea6b1d7562e73e291e757b3a4205085508dd82d2a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f11d11aa8d0ba4f6c8ac07cea6b1d7562e73e291e757b3a4205085508dd82d2a","unstructured":"no","targets":["method_result:authorize_task#/methods/authorize_task/returns/additionalProperties"]},
"group#37aaa88cba62ca7107b3a0a3da4ce2bc86769a333ff22b2a2220ee4ac02e6004":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"37aaa88cba62ca7107b3a0a3da4ce2bc86769a333ff22b2a2220ee4ac02e6004","unstructured":"yes","targets":["method_result:authorize_task#/methods/authorize_task/returns/properties/action_id"]},
"group#82151c94a42790ab3622e48408961f7ff41ef3745e1be1a1bebe5b2042a6f642":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"82151c94a42790ab3622e48408961f7ff41ef3745e1be1a1bebe5b2042a6f642","unstructured":"unresolved","targets":["method_input:list_protected_actions#/methods/list_protected_actions/args"]},
"group#ae408c81b8d2f8ab12e27f98ec48161fbf7f47340c9fecb450e72e4cac77905e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ae408c81b8d2f8ab12e27f98ec48161fbf7f47340c9fecb450e72e4cac77905e","unstructured":"no","targets":["method_input:list_protected_actions#/methods/list_protected_actions/args/additionalProperties"]},
"group#5bfed1ca38a15a6e26a7cb0d38a350a0886eaa7cc1bf972d1ebbf3b6a05325dd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5bfed1ca38a15a6e26a7cb0d38a350a0886eaa7cc1bf972d1ebbf3b6a05325dd","unstructured":"unresolved","targets":["method_result:list_protected_actions#/methods/list_protected_actions/returns"]},
"group#854387599b492d58a2d563433e1ba9596c8848b73e6c84f5f2d6b3eeb8d6108b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"854387599b492d58a2d563433e1ba9596c8848b73e6c84f5f2d6b3eeb8d6108b","unstructured":"unresolved","targets":["method_result:list_protected_actions#/methods/list_protected_actions/returns/$defs/ProtectedAction"]},
"group#6b77cbabc3c8d5f41aa0c5406e9d6ccb5c63f9e0a92ad9b1cc0d7a8f99db0b46":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_c975e34eb8757ad80f40a5a0_structured-v3_10","chunk_sha256":"529c2957abd99b1009b991e6ad7b6dd04bed794cc5558f1fbf4cb3d524cc56e2","source_sha256":"c02062bbc6f5092012286cbc6161b643eb6aecfbb918cb5790be777860da2c11","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_poam_schema.json","version_id":"ver_c975e34eb8757ad80f40a5a0"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"6b77cbabc3c8d5f41aa0c5406e9d6ccb5c63f9e0a92ad9b1cc0d7a8f99db0b46","unstructured":"no","targets":["method_result:list_protected_actions#/methods/list_protected_actions/returns/$defs/ProtectedAction/additionalProperties"]},
"group#e51580aa84bc7fe994aa7ce1c46f2f905b8d91be5fd335417122b4399cec043d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"e51580aa84bc7fe994aa7ce1c46f2f905b8d91be5fd335417122b4399cec043d","unstructured":"yes","targets":["method_result:list_protected_actions#/methods/list_protected_actions/returns/$defs/ProtectedAction/properties/methods/items"]},
"group#bb8499ce0c55294970d4a25553b75512248e00500af7b8a40789305c3dfa4fc7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bb8499ce0c55294970d4a25553b75512248e00500af7b8a40789305c3dfa4fc7","unstructured":"no","targets":["method_result:list_protected_actions#/methods/list_protected_actions/returns/additionalProperties"]},
"group#9039ff24f85610b26e1b61c8c9f77598a84d0191792dd9169c56d7c4f127f85b":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9039ff24f85610b26e1b61c8c9f77598a84d0191792dd9169c56d7c4f127f85b","unstructured":"yes","targets":["method_result:list_protected_actions#/methods/list_protected_actions/returns/properties/actions"]},
"group#4986cadd53f98e757ad86a7e9852aea496e324d9c01ab1bbacc9f98423883ff6":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4986cadd53f98e757ad86a7e9852aea496e324d9c01ab1bbacc9f98423883ff6","unstructured":"yes","targets":["method_result:list_protected_actions#/methods/list_protected_actions/returns/properties/actions/items"]},
"group#40f2630355c11be4e041a14490cba1021ba9c88472d08727302d032ba60bc486":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"40f2630355c11be4e041a14490cba1021ba9c88472d08727302d032ba60bc486","unstructured":"no","targets":["method_result:list_protected_actions#/methods/list_protected_actions/returns/properties/ticket_ttl_seconds"]}
}"####,
    }
}
// End source-owned Jev field context.
