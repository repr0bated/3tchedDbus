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
    pub id: String,
    pub alias: String,
    pub groups: Vec<String>,
    pub direct: Vec<String>,
    pub editable: bool,
}

#[derive(Serialize, schemars::JsonSchema)]
pub struct GrantCapability {
    pub id: String,
    pub plugin: String,
    pub description: String,
    pub purpose: String,
    pub subsidiary: bool,
    pub delegable: bool,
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"identity_access","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"ccbee1a8ea3cd21b1be91265426c8e48762f0883ae3041e1c3dd0bf8fa98d62b","st":[57,530,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// polkit-style action id.
    pub action_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"identity_access","ip":[20,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0c1a84559675d89996f49084b1c01db45d03ca40fdbaa61602ebecea645cbfe1","st":[57,650,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub plugin: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"identity_access","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a03baae650d8e4c14d82cfde898e08a2ba56174890e9ab9c7a627cb30da2de55","st":[3,950,3],"unstructured":"yes","semantic_type_hint":"collection"} */ pub methods: Vec<String>,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_c975e34eb8757ad80f40a5a0_structured-v3_14","chunk_sha256":"b69613cf24e3265a1f349b352ed6c1697090c6dd61cb74540fc003815696f211","source_sha256":"c02062bbc6f5092012286cbc6161b643eb6aecfbb918cb5790be777860da2c11","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_poam_schema.json","version_id":"ver_c975e34eb8757ad80f40a5a0"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":680,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"content","source_fingerprint":"c1f09d245f8f21db8a44c79fe849c035e6692289a5e8347048cc0eb966030620","st":[14,960,1],"unstructured":"yes","semantic_type_hint":"description"} */ pub description: String,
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"identity_access","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b5f4517036b9ce8fe38017b52d7e6e68dda0e9615092979562ec09c50f65318b","st":[57,720,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// The protected call this ticket is for: its plugin, method and the
    /// exact arguments it will be sent with.
    pub plugin: String,
    pub method: String,
    pub args: JsonValue,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_425","chunk_sha256":"7d50d20336887c367c62f6737d24825bdea51f1a6f4729125c7013a899afb8b5","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"yes","review_required":true,"routing":{"confidence":1000,"context":"identity_access","decisions":{"linkable_pii":[810,2680],"restricted":[850,2640]},"pii":[70,940]},"rubric":"field-context-v5-semantic-choice","secret":"yes","semantic_role":"credential","source_fingerprint":"3b3557a6b54b5119fbe1d9cb9da4f04704a0dc38a062bd0e135304132a2bf5c4","st":[44,960,1],"unstructured":"yes","semantic_type_hint":"password"} */ /// The root password. Checked once and discarded; no user map is used.
    #[schemars(extend("x-secret" = true))]
    pub password: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AuthorizeTaskOutput {
    pub action_id: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_da610c8e1689cfaee8c9e933_structured-v3_666","chunk_sha256":"ed38aa67514ed42fe00ce79448c7dcfdfc0a98fac3754cf3a0ff9c0176e53bed","source_sha256":"694a5a3ea7bf1f78af112f5634af33fca9c22f6044c2bc824565876e5126e893","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-172/rev3/json/NIST_SP800-172_rev3_catalog.json","version_id":"ver_da610c8e1689cfaee8c9e933"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"edfadba7c3e0f5c385f0483c68d4fc5e73d4d0c3b2e2e80f3af18741217b5518","st":[68,990,3],"unstructured":"yes","semantic_type_hint":"timestamp"} */ /// RFC 3339 time after which the unused ticket is void.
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
        contract_sha256: "e9c4b720a093f92aa9c3780054b4c409da3f978335c760336771174ce385107b",
        annotations_json: r####"{
"group#ccbee1a8ea3cd21b1be91265426c8e48762f0883ae3041e1c3dd0bf8fa98d62b":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"identity_access","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"ccbee1a8ea3cd21b1be91265426c8e48762f0883ae3041e1c3dd0bf8fa98d62b","st":[57,530,3],"unstructured":"yes","targets":["method_result:list_protected_actions#/methods/list_protected_actions/returns/$defs/ProtectedAction/properties/action_id","state#/fields/protected_actions/field_type/array/object/action_id"]},
"group#0c1a84559675d89996f49084b1c01db45d03ca40fdbaa61602ebecea645cbfe1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"identity_access","ip":[20,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0c1a84559675d89996f49084b1c01db45d03ca40fdbaa61602ebecea645cbfe1","st":[57,650,3],"unstructured":"yes","targets":["method_result:list_protected_actions#/methods/list_protected_actions/returns/$defs/ProtectedAction/properties/plugin"]},
"group#a03baae650d8e4c14d82cfde898e08a2ba56174890e9ab9c7a627cb30da2de55":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"identity_access","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a03baae650d8e4c14d82cfde898e08a2ba56174890e9ab9c7a627cb30da2de55","st":[3,950,3],"unstructured":"yes","targets":["method_result:list_protected_actions#/methods/list_protected_actions/returns/$defs/ProtectedAction/properties/methods"]},
"group#c1f09d245f8f21db8a44c79fe849c035e6692289a5e8347048cc0eb966030620":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_c975e34eb8757ad80f40a5a0_structured-v3_14","chunk_sha256":"b69613cf24e3265a1f349b352ed6c1697090c6dd61cb74540fc003815696f211","source_sha256":"c02062bbc6f5092012286cbc6161b643eb6aecfbb918cb5790be777860da2c11","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_poam_schema.json","version_id":"ver_c975e34eb8757ad80f40a5a0"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":680,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"content","source_fingerprint":"c1f09d245f8f21db8a44c79fe849c035e6692289a5e8347048cc0eb966030620","st":[14,960,1],"unstructured":"yes","targets":["method_result:list_protected_actions#/methods/list_protected_actions/returns/$defs/ProtectedAction/properties/description"]},
"group#b5f4517036b9ce8fe38017b52d7e6e68dda0e9615092979562ec09c50f65318b":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"identity_access","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b5f4517036b9ce8fe38017b52d7e6e68dda0e9615092979562ec09c50f65318b","st":[57,720,3],"unstructured":"yes","targets":["method_input:authorize_task#/methods/authorize_task/args/properties/plugin"]},
"group#3b3557a6b54b5119fbe1d9cb9da4f04704a0dc38a062bd0e135304132a2bf5c4":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_425","chunk_sha256":"7d50d20336887c367c62f6737d24825bdea51f1a6f4729125c7013a899afb8b5","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"yes","review_required":true,"routing":{"confidence":1000,"context":"identity_access","decisions":{"linkable_pii":[810,2680],"restricted":[850,2640]},"pii":[70,940]},"rubric":"field-context-v5-semantic-choice","secret":"yes","semantic_role":"credential","source_fingerprint":"3b3557a6b54b5119fbe1d9cb9da4f04704a0dc38a062bd0e135304132a2bf5c4","st":[44,960,1],"unstructured":"yes","targets":["method_input:authorize_task#/methods/authorize_task/args/properties/password"]},
"group#edfadba7c3e0f5c385f0483c68d4fc5e73d4d0c3b2e2e80f3af18741217b5518":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_da610c8e1689cfaee8c9e933_structured-v3_666","chunk_sha256":"ed38aa67514ed42fe00ce79448c7dcfdfc0a98fac3754cf3a0ff9c0176e53bed","source_sha256":"694a5a3ea7bf1f78af112f5634af33fca9c22f6044c2bc824565876e5126e893","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-172/rev3/json/NIST_SP800-172_rev3_catalog.json","version_id":"ver_da610c8e1689cfaee8c9e933"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"edfadba7c3e0f5c385f0483c68d4fc5e73d4d0c3b2e2e80f3af18741217b5518","st":[68,990,3],"unstructured":"yes","targets":["method_result:authorize_task#/methods/authorize_task/returns/properties/expires_at"]},
"group#361188bc49bca5a0e61cbf9cf4932dc1cdc946221eb4a2f1df820984bc1f9837":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_275","chunk_sha256":"f30f548ca6af0a630c1453f86dc895e14252b082273838180f698aafb9e80cb5","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":710,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"361188bc49bca5a0e61cbf9cf4932dc1cdc946221eb4a2f1df820984bc1f9837","st":[3,920,3],"unstructured":"yes","targets":["state#/fields/protected_actions"]},
"group#a58fd282e1473bf08b2bbff5248dcdf900842aef84ce5eadd89c1acdbdd2451f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"structural_metadata","ip":[20,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a58fd282e1473bf08b2bbff5248dcdf900842aef84ce5eadd89c1acdbdd2451f","st":[65,870,3],"unstructured":"yes","targets":["state#/fields/protected_actions/field_type/array"]},
"group#2940b67fea3c126486b5c2a4171b1d68da9fc8342d2dda62b84c8467d87b85d1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"workflow_operation","ip":[20,980],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"2940b67fea3c126486b5c2a4171b1d68da9fc8342d2dda62b84c8467d87b85d1","st":[14,960,1],"unstructured":"yes","targets":["state#/fields/protected_actions/field_type/array/object/description"]},
"group#1d707d97a0e4717ed830ff54b85c65d9b77cd45826843b8cdd36f44eb3c707bd":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"identity_access","ip":[20,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1d707d97a0e4717ed830ff54b85c65d9b77cd45826843b8cdd36f44eb3c707bd","st":[3,1000,3],"unstructured":"yes","targets":["state#/fields/protected_actions/field_type/array/object/methods"]},
"group#0b152f716fd1b78bdd7ffc74a9711b05b5909f6db87f0b76a06fcbe2fdb94cd1":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":270,"context":"structural_metadata","ip":[20,980],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0b152f716fd1b78bdd7ffc74a9711b05b5909f6db87f0b76a06fcbe2fdb94cd1","st":[66,530,3],"unstructured":"yes","targets":["state#/fields/protected_actions/field_type/array/object/methods/field_type/array"]},
"group#21043e432abc95f11d6e817c7be910e51540b473507d4f965e938c8cf9407d72":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":240,"context":"identity_access","ip":[20,980],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"21043e432abc95f11d6e817c7be910e51540b473507d4f965e938c8cf9407d72","st":[57,490,3],"unstructured":"yes","targets":["state#/fields/protected_actions/field_type/array/object/plugin"]},
"group#635ef724b363dea2c0999bb30a24821e38d1681637122fdebf4cc6954647c753":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_01d18761d7cb85f2dbb438fe_structured-v2_666","chunk_sha256":"ed38aa67514ed42fe00ce79448c7dcfdfc0a98fac3754cf3a0ff9c0176e53bed","source_sha256":"694a5a3ea7bf1f78af112f5634af33fca9c22f6044c2bc824565876e5126e893","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-172/rev3/json/NIST_SP800-172_rev3_catalog.json","version_id":"ver_01d18761d7cb85f2dbb438fe"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"635ef724b363dea2c0999bb30a24821e38d1681637122fdebf4cc6954647c753","st":[17,980,3],"unstructured":"no","targets":["state#/fields/ticket_ttl_seconds"]},
"group#e6f453934474275fe9bd3e65db1c223e7da3797c91009d106900652364f8dc2f":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"identity_access","ip":[40,970],"pii":[460,550]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e6f453934474275fe9bd3e65db1c223e7da3797c91009d106900652364f8dc2f","st":[65,1000,2],"unstructured":"yes","targets":["method_input:authorize_task#/methods/authorize_task/args"]},
"group#7db42e28d7bf22e0bdf9630f4249587dcab8c8a35d86f60e9286cdf7ba45ecf5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"code_schema","ip":[20,980],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7db42e28d7bf22e0bdf9630f4249587dcab8c8a35d86f60e9286cdf7ba45ecf5","st":[58,1000,2],"unstructured":"no","targets":["method_input:authorize_task#/methods/authorize_task/args/additionalProperties"]},
"group#81a203805cdc2277861d3b73f9420e7749dd34a69e3c0976deeadc6a5a7e7b61":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":230,"context":"arbitrary_content","ip":[50,950],"pii":[350,650]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"81a203805cdc2277861d3b73f9420e7749dd34a69e3c0976deeadc6a5a7e7b61","st":[6,850,3],"unstructured":"yes","targets":["method_input:authorize_task#/methods/authorize_task/args/properties/args"]},
"group#0def7b1feb63791f1c9407871f95ed6871d2f9adfc2bf832c540d46b383cd1f7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"identity_access","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"0def7b1feb63791f1c9407871f95ed6871d2f9adfc2bf832c540d46b383cd1f7","st":[4,480,3],"unstructured":"yes","targets":["method_input:authorize_task#/methods/authorize_task/args/properties/method"]},
"group#6de698b92d1c0108a2b47d1a52025c6dff4f805ed9efc9b5bd8de62a2635a4e3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"code_schema","ip":[20,980],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6de698b92d1c0108a2b47d1a52025c6dff4f805ed9efc9b5bd8de62a2635a4e3","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:authorize_task#/methods/authorize_task/returns"]},
"group#abf451fe128e4b8a78c73bc879b9cda678840a4a959d5940b98dc020bc93f373":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"code_schema","ip":[20,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"abf451fe128e4b8a78c73bc879b9cda678840a4a959d5940b98dc020bc93f373","st":[58,1000,2],"unstructured":"no","targets":["method_result:authorize_task#/methods/authorize_task/returns/additionalProperties"]},
"group#38b2d6eee3333a825879e117b7d4e6a45725ce9d265a11d6300b16e1e0ce7844":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"identity_access","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"38b2d6eee3333a825879e117b7d4e6a45725ce9d265a11d6300b16e1e0ce7844","st":[57,550,3],"unstructured":"yes","targets":["method_result:authorize_task#/methods/authorize_task/returns/properties/action_id"]},
"group#3a8ef167b6ddece71b7c19537d8755a2fc3531ee2c7cd6129820734b1ec11a79":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"code_schema","ip":[30,980],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3a8ef167b6ddece71b7c19537d8755a2fc3531ee2c7cd6129820734b1ec11a79","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:list_protected_actions#/methods/list_protected_actions/args"]},
"group#768e67d7f4713ecf8ae8625ba499a5bed22d0695443a3a1fa0c6be80e36b11f2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"code_schema","ip":[20,980],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"768e67d7f4713ecf8ae8625ba499a5bed22d0695443a3a1fa0c6be80e36b11f2","st":[58,1000,2],"unstructured":"no","targets":["method_input:list_protected_actions#/methods/list_protected_actions/args/additionalProperties"]},
"group#75b93fb147d197723e604c77b96ac3c246e40d037f58d30fa9935d5f6f7ba8ed":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"code_schema","ip":[20,980],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"75b93fb147d197723e604c77b96ac3c246e40d037f58d30fa9935d5f6f7ba8ed","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:list_protected_actions#/methods/list_protected_actions/returns"]},
"group#5c7018aebc0f7ecd2fe5e0b33839f1e7ed42508edfdb489467b37d0fca64bcf4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"code_schema","ip":[30,980],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5c7018aebc0f7ecd2fe5e0b33839f1e7ed42508edfdb489467b37d0fca64bcf4","st":[65,970,3],"unstructured":"unresolved","targets":["method_result:list_protected_actions#/methods/list_protected_actions/returns/$defs/ProtectedAction"]},
"group#5f853d8a672e344f9a825f1f0cc75a8ac221ef4f00baf6c79eebb9be69e03073":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_c975e34eb8757ad80f40a5a0_structured-v3_10","chunk_sha256":"529c2957abd99b1009b991e6ad7b6dd04bed794cc5558f1fbf4cb3d524cc56e2","source_sha256":"c02062bbc6f5092012286cbc6161b643eb6aecfbb918cb5790be777860da2c11","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_poam_schema.json","version_id":"ver_c975e34eb8757ad80f40a5a0"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":630,"context":"code_schema"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"5f853d8a672e344f9a825f1f0cc75a8ac221ef4f00baf6c79eebb9be69e03073","st":[58,1000,2],"unstructured":"no","targets":["method_result:list_protected_actions#/methods/list_protected_actions/returns/$defs/ProtectedAction/additionalProperties"]},
"group#602c4ff31aa39d600bcbab087d369461665c1e2c0a44c4c2e5d9e4a422ad3af5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":230,"context":"identity_access","ip":[20,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"602c4ff31aa39d600bcbab087d369461665c1e2c0a44c4c2e5d9e4a422ad3af5","st":[66,330,3],"unstructured":"yes","targets":["method_result:list_protected_actions#/methods/list_protected_actions/returns/$defs/ProtectedAction/properties/methods/items"]},
"group#f5ea6b876a9b2de4370c90213c5a92542b327643b5a6522dfe6c9f77b2a952fa":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"code_schema","ip":[20,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f5ea6b876a9b2de4370c90213c5a92542b327643b5a6522dfe6c9f77b2a952fa","st":[58,1000,2],"unstructured":"no","targets":["method_result:list_protected_actions#/methods/list_protected_actions/returns/additionalProperties"]},
"group#415ee4616088b4bd4f91437889c5983987d3ec007085e88285d06741843aea24":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"identity_access","ip":[20,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"415ee4616088b4bd4f91437889c5983987d3ec007085e88285d06741843aea24","st":[3,760,3],"unstructured":"yes","targets":["method_result:list_protected_actions#/methods/list_protected_actions/returns/properties/actions"]},
"group#e30751a96063618e8a2a4ad271f4f4a544ec94e5fbe4a404bfd62ae953463c7f":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":220,"context":"code_schema","ip":[20,990],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e30751a96063618e8a2a4ad271f4f4a544ec94e5fbe4a404bfd62ae953463c7f","st":[59,1000,2],"unstructured":"yes","targets":["method_result:list_protected_actions#/methods/list_protected_actions/returns/properties/actions/items"]},
"group#f16f8c67e6b58407ae8dbdd9f5b16121007afd793e14f92bf7ef2168226c88bf":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"identity_access","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"f16f8c67e6b58407ae8dbdd9f5b16121007afd793e14f92bf7ef2168226c88bf","st":[17,990,3],"unstructured":"no","targets":["method_result:list_protected_actions#/methods/list_protected_actions/returns/properties/ticket_ttl_seconds"]}
}"####,
    }
}
// End source-owned Jev field context.
