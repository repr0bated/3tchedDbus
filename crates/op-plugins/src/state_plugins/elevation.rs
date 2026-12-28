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
    /// polkit-style action id.
    pub action_id: String,
    pub plugin: String,
    pub methods: Vec<String>,
    pub description: String,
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
    /// The protected call this ticket is for: its plugin, method and the
    /// exact arguments it will be sent with.
    pub plugin: String,
    pub method: String,
    pub args: JsonValue,
    /// The root password. Checked once and discarded; no user map is used.
    #[schemars(extend("x-secret" = true))]
    pub password: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AuthorizeTaskOutput {
    pub action_id: String,
    /// RFC 3339 time after which the unused ticket is void.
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
        annotations_json: r####"{"version":2,"runs":[{"model":"jev-1.16.0","questions_sha256":"ccbfe5b0f3852cf895b03e49d8f616019e7b471535a6ecde2ba77def254c27a3","date":"2026-12-28"}],"categories":["coding_vcs_software_architecture","security_secrets_cryptography","identifiers_references","workflow_distributed_systems_orchestration","temporal_date_time","enumerations_sets_choice","text_markup_structured_content","devops_cloud_sre"],"types":["method_ref","password","plugin_ref","capability_ref","version","timestamp","explanation","duration"],"restricted_reasons":["secret","personal"],"labels":[
{"run":0,"secret":["yes",290,"contents"],"personal":["no",330,"contents"],"restricted":"yes","reasons":[0],"targets":["method_input:authorize_task#/methods/authorize_task/args"]},
{"run":0,"secret":["no",50,"schema"],"personal":["no",60,"schema"],"restricted":"no","targets":["method_input:authorize_task#/methods/authorize_task/args/additionalProperties"]},
{"run":0,"secret":["no",150,"panel"],"personal":["no",90,"panel"],"restricted":"unresolved","targets":["method_input:authorize_task#/methods/authorize_task/args/properties/args"]},
{"run":0,"category":0,"type":[0,830],"secret":["no",20,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:authorize_task#/methods/authorize_task/args/properties/method"]},
{"run":0,"category":1,"type":[1,1000],"secret":["yes",980,"panel"],"personal":["no",80,"panel"],"restricted":"yes","reasons":[0],"targets":["method_input:authorize_task#/methods/authorize_task/args/properties/password"]},
{"run":0,"category":2,"type":[2,1000],"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:authorize_task#/methods/authorize_task/args/properties/plugin"]},
{"run":0,"secret":["unresolved",270,"contents"],"personal":["unresolved",410,"contents"],"restricted":"unresolved","targets":["method_input:change_grant#/methods/change_grant/args"]},
{"run":0,"secret":["no",60,"schema"],"personal":["no",120,"schema"],"restricted":"no","targets":["method_input:change_grant#/methods/change_grant/args/additionalProperties"]},
{"run":0,"category":3,"type":[3,970],"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:change_grant#/methods/change_grant/args/properties/capability"]},
{"run":0,"category":2,"secret":["no",30,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_input:change_grant#/methods/change_grant/args/properties/catalog"]},
{"run":0,"category":2,"type":[4,970],"secret":["no",20,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:change_grant#/methods/change_grant/args/properties/generation"]},
{"run":0,"category":1,"secret":["no",40,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_input:change_grant#/methods/change_grant/args/properties/grant"]},
{"run":0,"category":2,"secret":["no",20,"panel"],"personal":["no",460,"panel"],"restricted":"no","targets":["method_input:change_grant#/methods/change_grant/args/properties/target"]},
{"run":0,"secret":["unresolved",150,"contents"],"personal":["unresolved",350,"contents"],"restricted":"unresolved","targets":["method_input:inspect_grants#/methods/inspect_grants/args"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",60,"schema"],"restricted":"no","targets":["method_input:inspect_grants#/methods/inspect_grants/args/additionalProperties"]},
{"run":0,"secret":["no",90,"contents"],"personal":["no",100,"contents"],"restricted":"no","targets":["method_input:list_protected_actions#/methods/list_protected_actions/args"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_input:list_protected_actions#/methods/list_protected_actions/args/additionalProperties"]},
{"run":0,"secret":["unresolved",440,"contents"],"personal":["unresolved",290,"contents"],"restricted":"unresolved","targets":["method_result:authorize_task#/methods/authorize_task/returns"]},
{"run":0,"secret":["no",50,"schema"],"personal":["no",60,"schema"],"restricted":"no","targets":["method_result:authorize_task#/methods/authorize_task/returns/additionalProperties"]},
{"run":0,"category":2,"secret":["no",80,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:authorize_task#/methods/authorize_task/returns/properties/action_id"]},
{"run":0,"category":4,"type":[5,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:authorize_task#/methods/authorize_task/returns/properties/expires_at"]},
{"run":0,"secret":["unresolved",360,"contents"],"personal":["unresolved",330,"contents"],"restricted":"unresolved","targets":["method_result:change_grant#/methods/change_grant/returns"]},
{"run":0,"category":5,"secret":["no",20,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:change_grant#/methods/change_grant/returns/properties/direct"]},
{"run":0,"category":2,"type":[4,940],"secret":["no",20,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:change_grant#/methods/change_grant/returns/properties/generation"]},
{"run":0,"secret":["no",130,"contents"],"personal":["yes",260,"contents"],"restricted":"yes","reasons":[1],"targets":["method_result:inspect_grants#/methods/inspect_grants/returns"]},
{"run":0,"secret":["no",70,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:inspect_grants#/methods/inspect_grants/returns/$defs/GrantCapability"]},
{"run":0,"category":1,"secret":["no",50,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:inspect_grants#/methods/inspect_grants/returns/$defs/GrantCapability/properties/delegable"]},
{"run":0,"category":6,"type":[6,970],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:inspect_grants#/methods/inspect_grants/returns/$defs/GrantCapability/properties/description"]},
{"run":0,"category":3,"type":[3,970],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:inspect_grants#/methods/inspect_grants/returns/$defs/GrantCapability/properties/id"]},
{"run":0,"category":2,"type":[2,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:inspect_grants#/methods/inspect_grants/returns/$defs/GrantCapability/properties/plugin"]},
{"run":0,"category":6,"type":[6,930],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:inspect_grants#/methods/inspect_grants/returns/$defs/GrantCapability/properties/purpose"]},
{"run":0,"category":7,"secret":["no",30,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:inspect_grants#/methods/inspect_grants/returns/$defs/GrantCapability/properties/subsidiary"]},
{"run":0,"secret":["no",30,"contents"],"personal":["yes",550,"contents"],"restricted":"yes","reasons":[1],"targets":["method_result:inspect_grants#/methods/inspect_grants/returns/$defs/GrantSubject"]},
{"run":0,"category":2,"secret":["no",10,"panel"],"personal":["yes",690,"tiebreak"],"restricted":"yes","reasons":[1],"targets":["method_result:inspect_grants#/methods/inspect_grants/returns/$defs/GrantSubject/properties/alias"]},
{"run":0,"secret":["unresolved",40,"contents"],"personal":["unresolved",330,"contents"],"restricted":"unresolved","targets":["method_result:inspect_grants#/methods/inspect_grants/returns/$defs/GrantSubject/properties/direct"]},
{"run":0,"category":3,"secret":["no",30,"panel"],"personal":["unresolved",320,"panel"],"restricted":"unresolved","targets":["method_result:inspect_grants#/methods/inspect_grants/returns/$defs/GrantSubject/properties/direct/items"]},
{"run":0,"category":5,"secret":["no",40,"schema"],"personal":["no",80,"schema"],"restricted":"no","targets":["method_result:inspect_grants#/methods/inspect_grants/returns/$defs/GrantSubject/properties/editable"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",110,"contents"],"restricted":"no","targets":["method_result:inspect_grants#/methods/inspect_grants/returns/$defs/GrantSubject/properties/groups"]},
{"run":0,"category":2,"secret":["no",10,"model"],"personal":["no",50,"model"],"restricted":"no","targets":["method_result:inspect_grants#/methods/inspect_grants/returns/$defs/GrantSubject/properties/groups/items"]},
{"run":0,"category":2,"secret":["no",10,"panel"],"personal":["yes",510,"tiebreak"],"restricted":"yes","reasons":[1],"targets":["method_result:inspect_grants#/methods/inspect_grants/returns/$defs/GrantSubject/properties/id"]},
{"run":0,"secret":["no",60,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_result:inspect_grants#/methods/inspect_grants/returns/properties/capabilities"]},
{"run":0,"secret":["no",80,"contents"],"personal":["no",50,"contents"],"restricted":"no","targets":["method_result:inspect_grants#/methods/inspect_grants/returns/properties/capabilities/items"]},
{"run":0,"category":2,"secret":["no",30,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_result:inspect_grants#/methods/inspect_grants/returns/properties/catalog"]},
{"run":0,"category":2,"type":[4,990],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:inspect_grants#/methods/inspect_grants/returns/properties/generation"]},
{"run":0,"secret":["no",20,"contents"],"personal":["yes",440,"contents"],"restricted":"yes","reasons":[1],"targets":["method_result:inspect_grants#/methods/inspect_grants/returns/properties/subjects"]},
{"run":0,"secret":["no",30,"contents"],"personal":["yes",440,"contents"],"restricted":"yes","reasons":[1],"targets":["method_result:inspect_grants#/methods/inspect_grants/returns/properties/subjects/items"]},
{"run":0,"secret":["no",70,"contents"],"personal":["no",60,"contents"],"restricted":"no","targets":["method_result:list_protected_actions#/methods/list_protected_actions/returns"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:list_protected_actions#/methods/list_protected_actions/returns/$defs/ProtectedAction"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",60,"schema"],"restricted":"no","targets":["method_result:list_protected_actions#/methods/list_protected_actions/returns/$defs/ProtectedAction/additionalProperties"]},
{"run":0,"category":3,"type":[3,880],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:list_protected_actions#/methods/list_protected_actions/returns/$defs/ProtectedAction/properties/action_id","state#/fields/protected_actions/field_type/array/object/action_id"]},
{"run":0,"category":6,"type":[6,950],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:list_protected_actions#/methods/list_protected_actions/returns/$defs/ProtectedAction/properties/description"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:list_protected_actions#/methods/list_protected_actions/returns/$defs/ProtectedAction/properties/methods"]},
{"run":0,"category":0,"type":[0,980],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:list_protected_actions#/methods/list_protected_actions/returns/$defs/ProtectedAction/properties/methods/items"]},
{"run":0,"category":2,"type":[2,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:list_protected_actions#/methods/list_protected_actions/returns/$defs/ProtectedAction/properties/plugin"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_result:list_protected_actions#/methods/list_protected_actions/returns/additionalProperties"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:list_protected_actions#/methods/list_protected_actions/returns/properties/actions"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:list_protected_actions#/methods/list_protected_actions/returns/properties/actions/items"]},
{"run":0,"category":4,"type":[7,930],"secret":["no",20,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:list_protected_actions#/methods/list_protected_actions/returns/properties/ticket_ttl_seconds"]},
{"run":0,"category":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["state#/fields/protected_actions"]},
{"run":0,"secret":["no",40,"contents"],"personal":["no",40,"contents"],"restricted":"no","targets":["state#/fields/protected_actions/field_type/array"]},
{"run":0,"category":6,"type":[6,960],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["state#/fields/protected_actions/field_type/array/object/description"]},
{"run":0,"category":0,"type":[0,890],"secret":["no",20,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["state#/fields/protected_actions/field_type/array/object/methods"]},
{"run":0,"category":0,"type":[0,930],"secret":["no",30,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["state#/fields/protected_actions/field_type/array/object/methods/field_type/array"]},
{"run":0,"category":2,"type":[2,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/protected_actions/field_type/array/object/plugin"]},
{"run":0,"category":4,"type":[7,940],"secret":["no",20,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/ticket_ttl_seconds"]}
]}"####,
    }
}
// End source-owned Jev field context.
