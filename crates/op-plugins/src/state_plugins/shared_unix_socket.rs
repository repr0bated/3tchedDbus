//! Schema carrier for durable shared Unix-socket registrations.
//!
//! The bridge owns and binds the listener. Runtime methods store metadata only.

use anyhow::{Result, bail};
use async_trait::async_trait;
use op_state::{ApplyResult, Checkpoint, DiffMetadata, PluginCapabilities, StateDiff, StatePlugin};
use serde::{Deserialize, Serialize};
use simd_json::OwnedValue as Value;

fn default_protocol() -> String {
    "grpc".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(extend("x-oscal-subid" = "sch.software.shared-unix-socket.registration.schema@v2"))]
pub struct SharedRegistration {
    /// Stable across updates to the same registration name.
    #[schemars(extend("x-oscal-subid" = "obs.service.shared-unix-socket.registration.id@v1"))]
    pub id: String,
    #[schemars(extend("x-oscal-subid" = "mut.service.shared-unix-socket.registration.name@v1"))]
    pub name: String,
    /// Recorded metadata only; this plugin opens no ports.
    #[schemars(extend("x-oscal-subid" = "mut.service.shared-unix-socket.registration.ports@v1"))]
    pub ports: Vec<u16>,
    #[serde(default = "default_protocol")]
    #[schemars(extend("x-oscal-subid" = "obs.service.shared-unix-socket.registration.protocol@v1"))]
    pub protocol: String,
    pub created_at: String,
    pub updated_at: String,
}

/// Public metadata shape. Values come from the durable method adapter, never a
/// sealed-schema example.
#[derive(Debug, Clone, Serialize, Deserialize, Default, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.software.plugin.shared-unix-socket.schema@v2"))]
#[schemars(extend("x-oscal-category" = "service"))]
pub struct SharedUnixSocketState {
    #[schemars(extend("x-oscal-subid" = "obs.service.shared-unix-socket.registrations@v1"))]
    pub registrations: Vec<SharedRegistration>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateUnixSocketInput {
    pub name: String,
    pub ports: Vec<u16>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct CreateUnixSocketOutput {
    pub registration: SharedRegistration,
    pub created: bool,
    pub changed: bool,
    pub revision: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ListRegistrationsOutput {
    pub registrations: Vec<SharedRegistration>,
    pub revision: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SharedUnixSocketConfig {
    /// Exact listener path supplied by bridge startup.
    pub shared_socket: String,
    pub listener_owner: String,
    pub registration_count: u64,
    pub revision: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct GetConfigOutput {
    pub config: SharedUnixSocketConfig,
}

pub struct SharedUnixSocketPlugin;

impl SharedUnixSocketPlugin {
    pub fn new() -> Self {
        Self
    }
}

impl Default for SharedUnixSocketPlugin {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl StatePlugin for SharedUnixSocketPlugin {
    fn name(&self) -> &str {
        "shared_unix_socket"
    }

    fn version(&self) -> &str {
        "2.0.0"
    }

    fn schema(&self) -> Option<op_state_store::PluginSchema> {
        let mut schema = super::plugin_scaffold_helpers::shared_unix_socket_plugin_schema();
        super::common::oscal::ensure_category_metadata_fields(&mut schema);
        Some(schema.subsidiary(|capability| matches!(capability, "shared_unix_socket.read")))
    }

    async fn calculate_diff(&self, _current: &Value, _desired: &Value) -> Result<StateDiff> {
        Ok(StateDiff {
            plugin: self.name().to_string(),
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
        bail!("shared Unix-socket metadata has no StatePlugin verification operation")
    }

    async fn create_checkpoint(&self) -> Result<Checkpoint> {
        bail!("shared Unix-socket metadata has no StatePlugin checkpoint operation")
    }

    async fn rollback(&self, _checkpoint: &Checkpoint) -> Result<()> {
        bail!("shared Unix-socket metadata has no StatePlugin rollback operation")
    }

    fn capabilities(&self) -> PluginCapabilities {
        PluginCapabilities {
            supports_rollback: false,
            supports_checkpoints: false,
            supports_verification: false,
            atomic_operations: false,
        }
    }
}

pub(crate) fn shared_unix_socket_schema() -> op_state_store::PluginSchema {
    let root = serde_json::to_value(schemars::schema_for!(SharedUnixSocketState))
        .expect("schemars schema serializes to JSON");
    let mut schema = super::schemars_adapter::plugin_schema_from_json(
        "shared_unix_socket",
        "2.0.0",
        "Durable service registrations for the bridge-owned shared Unix socket",
        &root,
    );
    use super::plugin_scaffold_helpers::method_decl_from_schemars_with_output;
    use op_state_store::SideEffect;

    schema.methods.insert(
        "create_unix_socket".to_string(),
        method_decl_from_schemars_with_output::<CreateUnixSocketInput, CreateUnixSocketOutput>(
            "create_unix_socket",
            SideEffect::Mutation,
            true,
            "shared_unix_socket.invoke",
            "mut.service.shared-unix-socket.create@v2",
        ),
    );
    schema.methods.insert(
        "list_registrations".to_string(),
        method_decl_from_schemars_with_output::<(), ListRegistrationsOutput>(
            "list_registrations",
            SideEffect::Read,
            true,
            "shared_unix_socket.read",
            "obs.service.shared-unix-socket.registrations.list@v2",
        ),
    );
    schema.methods.insert(
        "get_config".to_string(),
        method_decl_from_schemars_with_output::<(), GetConfigOutput>(
            "get_config",
            SideEffect::Read,
            true,
            "shared_unix_socket.read",
            "obs.service.shared-unix-socket.config.get@v2",
        ),
    );
    schema.capabilities.insert(
        "shared_unix_socket.invoke".to_string(),
        op_state_store::CapabilityDecl {
            id: "shared_unix_socket.invoke".to_string(),
            description: "Grants only durable create_unix_socket metadata registration; it does not grant listener or routing control.".to_string(),
        },
    );
    schema.capabilities.insert(
        "shared_unix_socket.read".to_string(),
        op_state_store::CapabilityDecl {
            id: "shared_unix_socket.read".to_string(),
            description: "Grants: list_registrations, get_config.".to_string(),
        },
    );
    schema
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retained_methods_have_typed_outputs_and_matching_names() {
        let schema = shared_unix_socket_schema();
        assert_eq!(schema.version, "2.0.0");
        for name in ["create_unix_socket", "list_registrations", "get_config"] {
            let method = &schema.methods[name];
            assert_eq!(method.name, name);
            assert!(method.returns.is_some());
        }
    }
}

inventory::submit! {
    crate::default_registry::PluginReg::new("shared_unix_socket", |_ctx| std::sync::Arc::new(SharedUnixSocketPlugin::new()))
}

// Source-owned Jev field context. Candidate classifications require review.
inventory::submit! {
    op_blob::field_context::PluginFieldContexts {
        plugin_id: "shared_unix_socket",
        contract_sha256: "89707a31a0d8abf3e594c64d8858b5c0a6762d71e461f8d949ebdd74a998c1cb",
        annotations_json: r####"{"version":2,"runs":[{"model":"jev-1.16.0","questions_sha256":"ccbfe5b0f3852cf895b03e49d8f616019e7b471535a6ecde2ba77def254c27a3","date":"2026-12-28"}],"categories":["identifiers_references","networking_infrastructure_systems","temporal_date_time","enumerations_sets_choice","observability_audit_governance","quantities"],"types":["name","port","timestamp","enum","version","count","file_path"],"restricted_reasons":[],"labels":[
{"run":0,"secret":["no",100,"contents"],"personal":["no",40,"contents"],"restricted":"no","targets":["method_input:create_unix_socket#/methods/create_unix_socket/args"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_input:create_unix_socket#/methods/create_unix_socket/args/additionalProperties"]},
{"run":0,"category":0,"type":[0,890],"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:create_unix_socket#/methods/create_unix_socket/args/properties/name"]},
{"run":0,"category":1,"type":[1,870],"secret":["no",10,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_input:create_unix_socket#/methods/create_unix_socket/args/properties/ports"]},
{"run":0,"category":1,"type":[1,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:create_unix_socket#/methods/create_unix_socket/args/properties/ports/items"]},
{"run":0,"secret":["no",50,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_input:get_config#/methods/get_config/args"]},
{"run":0,"secret":["no",60,"schema"],"personal":["no",40,"schema"],"restricted":"no","targets":["method_input:list_registrations#/methods/list_registrations/args"]},
{"run":0,"secret":["no",130,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:create_unix_socket#/methods/create_unix_socket/returns"]},
{"run":0,"secret":["no",130,"contents"],"personal":["no",40,"contents"],"restricted":"no","targets":["method_result:create_unix_socket#/methods/create_unix_socket/returns/$defs/SharedRegistration","method_result:list_registrations#/methods/list_registrations/returns/$defs/SharedRegistration"]},
{"run":0,"secret":["no",70,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_result:create_unix_socket#/methods/create_unix_socket/returns/$defs/SharedRegistration/additionalProperties","method_result:list_registrations#/methods/list_registrations/returns/$defs/SharedRegistration/additionalProperties"]},
{"run":0,"category":2,"type":[2,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:create_unix_socket#/methods/create_unix_socket/returns/$defs/SharedRegistration/properties/created_at","method_result:list_registrations#/methods/list_registrations/returns/$defs/SharedRegistration/properties/created_at"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:create_unix_socket#/methods/create_unix_socket/returns/$defs/SharedRegistration/properties/id","method_result:list_registrations#/methods/list_registrations/returns/$defs/SharedRegistration/properties/id","state#/fields/registrations/field_type/array/object/id"]},
{"run":0,"category":0,"type":[0,970],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:create_unix_socket#/methods/create_unix_socket/returns/$defs/SharedRegistration/properties/name","method_result:list_registrations#/methods/list_registrations/returns/$defs/SharedRegistration/properties/name"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:create_unix_socket#/methods/create_unix_socket/returns/$defs/SharedRegistration/properties/ports","method_result:list_registrations#/methods/list_registrations/returns/$defs/SharedRegistration/properties/ports","state#/fields/registrations/field_type/array/object/ports"]},
{"run":0,"category":1,"type":[1,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:create_unix_socket#/methods/create_unix_socket/returns/$defs/SharedRegistration/properties/ports/items","method_result:list_registrations#/methods/list_registrations/returns/$defs/SharedRegistration/properties/ports/items"]},
{"run":0,"category":3,"type":[3,710],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:create_unix_socket#/methods/create_unix_socket/returns/$defs/SharedRegistration/properties/protocol","method_result:list_registrations#/methods/list_registrations/returns/$defs/SharedRegistration/properties/protocol"]},
{"run":0,"category":2,"type":[2,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:create_unix_socket#/methods/create_unix_socket/returns/$defs/SharedRegistration/properties/updated_at","method_result:list_registrations#/methods/list_registrations/returns/$defs/SharedRegistration/properties/updated_at"]},
{"run":0,"category":3,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:create_unix_socket#/methods/create_unix_socket/returns/properties/changed"]},
{"run":0,"category":3,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:create_unix_socket#/methods/create_unix_socket/returns/properties/created"]},
{"run":0,"secret":["no",80,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_result:create_unix_socket#/methods/create_unix_socket/returns/properties/registration"]},
{"run":0,"category":0,"type":[4,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:create_unix_socket#/methods/create_unix_socket/returns/properties/revision"]},
{"run":0,"secret":["unresolved",230,"contents"],"personal":["unresolved",30,"contents"],"restricted":"unresolved","targets":["method_result:get_config#/methods/get_config/returns"]},
{"run":0,"secret":["no",90,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:get_config#/methods/get_config/returns/$defs/SharedUnixSocketConfig"]},
{"run":0,"category":4,"secret":["no",20,"panel"],"personal":["no",450,"panel"],"restricted":"no","targets":["method_result:get_config#/methods/get_config/returns/$defs/SharedUnixSocketConfig/properties/listener_owner"]},
{"run":0,"category":5,"type":[5,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_config#/methods/get_config/returns/$defs/SharedUnixSocketConfig/properties/registration_count"]},
{"run":0,"category":0,"type":[4,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_config#/methods/get_config/returns/$defs/SharedUnixSocketConfig/properties/revision"]},
{"run":0,"category":1,"type":[6,790],"secret":["no",50,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_config#/methods/get_config/returns/$defs/SharedUnixSocketConfig/properties/shared_socket"]},
{"run":0,"secret":["no",120,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:get_config#/methods/get_config/returns/properties/config"]},
{"run":0,"secret":["no",90,"contents"],"personal":["no",60,"contents"],"restricted":"no","targets":["method_result:list_registrations#/methods/list_registrations/returns"]},
{"run":0,"secret":["no",40,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_result:list_registrations#/methods/list_registrations/returns/properties/registrations"]},
{"run":0,"secret":["no",70,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_result:list_registrations#/methods/list_registrations/returns/properties/registrations/items"]},
{"run":0,"category":0,"type":[4,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:list_registrations#/methods/list_registrations/returns/properties/revision"]},
{"run":0,"secret":["no",90,"contents"],"personal":["no",50,"contents"],"restricted":"no","targets":["state#/fields/registrations"]},
{"run":0,"secret":["no",80,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["state#/fields/registrations/field_type/array"]},
{"run":0,"category":2,"type":[2,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/registrations/field_type/array/object/created_at"]},
{"run":0,"category":0,"type":[0,960],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["state#/fields/registrations/field_type/array/object/name"]},
{"run":0,"category":1,"type":[1,950],"secret":["no",30,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/registrations/field_type/array/object/ports/field_type/array"]},
{"run":0,"category":3,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/registrations/field_type/array/object/protocol"]},
{"run":0,"category":2,"type":[2,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/registrations/field_type/array/object/updated_at"]}
]}"####,
    }
}
// End source-owned Jev field context.
