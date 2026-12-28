//! Native lifecycle operations for service definitions supplied by the snapshot.

use super::plugin_scaffold_helpers::method_decl_from_schemars_with_output;
mod methods;
use crate::service_def::ServiceName;
use anyhow::Result;
use async_trait::async_trait;
pub use methods::{
    ServiceAbsent, ServiceInitOutput, ServiceOperationOutput, ServiceRefused, ServiceStatus,
    dispatch_pilot_method, dispatch_service_method,
};
use op_state::{ApplyResult, Checkpoint, DiffMetadata, PluginCapabilities, StateDiff, StatePlugin};
use op_state_store::{CapabilityDecl, PluginSchema, SideEffect};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use simd_json::{OwnedValue as Value, json};

#[derive(Debug, Clone, Serialize, Deserialize, Default, JsonSchema)]
pub struct ServiceLifecycle {
    pub last_active: Option<u64>,
    pub days_since_active: Option<u64>,
    pub is_orphaned: bool,
    pub orphan_reason: Option<String>,
}

// D-Bus method input types for service lifecycle operations.

/// Enable a native definition already supplied by the filesystem snapshot.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct InitInput {
    /// Service name
    pub name: String,
    /// Optional expected native definition type; mismatches prevent enablement.
    #[serde(default)]
    pub service_type: String,
}

/// Run method input - start/running a service
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RunInput {
    /// Service name
    pub name: String,
    /// The supervisor executes the installed definition. Runtime argument overrides are
    /// not supported; this compatibility field must be empty.
    #[serde(default)]
    #[schemars(length(max = 0))]
    pub args: Vec<String>,
}

/// Read one host service's observed supervisor state. Never an effect.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct InspectInput {
    /// Service name
    pub name: String,
}

/// Shutdown method input - stop a service
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ShutdownInput {
    /// Service name
    pub name: String,
    /// Force stop (SIGKILL)
    #[serde(default)]
    pub force: bool,
}

pub struct ServicePlugin;

impl Default for ServicePlugin {
    fn default() -> Self {
        Self::new()
    }
}

impl ServicePlugin {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl StatePlugin for ServicePlugin {
    fn name(&self) -> &str {
        "service"
    }
    fn version(&self) -> &str {
        "2.2.0"
    }

    fn schema(&self) -> Option<op_state_store::PluginSchema> {
        Some(service_schema().subsidiary(|capability| {
            matches!(
                capability,
                "cap.service.lifecycle.init@v1"
                    | "cap.service.lifecycle.run@v1"
                    | "cap.service.lifecycle.shutdown@v1"
            )
        }))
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
        Ok(true)
    }

    async fn create_checkpoint(&self) -> Result<Checkpoint> {
        Ok(Checkpoint {
            id: format!("service-{}", chrono::Utc::now().timestamp()),
            plugin: self.name().to_string(),
            timestamp: chrono::Utc::now().timestamp(),
            state_snapshot: json!({}),
            backend_checkpoint: None,
        })
    }

    async fn rollback(&self, _checkpoint: &Checkpoint) -> Result<()> {
        Ok(())
    }

    fn capabilities(&self) -> PluginCapabilities {
        PluginCapabilities {
            supports_rollback: true,
            supports_checkpoints: true,
            supports_verification: true,
            atomic_operations: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, JsonSchema)]
#[schemars(extend("x-oscal-category" = "service"))]
pub struct ServiceSchemaState {
    pub services: serde_json::Value,
    /// Host service observations, one per exact `{host_id}/{service}`
    /// resource. Identically named services on other hosts or guests never
    /// share an entry, and a stale result never replaces a newer one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_services: Option<std::collections::BTreeMap<String, HostServiceObservation>>,
}

/// The current observation of one host service resource and the admitted
/// operation and policy revisions it came from.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(extend("x-opdbus-exact-json-schema" = true))]
pub struct HostServiceObservation {
    pub host_id: String,
    pub service: String,
    /// The operation whose receipt carried this observation.
    pub operation_id: String,
    /// Ledger order of that operation's admitted request.
    pub request_event_id: u64,
    pub binding_revision: Option<u64>,
    pub resources_revision: Option<u64>,
    pub observed_at: i64,
    /// The provider's own readback for this service only.
    pub status: serde_json::Value,
}

impl HostServiceObservation {
    /// `{host_id}/{service}`: the only key an observation is stored under.
    pub fn key(host_id: &str, service: &str) -> String {
        format!("{host_id}/{service}")
    }

    /// True when `self` came from an earlier admission or older policy than
    /// `newer` and therefore must not replace it.
    pub fn is_superseded_by(&self, newer: &Self) -> bool {
        (self.binding_revision, self.resources_revision, self.request_event_id)
            < (newer.binding_revision, newer.resources_revision, newer.request_event_id)
    }
}

pub(crate) fn service_schema() -> PluginSchema {
    let mut schema = super::schemars_adapter::plugin_schema_from_json(
        "service",
        "2.2.0",
        "Service definition declarations",
        &serde_json::to_value(schemars::schema_for!(ServiceSchemaState)).unwrap(),
    );
    super::schemars_adapter::apply_state_defaults(
        &mut schema,
        &simd_json::serde::to_owned_value(&ServiceSchemaState::default()).unwrap(),
    );

    // Host operations use runit; subsidiary operations use their guest supervisor.
    schema.methods.insert(
        "init".to_string(),
        method_decl_from_schemars_with_output::<InitInput, ServiceInitOutput>(
            "init",
            SideEffect::Mutation,
            false,
            "cap.service.lifecycle.init@v1",
            "mut.service.lifecycle.init@v1",
        ),
    );
    schema.methods.insert(
        "run".to_string(),
        method_decl_from_schemars_with_output::<RunInput, ServiceOperationOutput>(
            "run",
            SideEffect::Mutation,
            false,
            "cap.service.lifecycle.run@v1",
            "mut.service.lifecycle.run@v1",
        ),
    );
    // Host-only: absent from the subsidiary projection, so a guest caller can
    // never route an inspection elsewhere.
    schema.methods.insert(
        "inspect".to_string(),
        method_decl_from_schemars_with_output::<InspectInput, ServiceStatus>(
            "inspect",
            SideEffect::Read,
            true,
            "cap.service.lifecycle.inspect@v1",
            "obs.service.lifecycle.inspect@v1",
        ),
    );
    schema.methods.insert(
        "shutdown".to_string(),
        method_decl_from_schemars_with_output::<ShutdownInput, ServiceOperationOutput>(
            "shutdown",
            SideEffect::Mutation,
            false,
            "cap.service.lifecycle.shutdown@v1",
            "mut.service.lifecycle.shutdown@v1",
        ),
    );

    schema.capabilities.insert(
        "cap.service.lifecycle.init@v1".to_string(),
        CapabilityDecl {
            id: "cap.service.lifecycle.init@v1".to_string(),
            description: "Grants: init.".to_string(),
        },
    );
    schema.capabilities.insert(
        "cap.service.lifecycle.inspect@v1".to_string(),
        CapabilityDecl {
            id: "cap.service.lifecycle.inspect@v1".to_string(),
            description: "Grants: inspect.".to_string(),
        },
    );
    schema.capabilities.insert(
        "cap.service.lifecycle.run@v1".to_string(),
        CapabilityDecl {
            id: "cap.service.lifecycle.run@v1".to_string(),
            description: "Grants: run.".to_string(),
        },
    );
    schema.capabilities.insert(
        "cap.service.lifecycle.shutdown@v1".to_string(),
        CapabilityDecl {
            id: "cap.service.lifecycle.shutdown@v1".to_string(),
            description: "Grants: shutdown.".to_string(),
        },
    );

    schema
}

// Self-registration: the plugin registry discovers this via inventory
// (single source of the catalog; no central dispatch list).
inventory::submit! {
    crate::default_registry::PluginReg::new("service", |_ctx| std::sync::Arc::new(ServicePlugin::new()))
}

// Source-owned Jev field context. Candidate classifications require review.
inventory::submit! {
    op_blob::field_context::PluginFieldContexts {
        plugin_id: "service",
        contract_sha256: "473da4d673a967aaf3435f6f307c9757c60395d7f39d320460c23e163c0be8ad",
        annotations_json: r####"{"version":2,"runs":[{"model":"jev-1.16.0","questions_sha256":"ccbfe5b0f3852cf895b03e49d8f616019e7b471535a6ecde2ba77def254c27a3","date":"2026-12-28"}],"categories":["networking_infrastructure_systems","enumerations_sets_choice","text_markup_structured_content","devops_cloud_sre","identifiers_references","temporal_date_time","coding_vcs_software_architecture"],"types":["enum","service_ref","state","record_ref","duration","name","method_ref","version","timestamp"],"restricted_reasons":[],"labels":[
{"run":0,"secret":["no",40,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_input:init#/methods/init/args"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",40,"schema"],"restricted":"no","targets":["method_input:init#/methods/init/args/additionalProperties"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:init#/methods/init/args/properties/name"]},
{"run":0,"category":1,"type":[0,850],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:init#/methods/init/args/properties/service_type"]},
{"run":0,"secret":["no",50,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_input:inspect#/methods/inspect/args"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_input:inspect#/methods/inspect/args/additionalProperties"]},
{"run":0,"category":0,"type":[1,760],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:inspect#/methods/inspect/args/properties/name"]},
{"run":0,"secret":["no",190,"contents"],"personal":["no",40,"contents"],"restricted":"no","targets":["method_input:run#/methods/run/args"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_input:run#/methods/run/args/additionalProperties"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:run#/methods/run/args/properties/args"]},
{"run":0,"category":2,"secret":["no",30,"model"],"personal":["no",40,"model"],"restricted":"no","targets":["method_input:run#/methods/run/args/properties/args/items"]},
{"run":0,"category":0,"type":[1,770],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:run#/methods/run/args/properties/name"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:shutdown#/methods/shutdown/args"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_input:shutdown#/methods/shutdown/args/additionalProperties"]},
{"run":0,"category":1,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:shutdown#/methods/shutdown/args/properties/force"]},
{"run":0,"category":0,"type":[1,900],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:shutdown#/methods/shutdown/args/properties/name"]},
{"run":0,"secret":["no",170,"contents"],"personal":["no",50,"contents"],"restricted":"no","targets":["method_result:init#/methods/init/returns"]},
{"run":0,"category":1,"type":[0,990],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:init#/methods/init/returns/properties/definition_type"]},
{"run":0,"category":3,"secret":["no",0,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:init#/methods/init/returns/properties/enabled"]},
{"run":0,"category":4,"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:init#/methods/init/returns/properties/name"]},
{"run":0,"secret":["no",120,"contents"],"personal":["no",60,"contents"],"restricted":"no","targets":["method_result:inspect#/methods/inspect/returns"]},
{"run":0,"category":1,"type":[2,740],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:inspect#/methods/inspect/returns/properties/active_state"]},
{"run":0,"category":4,"type":[3,710],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:inspect#/methods/inspect/returns/properties/main_pid"]},
{"run":0,"category":4,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:inspect#/methods/inspect/returns/properties/name"]},
{"run":0,"category":1,"type":[2,850],"secret":["no",30,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:inspect#/methods/inspect/returns/properties/sub_state"]},
{"run":0,"category":5,"type":[4,990],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:inspect#/methods/inspect/returns/properties/up_time"]},
{"run":0,"secret":["no",140,"contents"],"personal":["no",70,"contents"],"restricted":"no","targets":["method_result:run#/methods/run/returns"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:run#/methods/run/returns/$defs/ServiceStatus","method_result:shutdown#/methods/shutdown/returns/$defs/ServiceStatus"]},
{"run":0,"category":1,"type":[2,760],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:run#/methods/run/returns/$defs/ServiceStatus/properties/active_state","method_result:shutdown#/methods/shutdown/returns/$defs/ServiceStatus/properties/active_state"]},
{"run":0,"category":4,"type":[3,730],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:run#/methods/run/returns/$defs/ServiceStatus/properties/main_pid","method_result:shutdown#/methods/shutdown/returns/$defs/ServiceStatus/properties/main_pid"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:run#/methods/run/returns/$defs/ServiceStatus/properties/name","method_result:shutdown#/methods/shutdown/returns/$defs/ServiceStatus/properties/name"]},
{"run":0,"category":1,"type":[2,870],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:run#/methods/run/returns/$defs/ServiceStatus/properties/sub_state","method_result:shutdown#/methods/shutdown/returns/$defs/ServiceStatus/properties/sub_state"]},
{"run":0,"category":5,"type":[4,980],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:run#/methods/run/returns/$defs/ServiceStatus/properties/up_time","method_result:shutdown#/methods/shutdown/returns/$defs/ServiceStatus/properties/up_time"]},
{"run":0,"category":1,"type":[0,920],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:run#/methods/run/returns/properties/disposition"]},
{"run":0,"category":4,"type":[5,880],"secret":["no",20,"model"],"personal":["no",70,"model"],"restricted":"no","targets":["method_result:run#/methods/run/returns/properties/name"]},
{"run":0,"category":6,"type":[6,850],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:run#/methods/run/returns/properties/operation"]},
{"run":0,"category":1,"type":[2,790],"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:run#/methods/run/returns/properties/status"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:run#/methods/run/returns/properties/status/anyOf/0"]},
{"run":0,"category":1,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:run#/methods/run/returns/properties/status/anyOf/1"]},
{"run":0,"secret":["no",50,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_result:shutdown#/methods/shutdown/returns"]},
{"run":0,"category":1,"type":[0,950],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:shutdown#/methods/shutdown/returns/properties/disposition"]},
{"run":0,"category":4,"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:shutdown#/methods/shutdown/returns/properties/name"]},
{"run":0,"category":6,"type":[6,710],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:shutdown#/methods/shutdown/returns/properties/operation"]},
{"run":0,"category":1,"type":[2,840],"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:shutdown#/methods/shutdown/returns/properties/status"]},
{"run":0,"category":1,"type":[2,770],"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:shutdown#/methods/shutdown/returns/properties/status/anyOf/0"]},
{"run":0,"category":1,"secret":["no",0,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:shutdown#/methods/shutdown/returns/properties/status/anyOf/1"]},
{"run":0,"secret":["unresolved",30,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["state#/fields/host_services"]},
{"run":0,"category":0,"secret":["unresolved",40,"contents"],"personal":["unresolved",20,"contents"],"restricted":"unresolved","targets":["state#/fields/host_services/field_type/map"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/host_services/field_type/map/@key"]},
{"run":0,"secret":["unresolved",30,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["state#/fields/host_services/field_type/map/json_schema"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["state#/fields/host_services/field_type/map/json_schema/additionalProperties"]},
{"run":0,"category":4,"type":[7,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/host_services/field_type/map/json_schema/properties/binding_revision"]},
{"run":0,"category":4,"type":[3,830],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/host_services/field_type/map/json_schema/properties/host_id"]},
{"run":0,"category":5,"type":[8,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/host_services/field_type/map/json_schema/properties/observed_at"]},
{"run":0,"category":4,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/host_services/field_type/map/json_schema/properties/operation_id"]},
{"run":0,"category":4,"type":[7,900],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/host_services/field_type/map/json_schema/properties/request_event_id"]},
{"run":0,"category":4,"type":[7,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/host_services/field_type/map/json_schema/properties/resources_revision"]},
{"run":0,"category":0,"type":[1,990],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/host_services/field_type/map/json_schema/properties/service"]},
{"run":0,"category":1,"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"unresolved","targets":["state#/fields/host_services/field_type/map/json_schema/properties/status"]},
{"run":0,"secret":["no",90,"model"],"personal":["no",10,"model"],"restricted":"unresolved","targets":["state#/fields/services"]}
]}"####,
    }
}
// End source-owned Jev field context.
