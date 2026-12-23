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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"application_component","ip":[30,980],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"30a8f377d9b42a6067ec834c523673c7a1d542ad4ff6a7d4f832c54a3c08ffc0","st":[19,900,3],"unstructured":"yes","semantic_type_hint":"enum_discriminator"} */ /// Optional expected native definition type; mismatches prevent enablement.
    #[serde(default)]
    pub service_type: String,
}

/// Run method input - start/running a service
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RunInput {
    /// Service name
    pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"application_component","ip":[90,920],"pii":[180,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"2172957a49c823440d0aa5d0052fc735b0578ef6e45d67a61e85040697a79ed6","st":[3,490,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// The supervisor executes the installed definition. Runtime argument overrides are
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
    /* x-3tched-field-context: {"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_501fd17bf51db5d87b4098e1_structured-v2_456","chunk_sha256":"7217ea2a5e32030375357d9d193f3fc5f7b908637673054a993fd0e500155a52","source_sha256":"315eab4d8dab69940b20f818f476416be8b990eb18233a0e761b3126a53da626","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_501fd17bf51db5d87b4098e1"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"action","source_fingerprint":"e2aa9835d3cd0b32de156b62b0d5c42ad3a62a43f1617d20a6d3b133fbad559d","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ /// Force stop (SIGKILL)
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure","ip":[10,990],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"e4997693ee123adc631d1eca070da191ad78a205e6519f4f51bd5862130c6e61","st":[35,980,3],"unstructured":"yes","semantic_type_hint":"map"} */ /// Host service observations, one per exact `{host_id}/{service}`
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b5ce63deb68c5684a07d3521506f07d6f9154e2d9edaa1698c0fe0f9b3e4932f","st":[57,780,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// The operation whose receipt carried this observation.
    pub operation_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"workflow_operation","ip":[10,1000],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"453982b4c42f74d85c27be5dbd263f6a189b7ce11e7df135619af6d25095d3dc","st":[29,670,3],"unstructured":"no","semantic_type_hint":"index"} */ /// Ledger order of that operation's admitted request.
    pub request_event_id: u64,
    pub binding_revision: Option<u64>,
    pub resources_revision: Option<u64>,
    pub observed_at: i64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"34e770df99d57ead7aa45f63b6723fa95146130d8ab3dea639810154d9af9285","st":[64,950,3],"unstructured":"yes","semantic_type_hint":"status"} */ /// The provider's own readback for this service only.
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
        annotations_json: r####"{
"group#30a8f377d9b42a6067ec834c523673c7a1d542ad4ff6a7d4f832c54a3c08ffc0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"application_component","ip":[30,980],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"30a8f377d9b42a6067ec834c523673c7a1d542ad4ff6a7d4f832c54a3c08ffc0","st":[19,900,3],"unstructured":"yes","targets":["method_input:init#/methods/init/args/properties/service_type"]},
"group#2172957a49c823440d0aa5d0052fc735b0578ef6e45d67a61e85040697a79ed6":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"application_component","ip":[90,920],"pii":[180,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"2172957a49c823440d0aa5d0052fc735b0578ef6e45d67a61e85040697a79ed6","st":[3,490,3],"unstructured":"yes","targets":["method_input:run#/methods/run/args/properties/args"]},
"group#e2aa9835d3cd0b32de156b62b0d5c42ad3a62a43f1617d20a6d3b133fbad559d":{"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_501fd17bf51db5d87b4098e1_structured-v2_456","chunk_sha256":"7217ea2a5e32030375357d9d193f3fc5f7b908637673054a993fd0e500155a52","source_sha256":"315eab4d8dab69940b20f818f476416be8b990eb18233a0e761b3126a53da626","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_501fd17bf51db5d87b4098e1"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"action","source_fingerprint":"e2aa9835d3cd0b32de156b62b0d5c42ad3a62a43f1617d20a6d3b133fbad559d","st":[1,1000,3],"unstructured":"no","targets":["method_input:shutdown#/methods/shutdown/args/properties/force"]},
"group#e4997693ee123adc631d1eca070da191ad78a205e6519f4f51bd5862130c6e61":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure","ip":[10,990],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"e4997693ee123adc631d1eca070da191ad78a205e6519f4f51bd5862130c6e61","st":[35,980,3],"unstructured":"yes","targets":["state#/fields/host_services"]},
"group#b5ce63deb68c5684a07d3521506f07d6f9154e2d9edaa1698c0fe0f9b3e4932f":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b5ce63deb68c5684a07d3521506f07d6f9154e2d9edaa1698c0fe0f9b3e4932f","st":[57,780,3],"unstructured":"yes","targets":["state#/fields/host_services/field_type/map/json_schema/properties/operation_id"]},
"group#453982b4c42f74d85c27be5dbd263f6a189b7ce11e7df135619af6d25095d3dc":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"workflow_operation","ip":[10,1000],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"453982b4c42f74d85c27be5dbd263f6a189b7ce11e7df135619af6d25095d3dc","st":[29,670,3],"unstructured":"no","targets":["state#/fields/host_services/field_type/map/json_schema/properties/request_event_id"]},
"group#34e770df99d57ead7aa45f63b6723fa95146130d8ab3dea639810154d9af9285":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"34e770df99d57ead7aa45f63b6723fa95146130d8ab3dea639810154d9af9285","st":[64,950,3],"unstructured":"yes","targets":["state#/fields/host_services/field_type/map/json_schema/properties/status"]},
"group#eed6451eb25abd09ec1dde4406f6802aad57f0f7c421d8915a3ededc7a8abb98":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"code_schema","ip":[40,960],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"eed6451eb25abd09ec1dde4406f6802aad57f0f7c421d8915a3ededc7a8abb98","st":[35,440,3],"unstructured":"yes","targets":["state#/fields/host_services/field_type/map"]},
"group#f3abc1e0c5630c20afe9a889f64370a7de09e5f14112113321b434856d097aa3":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"structural_metadata","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f3abc1e0c5630c20afe9a889f64370a7de09e5f14112113321b434856d097aa3","st":[66,250,3],"unstructured":"yes","targets":["state#/fields/host_services/field_type/map/@key"]},
"group#24569f76b827d386bf0a13c0679c682915d276c8e3f5650d6edab831d85a9e58":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"infrastructure","ip":[20,980],"pii":[180,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"24569f76b827d386bf0a13c0679c682915d276c8e3f5650d6edab831d85a9e58","st":[65,1000,3],"unstructured":"unresolved","targets":["state#/fields/host_services/field_type/map/json_schema"]},
"group#2bce1c8b15036b7e6a0c58f2906697d69f627b62a4fe82bf1faac48a99a3b918":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"code_schema","ip":[50,960],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2bce1c8b15036b7e6a0c58f2906697d69f627b62a4fe82bf1faac48a99a3b918","st":[58,1000,2],"unstructured":"no","targets":["state#/fields/host_services/field_type/map/json_schema/additionalProperties"]},
"group#919dcdc4523f8b742aad0422642cba904a477c10071d840c33c2f539c36059cf":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"919dcdc4523f8b742aad0422642cba904a477c10071d840c33c2f539c36059cf","st":[76,890,3],"unstructured":"no","targets":["state#/fields/host_services/field_type/map/json_schema/properties/binding_revision"]},
"group#c577c337627c00db572a417267f4754e48e4ca1e96008c9b0a63e2ddd8736b8a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"infrastructure","ip":[10,990],"pii":[150,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c577c337627c00db572a417267f4754e48e4ca1e96008c9b0a63e2ddd8736b8a","st":[57,870,3],"unstructured":"yes","targets":["state#/fields/host_services/field_type/map/json_schema/properties/host_id"]},
"group#7fa400e7109d1e4a24c521bb03be23d8f1c7f7188b87cf766548a65193f412fb":{"direct_pii":"unresolved","domain":"observability","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"7fa400e7109d1e4a24c521bb03be23d8f1c7f7188b87cf766548a65193f412fb","st":[68,910,3],"unstructured":"no","targets":["state#/fields/host_services/field_type/map/json_schema/properties/observed_at"]},
"group#966b0cf101bdcd14f8d3ee3d9ad785f8965263c9f9bfff440b6367af54dc3026":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"966b0cf101bdcd14f8d3ee3d9ad785f8965263c9f9bfff440b6367af54dc3026","st":[76,940,3],"unstructured":"no","targets":["state#/fields/host_services/field_type/map/json_schema/properties/resources_revision"]},
"group#0eded46757c5bf3c2bbcdd94cc2e5c9be9114a7d6cdfeea4932f80f85669fdb1":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"infrastructure","ip":[30,970],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0eded46757c5bf3c2bbcdd94cc2e5c9be9114a7d6cdfeea4932f80f85669fdb1","st":[57,450,3],"unstructured":"yes","targets":["state#/fields/host_services/field_type/map/json_schema/properties/service"]},
"group#6328b81df3ff03589c81002e8761dcacd66d712090e859d1dfeb81d377ea9935":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"application_component","ip":[80,930],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6328b81df3ff03589c81002e8761dcacd66d712090e859d1dfeb81d377ea9935","st":[70,650,3],"unstructured":"yes","targets":["state#/fields/services"]},
"group#728e5f6d744187df83df7706e60b3db7e943af3d3bbe91e92b06a966a11c2379":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"code_schema","ip":[120,890],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"728e5f6d744187df83df7706e60b3db7e943af3d3bbe91e92b06a966a11c2379","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:init#/methods/init/args"]},
"group#2cd6b92979aa7ded723caadb4a3e93eb34709811f3d749aa586d0f837daa44b0":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"code_schema","ip":[80,930],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2cd6b92979aa7ded723caadb4a3e93eb34709811f3d749aa586d0f837daa44b0","st":[58,1000,2],"unstructured":"no","targets":["method_input:init#/methods/init/args/additionalProperties"]},
"group#97352c5f19317d930aa31faf1e9ed0061b9f491f71480777d9ec69ce09993f0b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"code_schema","ip":[50,960],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"97352c5f19317d930aa31faf1e9ed0061b9f491f71480777d9ec69ce09993f0b","st":[57,670,3],"unstructured":"yes","targets":["method_input:init#/methods/init/args/properties/name"]},
"group#1673e9ef98d8e861b617434ebc3ec770a2358485ae839b30e7c78ea1cd9aab02":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"code_schema","ip":[70,940],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1673e9ef98d8e861b617434ebc3ec770a2358485ae839b30e7c78ea1cd9aab02","st":[65,1000,2],"unstructured":"yes","targets":["method_result:init#/methods/init/returns"]},
"group#f3483e40fc48b3d2953c8b74be982cbe926223d214b011e81aa8509ec42d27ab":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"code_schema","ip":[20,980],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f3483e40fc48b3d2953c8b74be982cbe926223d214b011e81aa8509ec42d27ab","st":[19,750,3],"unstructured":"yes","targets":["method_result:init#/methods/init/returns/properties/definition_type"]},
"group#040fb701a6b6af529cf32ba798164d066d0c5f3f57c1ae6f3d1e0037bf3c9cfc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"code_schema","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"040fb701a6b6af529cf32ba798164d066d0c5f3f57c1ae6f3d1e0037bf3c9cfc","st":[1,1000,3],"unstructured":"no","targets":["method_result:init#/methods/init/returns/properties/enabled"]},
"group#ca12b0cf26e8109226d20cf00dc34c12bd9622cc8e27f24643f95fa62548d62e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"code_schema","ip":[40,960],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ca12b0cf26e8109226d20cf00dc34c12bd9622cc8e27f24643f95fa62548d62e","st":[57,510,3],"unstructured":"yes","targets":["method_result:init#/methods/init/returns/properties/name"]},
"group#0dbf97a71f93a3b93094ca276bad3742568e10d3e2fff88360a2456ff4699e5b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"code_schema","ip":[40,970],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0dbf97a71f93a3b93094ca276bad3742568e10d3e2fff88360a2456ff4699e5b","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:inspect#/methods/inspect/args"]},
"group#a65a43e1cdf6447ef92bd360e9114c129971e35c503e351b75995f1756209e41":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"code_schema","ip":[30,970],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a65a43e1cdf6447ef92bd360e9114c129971e35c503e351b75995f1756209e41","st":[58,1000,2],"unstructured":"no","targets":["method_input:inspect#/methods/inspect/args/additionalProperties"]},
"group#e02bec2399b11d725fba4de78e973dbe00cfd6279521c45e5f8d71a9539d06c6":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"infrastructure","ip":[30,980],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e02bec2399b11d725fba4de78e973dbe00cfd6279521c45e5f8d71a9539d06c6","st":[57,780,3],"unstructured":"yes","targets":["method_input:inspect#/methods/inspect/args/properties/name"]},
"group#bcb095a3e505f4b12371972c04b77e7e17808b9be18d778e63616f65ba0ff706":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"code_schema","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bcb095a3e505f4b12371972c04b77e7e17808b9be18d778e63616f65ba0ff706","st":[65,1000,2],"unstructured":"yes","targets":["method_result:inspect#/methods/inspect/returns"]},
"group#1a2449c574c67b34971d45ef6976d26151d3a61e2b022103c0b789874b202e10":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"1a2449c574c67b34971d45ef6976d26151d3a61e2b022103c0b789874b202e10","st":[64,980,3],"unstructured":"yes","targets":["method_result:inspect#/methods/inspect/returns/properties/active_state"]},
"group#f3f2e8222371cafe6d4ebccc13dfc402a65aa8946e5f02b5c9174f390a47fb98":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"infrastructure","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f3f2e8222371cafe6d4ebccc13dfc402a65aa8946e5f02b5c9174f390a47fb98","st":[30,570,3],"unstructured":"no","targets":["method_result:inspect#/methods/inspect/returns/properties/main_pid"]},
"group#25bdaab0f0ed76b98204418c1822ba2f9a9387d7ec288672be3bc3675a081e4e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[20,980],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"25bdaab0f0ed76b98204418c1822ba2f9a9387d7ec288672be3bc3675a081e4e","st":[57,670,3],"unstructured":"yes","targets":["method_result:inspect#/methods/inspect/returns/properties/name"]},
"group#a4b1f030d34b7d51fc0284f51dcf6b37552501f8832798732c628e62f47ff1ee":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"a4b1f030d34b7d51fc0284f51dcf6b37552501f8832798732c628e62f47ff1ee","st":[64,980,3],"unstructured":"yes","targets":["method_result:inspect#/methods/inspect/returns/properties/sub_state"]},
"group#b881ce7714c4a535064cf326b8829897713b3f4140fcb78bea13c3dc9f60663b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":780,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"b881ce7714c4a535064cf326b8829897713b3f4140fcb78bea13c3dc9f60663b","st":[17,860,3],"unstructured":"yes","targets":["method_result:inspect#/methods/inspect/returns/properties/up_time"]},
"group#ba626a08b9a700f29853152e0a400df5df582d2ff6a05eb97450c0ec75042953":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"code_schema","ip":[30,980],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ba626a08b9a700f29853152e0a400df5df582d2ff6a05eb97450c0ec75042953","st":[65,1000,2],"unstructured":"yes","targets":["method_input:run#/methods/run/args"]},
"group#9b9c7613c5a7184771fae443600e33c7b78c737305a692c30affc0f34e0c4965":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"code_schema","ip":[20,980],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9b9c7613c5a7184771fae443600e33c7b78c737305a692c30affc0f34e0c4965","st":[58,1000,2],"unstructured":"no","targets":["method_input:run#/methods/run/args/additionalProperties"]},
"group#9ae2e833f51ac6651246fcaf94b46968237e02729760222dbc8303bed9e344fa":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":240,"context":"code_schema","ip":[40,960],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9ae2e833f51ac6651246fcaf94b46968237e02729760222dbc8303bed9e344fa","st":[66,470,3],"unstructured":"yes","targets":["method_input:run#/methods/run/args/properties/args/items"]},
"group#38b1904531dcc485fa63738362363b375f2ed9c341976820e61d12d8e99a6e65":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"infrastructure","ip":[20,980],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"38b1904531dcc485fa63738362363b375f2ed9c341976820e61d12d8e99a6e65","st":[57,890,3],"unstructured":"yes","targets":["method_input:run#/methods/run/args/properties/name"]},
"group#9f2452875ad3edcaa6ead33e8348c9062e5bbcece3481dbbfb5817a0c81a839f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"code_schema","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9f2452875ad3edcaa6ead33e8348c9062e5bbcece3481dbbfb5817a0c81a839f","st":[65,1000,2],"unstructured":"yes","targets":["method_result:run#/methods/run/returns"]},
"group#942bff1ebaf29b083441dd175785830ba79f6fc7c7c80a3defa27f34ca1595c0":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"code_schema","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"942bff1ebaf29b083441dd175785830ba79f6fc7c7c80a3defa27f34ca1595c0","st":[65,750,3],"unstructured":"unresolved","targets":["method_result:run#/methods/run/returns/$defs/ServiceStatus","method_result:shutdown#/methods/shutdown/returns/$defs/ServiceStatus"]},
"group#8b3f398d9ff1e59cb649bc1866912b8c3fc454204579808c542eba32fe8f4f30":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"code_schema","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"8b3f398d9ff1e59cb649bc1866912b8c3fc454204579808c542eba32fe8f4f30","st":[64,1000,3],"unstructured":"yes","targets":["method_result:run#/methods/run/returns/$defs/ServiceStatus/properties/active_state","method_result:shutdown#/methods/shutdown/returns/$defs/ServiceStatus/properties/active_state"]},
"group#2a1ca4251b369b1a34c91be001dfe7fb01be4c118c7d052b5bbc043d5801357b":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"code_schema","ip":[10,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2a1ca4251b369b1a34c91be001dfe7fb01be4c118c7d052b5bbc043d5801357b","st":[30,750,3],"unstructured":"no","targets":["method_result:run#/methods/run/returns/$defs/ServiceStatus/properties/main_pid","method_result:shutdown#/methods/shutdown/returns/$defs/ServiceStatus/properties/main_pid"]},
"group#7e8040bb8d625a5d23542903df906f5da0b3420cfa1db0d60f1df540a6befa09":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"code_schema","ip":[30,970],"pii":[70,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7e8040bb8d625a5d23542903df906f5da0b3420cfa1db0d60f1df540a6befa09","st":[57,810,3],"unstructured":"yes","targets":["method_result:run#/methods/run/returns/$defs/ServiceStatus/properties/name","method_result:shutdown#/methods/shutdown/returns/$defs/ServiceStatus/properties/name"]},
"group#d09b7d93d2d9435a5ddad9369565d56a2ae682fd3cca4f70c06b7064461901bd":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"d09b7d93d2d9435a5ddad9369565d56a2ae682fd3cca4f70c06b7064461901bd","st":[64,1000,3],"unstructured":"yes","targets":["method_result:run#/methods/run/returns/$defs/ServiceStatus/properties/sub_state","method_result:shutdown#/methods/shutdown/returns/$defs/ServiceStatus/properties/sub_state"]},
"group#d4d81e90cc2cef5d92eab40761d672c1bf76db9a02d12d1667974d7c6e272df4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"code_schema","ip":[10,1000],"pii":[40,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"d4d81e90cc2cef5d92eab40761d672c1bf76db9a02d12d1667974d7c6e272df4","st":[17,600,3],"unstructured":"yes","targets":["method_result:run#/methods/run/returns/$defs/ServiceStatus/properties/up_time","method_result:shutdown#/methods/shutdown/returns/$defs/ServiceStatus/properties/up_time"]},
"group#d02ea1d43ffa7083ff3369542f2fdca44086bd4ecbc0a43d215ea67776811198":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"d02ea1d43ffa7083ff3369542f2fdca44086bd4ecbc0a43d215ea67776811198","st":[64,870,3],"unstructured":"yes","targets":["method_result:run#/methods/run/returns/properties/disposition"]},
"group#b973ab0253f7a6eb1e907341dca80647e9a5064d8589c02ffbada0c6cc476e93":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"infrastructure","ip":[30,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b973ab0253f7a6eb1e907341dca80647e9a5064d8589c02ffbada0c6cc476e93","st":[57,850,3],"unstructured":"yes","targets":["method_result:run#/methods/run/returns/properties/name"]},
"group#7c7112d11dbfd8c73eb801fd3e565104eef2ca18bbd7120b8c3718fbdcfae4d4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"7c7112d11dbfd8c73eb801fd3e565104eef2ca18bbd7120b8c3718fbdcfae4d4","st":[66,460,3],"unstructured":"yes","targets":["method_result:run#/methods/run/returns/properties/operation"]},
"group#7bd41709f22fa59923c43fef52ab6da8d7bc75ec6810c8f205f26c3d050f1b3f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"infrastructure","ip":[20,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"7bd41709f22fa59923c43fef52ab6da8d7bc75ec6810c8f205f26c3d050f1b3f","st":[64,640,3],"unstructured":"unresolved","targets":["method_result:run#/methods/run/returns/properties/status"]},
"group#466ec96af42f07578bb8599cda675efb941824202a7fac6693ce5114806bcb28":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"code_schema","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"466ec96af42f07578bb8599cda675efb941824202a7fac6693ce5114806bcb28","st":[59,1000,2],"unstructured":"unresolved","targets":["method_result:run#/methods/run/returns/properties/status/anyOf/0"]},
"group#4d61c3913f5b6b90625f3ad98c49e82c87a875a35b6c4b4f7bd93ba0ad462e95":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"code_schema","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4d61c3913f5b6b90625f3ad98c49e82c87a875a35b6c4b4f7bd93ba0ad462e95","st":[40,1000,2],"unstructured":"no","targets":["method_result:run#/methods/run/returns/properties/status/anyOf/1"]},
"group#b4e0ee91597c818b6dbd5499d10270292c1605586e764544859171f5442e0e52":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"code_schema","ip":[20,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b4e0ee91597c818b6dbd5499d10270292c1605586e764544859171f5442e0e52","st":[65,1000,2],"unstructured":"no","targets":["method_input:shutdown#/methods/shutdown/args"]},
"group#a83b219d4a31f2ce243012fdf68b6b129b4ce25fefa9a20497c99817c1b72905":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"code_schema","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a83b219d4a31f2ce243012fdf68b6b129b4ce25fefa9a20497c99817c1b72905","st":[58,1000,2],"unstructured":"no","targets":["method_input:shutdown#/methods/shutdown/args/additionalProperties"]},
"group#cc0d4f17f5547f1116a9a4b738e3f45ebb6dbedc87604db4b8a49f69b3aed309":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"code_schema","ip":[20,980],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cc0d4f17f5547f1116a9a4b738e3f45ebb6dbedc87604db4b8a49f69b3aed309","st":[57,940,3],"unstructured":"yes","targets":["method_input:shutdown#/methods/shutdown/args/properties/name"]},
"group#1af6564ba731fb31e4f142d1537947902b6790cb4d527316347541db0d7b8238":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"code_schema","ip":[20,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1af6564ba731fb31e4f142d1537947902b6790cb4d527316347541db0d7b8238","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:shutdown#/methods/shutdown/returns"]},
"group#e13b06c50c3f6d08d02f8e915f621b00bb626eac69ee72ddaf57019dc9824e52":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":240,"context":"workflow_operation","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"e13b06c50c3f6d08d02f8e915f621b00bb626eac69ee72ddaf57019dc9824e52","st":[64,920,3],"unstructured":"yes","targets":["method_result:shutdown#/methods/shutdown/returns/properties/disposition"]},
"group#4ce619851a812e25ed5af5e9d66156c7d1d76c336f50cccd6280243a636b1585":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"application_component","ip":[40,960],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4ce619851a812e25ed5af5e9d66156c7d1d76c336f50cccd6280243a636b1585","st":[57,840,3],"unstructured":"yes","targets":["method_result:shutdown#/methods/shutdown/returns/properties/name"]},
"group#58fe96fd764698da849e29ef2e5e1c53f72eff1b950b2eec695b79c07a39aeba":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"workflow_operation","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"58fe96fd764698da849e29ef2e5e1c53f72eff1b950b2eec695b79c07a39aeba","st":[66,410,3],"unstructured":"yes","targets":["method_result:shutdown#/methods/shutdown/returns/properties/operation"]},
"group#2859643121c39d9730cbfae0c2a18c43678d7ee74d9aa19aced7a017cdd04e72":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":290,"context":"application_component","ip":[20,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"2859643121c39d9730cbfae0c2a18c43678d7ee74d9aa19aced7a017cdd04e72","st":[64,730,3],"unstructured":"unresolved","targets":["method_result:shutdown#/methods/shutdown/returns/properties/status"]},
"group#ea2d0987122a9aa340107071dea19c8c1466188a6b66a4638be3bdc4719a56f0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"code_schema","ip":[20,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"ea2d0987122a9aa340107071dea19c8c1466188a6b66a4638be3bdc4719a56f0","st":[59,1000,2],"unstructured":"no","targets":["method_result:shutdown#/methods/shutdown/returns/properties/status/anyOf/0"]},
"group#87255a181bf2a98bf7daa862f2b9997ec1b5c99160029bb74b5a79cf57d49258":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"code_schema","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"87255a181bf2a98bf7daa862f2b9997ec1b5c99160029bb74b5a79cf57d49258","st":[40,1000,2],"unstructured":"no","targets":["method_result:shutdown#/methods/shutdown/returns/properties/status/anyOf/1"]}
}"####,
    }
}
// End source-owned Jev field context.
