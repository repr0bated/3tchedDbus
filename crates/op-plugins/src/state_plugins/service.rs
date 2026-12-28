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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"application_component","ip":[30,980],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"0e23cdda406876fd2806338c8e3b5bfd557282f1c065b75dcf60091dbf6c5b5a","st":[19,900,3],"unstructured":"yes","semantic_type_hint":"enum_discriminator"} */ /// Optional expected native definition type; mismatches prevent enablement.
    #[serde(default)]
    pub service_type: String,
}

/// Run method input - start/running a service
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RunInput {
    /// Service name
    pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"application_component","ip":[90,920],"pii":[180,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"0801963fd26dea510160f23630a02e776227640baa7c522991435e27990f2254","st":[3,490,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// The supervisor executes the installed definition. Runtime argument overrides are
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
    /* x-3tched-field-context: {"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_501fd17bf51db5d87b4098e1_structured-v2_456","chunk_sha256":"7217ea2a5e32030375357d9d193f3fc5f7b908637673054a993fd0e500155a52","source_sha256":"315eab4d8dab69940b20f818f476416be8b990eb18233a0e761b3126a53da626","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_501fd17bf51db5d87b4098e1"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"action","source_fingerprint":"69857571c976989607a82b39e88ae1bb38c626a99ebbb2c01ecdaf24cd42270e","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ /// Force stop (SIGKILL)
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure","ip":[10,990],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"f4395b7d5fa74dee60f6e35be4ac4711f954bab73b5299642ffe20e454315288","st":[35,980,3],"unstructured":"yes","semantic_type_hint":"map"} */ /// Host service observations, one per exact `{host_id}/{service}`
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bc681bab925d74335a53d7e37d50df5d805e9934449f1b124a794828375f5581","st":[57,780,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// The operation whose receipt carried this observation.
    pub operation_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"workflow_operation","ip":[10,1000],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bfcb1ae35c96f9357af2e6bb59c2b6f931dbebf0f59ffbf4a8a97ee7ea1af9da","st":[29,670,3],"unstructured":"no","semantic_type_hint":"index"} */ /// Ledger order of that operation's admitted request.
    pub request_event_id: u64,
    pub binding_revision: Option<u64>,
    pub resources_revision: Option<u64>,
    pub observed_at: i64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"c6f3cca372a1949cde36f621600ecd8a13a9ddac2c1835c470e86d8c98ec2923","st":[64,950,3],"unstructured":"yes","semantic_type_hint":"status"} */ /// The provider's own readback for this service only.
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
"group#0e23cdda406876fd2806338c8e3b5bfd557282f1c065b75dcf60091dbf6c5b5a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"application_component","ip":[30,980],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"0e23cdda406876fd2806338c8e3b5bfd557282f1c065b75dcf60091dbf6c5b5a","st":[19,900,3],"unstructured":"yes","targets":["method_input:init#/methods/init/args/properties/service_type"]},
"group#0801963fd26dea510160f23630a02e776227640baa7c522991435e27990f2254":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"application_component","ip":[90,920],"pii":[180,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"0801963fd26dea510160f23630a02e776227640baa7c522991435e27990f2254","st":[3,490,3],"unstructured":"yes","targets":["method_input:run#/methods/run/args/properties/args"]},
"group#69857571c976989607a82b39e88ae1bb38c626a99ebbb2c01ecdaf24cd42270e":{"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_501fd17bf51db5d87b4098e1_structured-v2_456","chunk_sha256":"7217ea2a5e32030375357d9d193f3fc5f7b908637673054a993fd0e500155a52","source_sha256":"315eab4d8dab69940b20f818f476416be8b990eb18233a0e761b3126a53da626","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_501fd17bf51db5d87b4098e1"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"action","source_fingerprint":"69857571c976989607a82b39e88ae1bb38c626a99ebbb2c01ecdaf24cd42270e","st":[1,1000,3],"unstructured":"no","targets":["method_input:shutdown#/methods/shutdown/args/properties/force"]},
"group#f4395b7d5fa74dee60f6e35be4ac4711f954bab73b5299642ffe20e454315288":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure","ip":[10,990],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"f4395b7d5fa74dee60f6e35be4ac4711f954bab73b5299642ffe20e454315288","st":[35,980,3],"unstructured":"yes","targets":["state#/fields/host_services"]},
"group#bc681bab925d74335a53d7e37d50df5d805e9934449f1b124a794828375f5581":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bc681bab925d74335a53d7e37d50df5d805e9934449f1b124a794828375f5581","st":[57,780,3],"unstructured":"yes","targets":["state#/fields/host_services/field_type/map/json_schema/properties/operation_id"]},
"group#bfcb1ae35c96f9357af2e6bb59c2b6f931dbebf0f59ffbf4a8a97ee7ea1af9da":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"workflow_operation","ip":[10,1000],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bfcb1ae35c96f9357af2e6bb59c2b6f931dbebf0f59ffbf4a8a97ee7ea1af9da","st":[29,670,3],"unstructured":"no","targets":["state#/fields/host_services/field_type/map/json_schema/properties/request_event_id"]},
"group#c6f3cca372a1949cde36f621600ecd8a13a9ddac2c1835c470e86d8c98ec2923":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"c6f3cca372a1949cde36f621600ecd8a13a9ddac2c1835c470e86d8c98ec2923","st":[64,950,3],"unstructured":"yes","targets":["state#/fields/host_services/field_type/map/json_schema/properties/status"]},
"group#cb55a2904abc728d0447cb425bf91651d9f8cdc97fd3530bf3ef8e3b131f1543":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"code_schema","ip":[40,960],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"cb55a2904abc728d0447cb425bf91651d9f8cdc97fd3530bf3ef8e3b131f1543","st":[35,440,3],"unstructured":"yes","targets":["state#/fields/host_services/field_type/map"]},
"group#2e683d60107e34cd8fa1c8a789b1790584f0279c7efad7e14bcb0a7e68db235b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"structural_metadata","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2e683d60107e34cd8fa1c8a789b1790584f0279c7efad7e14bcb0a7e68db235b","st":[66,250,3],"unstructured":"yes","targets":["state#/fields/host_services/field_type/map/@key"]},
"group#9a2545ea92b044d3de783c1c3600285f2bf3cb198aaa8c8e6967f3e157b2e37e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"infrastructure","ip":[20,980],"pii":[180,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"9a2545ea92b044d3de783c1c3600285f2bf3cb198aaa8c8e6967f3e157b2e37e","st":[65,1000,3],"unstructured":"unresolved","targets":["state#/fields/host_services/field_type/map/json_schema"]},
"group#921cc361c3ed5784f1e51d90b5cfb4785a2a6d4d0da99d55ba50c07e3172dcac":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"code_schema","ip":[50,960],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"921cc361c3ed5784f1e51d90b5cfb4785a2a6d4d0da99d55ba50c07e3172dcac","st":[58,1000,2],"unstructured":"no","targets":["state#/fields/host_services/field_type/map/json_schema/additionalProperties"]},
"group#5d3488d8197868a4f08f7c3ccfe37856f134b0aeb8dc54a25c930a5db7eae58d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5d3488d8197868a4f08f7c3ccfe37856f134b0aeb8dc54a25c930a5db7eae58d","st":[76,890,3],"unstructured":"no","targets":["state#/fields/host_services/field_type/map/json_schema/properties/binding_revision"]},
"group#e370cac2542b9a392ce9ef43f9136197738ed6f47419a09954525b84a5ef7e14":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"infrastructure","ip":[10,990],"pii":[150,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e370cac2542b9a392ce9ef43f9136197738ed6f47419a09954525b84a5ef7e14","st":[57,870,3],"unstructured":"yes","targets":["state#/fields/host_services/field_type/map/json_schema/properties/host_id"]},
"group#4e0d5f8a871b5ee8c98da5604e174b40d085f1b618e73a332b8f2a14d4b99d13":{"direct_pii":"unresolved","domain":"observability","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"4e0d5f8a871b5ee8c98da5604e174b40d085f1b618e73a332b8f2a14d4b99d13","st":[68,910,3],"unstructured":"no","targets":["state#/fields/host_services/field_type/map/json_schema/properties/observed_at"]},
"group#779ad0b38e1ebf669f805b42b00bdcab7fd29bfd847718368f3a618e8f8b4f29":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"779ad0b38e1ebf669f805b42b00bdcab7fd29bfd847718368f3a618e8f8b4f29","st":[76,940,3],"unstructured":"no","targets":["state#/fields/host_services/field_type/map/json_schema/properties/resources_revision"]},
"group#48892784e3e5b2ab22ddc00ed93f98c5cc98b3a8fa0a4a5513deeaed7d63538c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"infrastructure","ip":[30,970],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"48892784e3e5b2ab22ddc00ed93f98c5cc98b3a8fa0a4a5513deeaed7d63538c","st":[57,450,3],"unstructured":"yes","targets":["state#/fields/host_services/field_type/map/json_schema/properties/service"]},
"group#547690edd61febbc067e05d986fbae656caa1bffb352560a32dbd82f8aef5a3c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"application_component","ip":[80,930],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"547690edd61febbc067e05d986fbae656caa1bffb352560a32dbd82f8aef5a3c","st":[70,650,3],"unstructured":"yes","targets":["state#/fields/services"]},
"group#688213fabe981f586469caa26ffaed86aa272602c51052ce1770caa4ae2040bf":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"code_schema","ip":[120,890],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"688213fabe981f586469caa26ffaed86aa272602c51052ce1770caa4ae2040bf","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:init#/methods/init/args"]},
"group#b200ecb615c0828fc5488b74dc8918089d72d9b6a741efcf0cd2e03effb21337":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"code_schema","ip":[80,930],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b200ecb615c0828fc5488b74dc8918089d72d9b6a741efcf0cd2e03effb21337","st":[58,1000,2],"unstructured":"no","targets":["method_input:init#/methods/init/args/additionalProperties"]},
"group#d43f922eef5eae8ab1e95eb7c421ff02461860e8aad9f49e8bf7ca388f7ff187":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"code_schema","ip":[50,960],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d43f922eef5eae8ab1e95eb7c421ff02461860e8aad9f49e8bf7ca388f7ff187","st":[57,670,3],"unstructured":"yes","targets":["method_input:init#/methods/init/args/properties/name"]},
"group#9e12b9efad3e02fe2a022d01e4a9f2c0917c4e56fd0a866d6e5001dc62fcc2dd":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"code_schema","ip":[70,940],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9e12b9efad3e02fe2a022d01e4a9f2c0917c4e56fd0a866d6e5001dc62fcc2dd","st":[65,1000,2],"unstructured":"yes","targets":["method_result:init#/methods/init/returns"]},
"group#8cbf8bfba54423a706f0d931dca9d3c45e75714174b63430c41d7d964d7f9cec":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"code_schema","ip":[20,980],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8cbf8bfba54423a706f0d931dca9d3c45e75714174b63430c41d7d964d7f9cec","st":[19,750,3],"unstructured":"yes","targets":["method_result:init#/methods/init/returns/properties/definition_type"]},
"group#6d4f7bad2569a3d114aa61b2b03c8bce35bfe55b7d182c6f5941b897c9338d64":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"code_schema","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6d4f7bad2569a3d114aa61b2b03c8bce35bfe55b7d182c6f5941b897c9338d64","st":[1,1000,3],"unstructured":"no","targets":["method_result:init#/methods/init/returns/properties/enabled"]},
"group#f342ca3a58bc497a43f030f85c5f56c73bbbe7bd3ab05a90d12ee9e6f10df82f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"code_schema","ip":[40,960],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f342ca3a58bc497a43f030f85c5f56c73bbbe7bd3ab05a90d12ee9e6f10df82f","st":[57,510,3],"unstructured":"yes","targets":["method_result:init#/methods/init/returns/properties/name"]},
"group#a6eca6f998eec0f8c43e9c2645e2551cbf5226711c956a92603f54cdc1aa46d1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"code_schema","ip":[40,970],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a6eca6f998eec0f8c43e9c2645e2551cbf5226711c956a92603f54cdc1aa46d1","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:inspect#/methods/inspect/args"]},
"group#69c4b54714585f87d58ec092ea892b59859267da2497f8ef4e603c4db74015d1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"code_schema","ip":[30,970],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"69c4b54714585f87d58ec092ea892b59859267da2497f8ef4e603c4db74015d1","st":[58,1000,2],"unstructured":"no","targets":["method_input:inspect#/methods/inspect/args/additionalProperties"]},
"group#5b4f9f1e7a171a82411628ffbf51852d3936a2732b4bc9b25c8275d3f85d702f":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"infrastructure","ip":[30,980],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5b4f9f1e7a171a82411628ffbf51852d3936a2732b4bc9b25c8275d3f85d702f","st":[57,780,3],"unstructured":"yes","targets":["method_input:inspect#/methods/inspect/args/properties/name"]},
"group#9e545e89f9571f53b66f21efa829606a19376d7c4c969c4063460712285cac4a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"code_schema","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9e545e89f9571f53b66f21efa829606a19376d7c4c969c4063460712285cac4a","st":[65,1000,2],"unstructured":"yes","targets":["method_result:inspect#/methods/inspect/returns"]},
"group#306ac9edc37c6e91fae3fc2ec3a6b2e6d54562cfce80874ca9c8e771a8e779ee":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"306ac9edc37c6e91fae3fc2ec3a6b2e6d54562cfce80874ca9c8e771a8e779ee","st":[64,980,3],"unstructured":"yes","targets":["method_result:inspect#/methods/inspect/returns/properties/active_state"]},
"group#779b7afc4cd4d6d61b751873b0f65bc2903ae629af397d3a477b7f3d18dd88de":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"infrastructure","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"779b7afc4cd4d6d61b751873b0f65bc2903ae629af397d3a477b7f3d18dd88de","st":[30,570,3],"unstructured":"no","targets":["method_result:inspect#/methods/inspect/returns/properties/main_pid"]},
"group#7a6c20a9e31e264f62859ec710e9d3e489b7f2b324f020aee179dc02d1550a7b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[20,980],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"7a6c20a9e31e264f62859ec710e9d3e489b7f2b324f020aee179dc02d1550a7b","st":[57,670,3],"unstructured":"yes","targets":["method_result:inspect#/methods/inspect/returns/properties/name"]},
"group#83c4203ec78ee4aa5d699544d2b9a417dd1c2dca367d7f715fa1bf1d1e92a444":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"83c4203ec78ee4aa5d699544d2b9a417dd1c2dca367d7f715fa1bf1d1e92a444","st":[64,980,3],"unstructured":"yes","targets":["method_result:inspect#/methods/inspect/returns/properties/sub_state"]},
"group#dd51813cd619138a43215829e22caae3ce5af61f11c05574d39b0165324d9998":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":780,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"dd51813cd619138a43215829e22caae3ce5af61f11c05574d39b0165324d9998","st":[17,860,3],"unstructured":"yes","targets":["method_result:inspect#/methods/inspect/returns/properties/up_time"]},
"group#f57ebc24b361fff607970d5a1c8208b1afe25ef94c008406a7cc02428903ba99":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"code_schema","ip":[30,980],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f57ebc24b361fff607970d5a1c8208b1afe25ef94c008406a7cc02428903ba99","st":[65,1000,2],"unstructured":"yes","targets":["method_input:run#/methods/run/args"]},
"group#e3ab6a801815cc9df7e82630dc228f3ec3cc3a30c3a5a7ed362a7b1cf1e30070":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"code_schema","ip":[20,980],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e3ab6a801815cc9df7e82630dc228f3ec3cc3a30c3a5a7ed362a7b1cf1e30070","st":[58,1000,2],"unstructured":"no","targets":["method_input:run#/methods/run/args/additionalProperties"]},
"group#bb06737a43d137ec0dbe5124a0bdc0a657f62f9eed6bdd7769466d30241c5701":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":240,"context":"code_schema","ip":[40,960],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bb06737a43d137ec0dbe5124a0bdc0a657f62f9eed6bdd7769466d30241c5701","st":[66,470,3],"unstructured":"yes","targets":["method_input:run#/methods/run/args/properties/args/items"]},
"group#d2a318fad0fbc6b62dab0b217f93dd839e0a9eab353002404e04dddf26a4d468":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"infrastructure","ip":[20,980],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d2a318fad0fbc6b62dab0b217f93dd839e0a9eab353002404e04dddf26a4d468","st":[57,890,3],"unstructured":"yes","targets":["method_input:run#/methods/run/args/properties/name"]},
"group#2d183d13c9a65cefc34f5c86432004f17ece67770fac735e609ea7562e2b2159":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"code_schema","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2d183d13c9a65cefc34f5c86432004f17ece67770fac735e609ea7562e2b2159","st":[65,1000,2],"unstructured":"yes","targets":["method_result:run#/methods/run/returns"]},
"group#b0aa5d66411f71e59781ee27d932ef2a7287c8a3b322189af922aaafde16d788":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"code_schema","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b0aa5d66411f71e59781ee27d932ef2a7287c8a3b322189af922aaafde16d788","st":[65,750,3],"unstructured":"unresolved","targets":["method_result:run#/methods/run/returns/$defs/ServiceStatus","method_result:shutdown#/methods/shutdown/returns/$defs/ServiceStatus"]},
"group#a53b28dd507720239e3b00d78e4864639089e5d4107222bc546c786849f99a99":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"code_schema","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"a53b28dd507720239e3b00d78e4864639089e5d4107222bc546c786849f99a99","st":[64,1000,3],"unstructured":"yes","targets":["method_result:run#/methods/run/returns/$defs/ServiceStatus/properties/active_state","method_result:shutdown#/methods/shutdown/returns/$defs/ServiceStatus/properties/active_state"]},
"group#67baeb371f9ba6932c47c7c1e5db36749b828a46c4759f3a8fe4895c9c3521cf":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"code_schema","ip":[10,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"67baeb371f9ba6932c47c7c1e5db36749b828a46c4759f3a8fe4895c9c3521cf","st":[30,750,3],"unstructured":"no","targets":["method_result:run#/methods/run/returns/$defs/ServiceStatus/properties/main_pid","method_result:shutdown#/methods/shutdown/returns/$defs/ServiceStatus/properties/main_pid"]},
"group#ed2df1e2367a954cdaec3addda747063b659bda77472e9358558cd28f2183a3a":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"code_schema","ip":[30,970],"pii":[70,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ed2df1e2367a954cdaec3addda747063b659bda77472e9358558cd28f2183a3a","st":[57,810,3],"unstructured":"yes","targets":["method_result:run#/methods/run/returns/$defs/ServiceStatus/properties/name","method_result:shutdown#/methods/shutdown/returns/$defs/ServiceStatus/properties/name"]},
"group#c92bb698e56256c9e694752bf0355b62d9b09c667fa6652513c12146efefede1":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"c92bb698e56256c9e694752bf0355b62d9b09c667fa6652513c12146efefede1","st":[64,1000,3],"unstructured":"yes","targets":["method_result:run#/methods/run/returns/$defs/ServiceStatus/properties/sub_state","method_result:shutdown#/methods/shutdown/returns/$defs/ServiceStatus/properties/sub_state"]},
"group#5a0ca04d5f53aa078e00b8c079bf8f8ba3cbb296a6474de7c2bc38207ac05fa5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"code_schema","ip":[10,1000],"pii":[40,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"5a0ca04d5f53aa078e00b8c079bf8f8ba3cbb296a6474de7c2bc38207ac05fa5","st":[17,600,3],"unstructured":"yes","targets":["method_result:run#/methods/run/returns/$defs/ServiceStatus/properties/up_time","method_result:shutdown#/methods/shutdown/returns/$defs/ServiceStatus/properties/up_time"]},
"group#e2acb787a5ef8f1a516a853b66a0d68f4519a4bf1eb43651fd1edc0ad5bce2b3":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"e2acb787a5ef8f1a516a853b66a0d68f4519a4bf1eb43651fd1edc0ad5bce2b3","st":[64,870,3],"unstructured":"yes","targets":["method_result:run#/methods/run/returns/properties/disposition"]},
"group#dc24a0f7cacd380180906b6f8fe5f0f5acecb59ea7005e127eb081186ca30db4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"infrastructure","ip":[30,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dc24a0f7cacd380180906b6f8fe5f0f5acecb59ea7005e127eb081186ca30db4","st":[57,850,3],"unstructured":"yes","targets":["method_result:run#/methods/run/returns/properties/name"]},
"group#98462e073107cf2525acf75c4ea89f223454332183a8a62868c212a1cd09043c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"98462e073107cf2525acf75c4ea89f223454332183a8a62868c212a1cd09043c","st":[66,460,3],"unstructured":"yes","targets":["method_result:run#/methods/run/returns/properties/operation"]},
"group#3c170accfb166a057926eaf109aa838d7dbe7b333a5fa72bc466263c93e2ee01":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"infrastructure","ip":[20,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"3c170accfb166a057926eaf109aa838d7dbe7b333a5fa72bc466263c93e2ee01","st":[64,640,3],"unstructured":"unresolved","targets":["method_result:run#/methods/run/returns/properties/status"]},
"group#3ff78237d66900fc630e0f512ae902e6419d90ad98cf42432e2d2cbb74a6fffc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"code_schema","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3ff78237d66900fc630e0f512ae902e6419d90ad98cf42432e2d2cbb74a6fffc","st":[59,1000,2],"unstructured":"unresolved","targets":["method_result:run#/methods/run/returns/properties/status/anyOf/0"]},
"group#b1fc186c0d4bdf2ec383c3848fb9cc12b0bbdd452a7f1df292d1b9ccc5270076":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"code_schema","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b1fc186c0d4bdf2ec383c3848fb9cc12b0bbdd452a7f1df292d1b9ccc5270076","st":[40,1000,2],"unstructured":"no","targets":["method_result:run#/methods/run/returns/properties/status/anyOf/1"]},
"group#c5809cebee7ab004592a610107d973a2d5cf8e3cc88c06350a84738adf682fa9":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"code_schema","ip":[20,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c5809cebee7ab004592a610107d973a2d5cf8e3cc88c06350a84738adf682fa9","st":[65,1000,2],"unstructured":"no","targets":["method_input:shutdown#/methods/shutdown/args"]},
"group#9efb9b5a688cedf4f16a4b00f191b49ed2b679ad714830e5aa0083b43c6265bc":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"code_schema","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9efb9b5a688cedf4f16a4b00f191b49ed2b679ad714830e5aa0083b43c6265bc","st":[58,1000,2],"unstructured":"no","targets":["method_input:shutdown#/methods/shutdown/args/additionalProperties"]},
"group#55a536c94fccbc83068ad5c3afb44fd0860dbd6ce5c534dc49dcb87a69d355e6":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"code_schema","ip":[20,980],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"55a536c94fccbc83068ad5c3afb44fd0860dbd6ce5c534dc49dcb87a69d355e6","st":[57,940,3],"unstructured":"yes","targets":["method_input:shutdown#/methods/shutdown/args/properties/name"]},
"group#dc7b8277d927bbc24907e628bea4e5a3e0c80e43dc278c2a009230390aca28e0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"code_schema","ip":[20,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"dc7b8277d927bbc24907e628bea4e5a3e0c80e43dc278c2a009230390aca28e0","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:shutdown#/methods/shutdown/returns"]},
"group#6820122d4c1464af0214ea9a0481699cd62c72264a0fd069e45338c0497f2dd9":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":240,"context":"workflow_operation","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"6820122d4c1464af0214ea9a0481699cd62c72264a0fd069e45338c0497f2dd9","st":[64,920,3],"unstructured":"yes","targets":["method_result:shutdown#/methods/shutdown/returns/properties/disposition"]},
"group#da631442b5b5977ddadad5e5f05c1e950a99a89ed07997f1ad86171edcb082c6":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"application_component","ip":[40,960],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"da631442b5b5977ddadad5e5f05c1e950a99a89ed07997f1ad86171edcb082c6","st":[57,840,3],"unstructured":"yes","targets":["method_result:shutdown#/methods/shutdown/returns/properties/name"]},
"group#e8f7f221f852e74ec95a0672c5e921cb36cd86fcab7ed790742f05562da5f561":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"workflow_operation","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"e8f7f221f852e74ec95a0672c5e921cb36cd86fcab7ed790742f05562da5f561","st":[66,410,3],"unstructured":"yes","targets":["method_result:shutdown#/methods/shutdown/returns/properties/operation"]},
"group#b9656da75bd75fba9d0f3ebaccb18d6c713be252450bcb4d32088df6eb87d416":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":290,"context":"application_component","ip":[20,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"b9656da75bd75fba9d0f3ebaccb18d6c713be252450bcb4d32088df6eb87d416","st":[64,730,3],"unstructured":"unresolved","targets":["method_result:shutdown#/methods/shutdown/returns/properties/status"]},
"group#0a28752793aa66f0943d72de0fe2c9ce8e960890f0d90d0256325915c353fc52":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"code_schema","ip":[20,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"0a28752793aa66f0943d72de0fe2c9ce8e960890f0d90d0256325915c353fc52","st":[59,1000,2],"unstructured":"no","targets":["method_result:shutdown#/methods/shutdown/returns/properties/status/anyOf/0"]},
"group#bffc20f36562b988ad48cc63ab9981cc648fbaf189cc2104d27880cf3206fa42":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"code_schema","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"bffc20f36562b988ad48cc63ab9981cc648fbaf189cc2104d27880cf3206fa42","st":[40,1000,2],"unstructured":"no","targets":["method_result:shutdown#/methods/shutdown/returns/properties/status/anyOf/1"]}
}"####,
    }
}
// End source-owned Jev field context.
