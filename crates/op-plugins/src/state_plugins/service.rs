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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"6ef39a545e82e588481da221b633d47279a73089d4bc240f4e9418f6403aaab1","unstructured":"yes"} */ /// Optional expected native definition type; mismatches prevent enablement.
    #[serde(default)]
    pub service_type: String,
}

/// Run method input - start/running a service
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RunInput {
    /// Service name
    pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"31c6d5494ec2a6d62d7f578d8bf0774e4ce652e4f233750f9786db5198dd2e9b","unstructured":"yes"} */ /// The supervisor executes the installed definition. Runtime argument overrides are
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
    /* x-3tched-field-context: {"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_501fd17bf51db5d87b4098e1_structured-v2_456","chunk_sha256":"7217ea2a5e32030375357d9d193f3fc5f7b908637673054a993fd0e500155a52","source_sha256":"315eab4d8dab69940b20f818f476416be8b990eb18233a0e761b3126a53da626","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_501fd17bf51db5d87b4098e1"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"action","source_fingerprint":"cce6c395b340b2aab54fba5cdee1c69f90f41cef73247e97616762ea4bf9ab3a","unstructured":"no"} */ /// Force stop (SIGKILL)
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"53d79469ae3656c60310313adb314aea7b61a19aa68f410c118629f9987a1110","unstructured":"yes"} */ /// Host service observations, one per exact `{host_id}/{service}`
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ef92aea1b11729235daf777f1dec6fe92f29c0f76ddc48e668e5a013534bdc34","unstructured":"yes"} */ /// The operation whose receipt carried this observation.
    pub operation_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f38cf280ef0959b7288463381e02677e0aae00bf4988940c3fb63ae475ec8e03","unstructured":"no"} */ /// Ledger order of that operation's admitted request.
    pub request_event_id: u64,
    pub binding_revision: Option<u64>,
    pub resources_revision: Option<u64>,
    pub observed_at: i64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"e331ead1eaf8c29b4fdc44ea4f8e0dd9c901a789de7bbe032c43e4a7c80b34a2","unstructured":"yes"} */ /// The provider's own readback for this service only.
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
"group#6ef39a545e82e588481da221b633d47279a73089d4bc240f4e9418f6403aaab1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"6ef39a545e82e588481da221b633d47279a73089d4bc240f4e9418f6403aaab1","unstructured":"yes","targets":["method_input:init#/methods/init/args/properties/service_type"]},
"group#31c6d5494ec2a6d62d7f578d8bf0774e4ce652e4f233750f9786db5198dd2e9b":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"31c6d5494ec2a6d62d7f578d8bf0774e4ce652e4f233750f9786db5198dd2e9b","unstructured":"yes","targets":["method_input:run#/methods/run/args/properties/args"]},
"group#cce6c395b340b2aab54fba5cdee1c69f90f41cef73247e97616762ea4bf9ab3a":{"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_501fd17bf51db5d87b4098e1_structured-v2_456","chunk_sha256":"7217ea2a5e32030375357d9d193f3fc5f7b908637673054a993fd0e500155a52","source_sha256":"315eab4d8dab69940b20f818f476416be8b990eb18233a0e761b3126a53da626","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_501fd17bf51db5d87b4098e1"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"action","source_fingerprint":"cce6c395b340b2aab54fba5cdee1c69f90f41cef73247e97616762ea4bf9ab3a","unstructured":"no","targets":["method_input:shutdown#/methods/shutdown/args/properties/force"]},
"group#53d79469ae3656c60310313adb314aea7b61a19aa68f410c118629f9987a1110":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"53d79469ae3656c60310313adb314aea7b61a19aa68f410c118629f9987a1110","unstructured":"yes","targets":["state#/fields/host_services"]},
"group#ef92aea1b11729235daf777f1dec6fe92f29c0f76ddc48e668e5a013534bdc34":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ef92aea1b11729235daf777f1dec6fe92f29c0f76ddc48e668e5a013534bdc34","unstructured":"yes","targets":["state#/fields/host_services/field_type/map/json_schema/properties/operation_id"]},
"group#f38cf280ef0959b7288463381e02677e0aae00bf4988940c3fb63ae475ec8e03":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f38cf280ef0959b7288463381e02677e0aae00bf4988940c3fb63ae475ec8e03","unstructured":"no","targets":["state#/fields/host_services/field_type/map/json_schema/properties/request_event_id"]},
"group#e331ead1eaf8c29b4fdc44ea4f8e0dd9c901a789de7bbe032c43e4a7c80b34a2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"e331ead1eaf8c29b4fdc44ea4f8e0dd9c901a789de7bbe032c43e4a7c80b34a2","unstructured":"yes","targets":["state#/fields/host_services/field_type/map/json_schema/properties/status"]},
"group#3869b18615b6d43ce3c3540dcca3f98870cdce65fcc949d22f926668cd3c25d0":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3869b18615b6d43ce3c3540dcca3f98870cdce65fcc949d22f926668cd3c25d0","unstructured":"yes","targets":["state#/fields/host_services/field_type/map"]},
"group#7c88a475db07f91c334a62342a65cbfc4c9478387fec4eceb5644abf1323dd88":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7c88a475db07f91c334a62342a65cbfc4c9478387fec4eceb5644abf1323dd88","unstructured":"yes","targets":["state#/fields/host_services/field_type/map/@key"]},
"group#f2161fc7deb941d4790b0b7f2443d951c3d279a2c0c774ded736c54caf90305b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"f2161fc7deb941d4790b0b7f2443d951c3d279a2c0c774ded736c54caf90305b","unstructured":"unresolved","targets":["state#/fields/host_services/field_type/map/json_schema"]},
"group#5fbba64e0e00da8bb04e531cdb692f15c7a68f23d32395c4959122c8836fd749":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5fbba64e0e00da8bb04e531cdb692f15c7a68f23d32395c4959122c8836fd749","unstructured":"no","targets":["state#/fields/host_services/field_type/map/json_schema/additionalProperties"]},
"group#dfd60e663406271316a246db3c89e116d5546a5ab39083f8b31c8a6faef71766":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dfd60e663406271316a246db3c89e116d5546a5ab39083f8b31c8a6faef71766","unstructured":"no","targets":["state#/fields/host_services/field_type/map/json_schema/properties/binding_revision"]},
"group#3c720400dcca3df6ca7c657c2c7d814222b13d56721712fbeaf2c8c805fdafc1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3c720400dcca3df6ca7c657c2c7d814222b13d56721712fbeaf2c8c805fdafc1","unstructured":"yes","targets":["state#/fields/host_services/field_type/map/json_schema/properties/host_id"]},
"group#ffc7e73ff899b0df0c2ad525c3b4ad4c4ae9a3128869c03d34008f71253e91eb":{"direct_pii":"unresolved","domain":"observability","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"ffc7e73ff899b0df0c2ad525c3b4ad4c4ae9a3128869c03d34008f71253e91eb","unstructured":"no","targets":["state#/fields/host_services/field_type/map/json_schema/properties/observed_at"]},
"group#9e4da4c6679e421e1604668e4d5877e6056050def103d04a3ce8bae959d975c3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9e4da4c6679e421e1604668e4d5877e6056050def103d04a3ce8bae959d975c3","unstructured":"no","targets":["state#/fields/host_services/field_type/map/json_schema/properties/resources_revision"]},
"group#a4d3defa57ad5a48243cc70ea09dd02efa901f71ca3698d0863528041c62b968":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a4d3defa57ad5a48243cc70ea09dd02efa901f71ca3698d0863528041c62b968","unstructured":"yes","targets":["state#/fields/host_services/field_type/map/json_schema/properties/service"]},
"group#e2c0ae801aceb944449ce4371969594fd68252e8be0ce574259cfa8875b7f2f1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e2c0ae801aceb944449ce4371969594fd68252e8be0ce574259cfa8875b7f2f1","unstructured":"yes","targets":["state#/fields/services"]},
"group#2b3432dc60cb7eede0f968b8a662470a19e201b2830e3a8b4808c73a4c2d7e42":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2b3432dc60cb7eede0f968b8a662470a19e201b2830e3a8b4808c73a4c2d7e42","unstructured":"unresolved","targets":["method_input:init#/methods/init/args"]},
"group#2277dc08c63d6f8e0525a11a64fe0c36c09808628b95f484e7761b2a39db9a3d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2277dc08c63d6f8e0525a11a64fe0c36c09808628b95f484e7761b2a39db9a3d","unstructured":"no","targets":["method_input:init#/methods/init/args/additionalProperties"]},
"group#da1ee0c4d739f8290b986713ba204f97b79bbe2cdb10a4ba6740d23bfddf21f9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"da1ee0c4d739f8290b986713ba204f97b79bbe2cdb10a4ba6740d23bfddf21f9","unstructured":"yes","targets":["method_input:init#/methods/init/args/properties/name"]},
"group#8f57080427f3195c9c9b5797b0e5eb8025d90bd5559fe75cbc59bbabeec265e9":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8f57080427f3195c9c9b5797b0e5eb8025d90bd5559fe75cbc59bbabeec265e9","unstructured":"yes","targets":["method_result:init#/methods/init/returns"]},
"group#e46713c317e4ec7805624ac3ef4abc1a5186860162f752ef83888f76d491b608":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e46713c317e4ec7805624ac3ef4abc1a5186860162f752ef83888f76d491b608","unstructured":"yes","targets":["method_result:init#/methods/init/returns/properties/definition_type"]},
"group#cf9d5f33e5053e5edfc1fdef8915a58682e0a78599ddccedb0ab9c21bdc5ab57":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cf9d5f33e5053e5edfc1fdef8915a58682e0a78599ddccedb0ab9c21bdc5ab57","unstructured":"no","targets":["method_result:init#/methods/init/returns/properties/enabled"]},
"group#0b002fef1ec0580b5c97eb140bbeac3556868099ae1358034c115e2b54dbed7c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0b002fef1ec0580b5c97eb140bbeac3556868099ae1358034c115e2b54dbed7c","unstructured":"yes","targets":["method_result:init#/methods/init/returns/properties/name"]},
"group#25a969e115247746ce94e58af59c9c4beae2f8b9d8919e6254fd2d0ed93d63b2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"25a969e115247746ce94e58af59c9c4beae2f8b9d8919e6254fd2d0ed93d63b2","unstructured":"unresolved","targets":["method_input:inspect#/methods/inspect/args"]},
"group#2ed2cf01f9b8a48097ce1d579e4a324937b5cd5242375f76840b4a770dee1f25":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2ed2cf01f9b8a48097ce1d579e4a324937b5cd5242375f76840b4a770dee1f25","unstructured":"no","targets":["method_input:inspect#/methods/inspect/args/additionalProperties"]},
"group#e1d64367320d667362f362624b9ce513b699a31536fbc738ef6e7ab1cef044e9":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e1d64367320d667362f362624b9ce513b699a31536fbc738ef6e7ab1cef044e9","unstructured":"yes","targets":["method_input:inspect#/methods/inspect/args/properties/name"]},
"group#8621b34101fb62134a80d3a9eb1348d0dca7f75d4d3597a1b3a838cde7ea1ac1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8621b34101fb62134a80d3a9eb1348d0dca7f75d4d3597a1b3a838cde7ea1ac1","unstructured":"yes","targets":["method_result:inspect#/methods/inspect/returns"]},
"group#6cf0fc5fc37fd7632057465c55f9183d899dd4f03660fbb32e27bf2ceeaf182f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"6cf0fc5fc37fd7632057465c55f9183d899dd4f03660fbb32e27bf2ceeaf182f","unstructured":"yes","targets":["method_result:inspect#/methods/inspect/returns/properties/active_state"]},
"group#9fea95bc8ed3025974b7c315e17973d329ff7c94029a1f47f13051116fe1fa54":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9fea95bc8ed3025974b7c315e17973d329ff7c94029a1f47f13051116fe1fa54","unstructured":"no","targets":["method_result:inspect#/methods/inspect/returns/properties/main_pid"]},
"group#da3b98d4c22a1b415e559ff88bcec42eefcc1bc29414376d91b8b6a9a70e7cdd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"da3b98d4c22a1b415e559ff88bcec42eefcc1bc29414376d91b8b6a9a70e7cdd","unstructured":"yes","targets":["method_result:inspect#/methods/inspect/returns/properties/name"]},
"group#073132ff5e353e2fd3db3f118d815f75fcce09e1a1c011600845637778fee718":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"073132ff5e353e2fd3db3f118d815f75fcce09e1a1c011600845637778fee718","unstructured":"yes","targets":["method_result:inspect#/methods/inspect/returns/properties/sub_state"]},
"group#86c5ee8f188eec20490b02085a63dca46b7383e79910a27b1c2b799306242aa3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"86c5ee8f188eec20490b02085a63dca46b7383e79910a27b1c2b799306242aa3","unstructured":"yes","targets":["method_result:inspect#/methods/inspect/returns/properties/up_time"]},
"group#6cf34485a2e93c3ada46914974eed1bf840df2e07fca04de6695742f0533ca52":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6cf34485a2e93c3ada46914974eed1bf840df2e07fca04de6695742f0533ca52","unstructured":"yes","targets":["method_input:run#/methods/run/args"]},
"group#78d32fce71ef84ce9ed1ce6214848d981221da907d76565a390409c391f5c5f0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"78d32fce71ef84ce9ed1ce6214848d981221da907d76565a390409c391f5c5f0","unstructured":"no","targets":["method_input:run#/methods/run/args/additionalProperties"]},
"group#a755e36d4d94463a3a24bd3a73524958ac5c0c9212c16256805a461ba94dec2f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a755e36d4d94463a3a24bd3a73524958ac5c0c9212c16256805a461ba94dec2f","unstructured":"yes","targets":["method_input:run#/methods/run/args/properties/args/items"]},
"group#64bff909fd2d47e647b95a1ec68cc6ac86bbc798f40b1a10bd4d661f2e191a85":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"64bff909fd2d47e647b95a1ec68cc6ac86bbc798f40b1a10bd4d661f2e191a85","unstructured":"yes","targets":["method_input:run#/methods/run/args/properties/name"]},
"group#2eb36e387962837f8b3717c1ed5c60c89c06766626215c1b72bd1aaf630dbc3c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2eb36e387962837f8b3717c1ed5c60c89c06766626215c1b72bd1aaf630dbc3c","unstructured":"yes","targets":["method_result:run#/methods/run/returns"]},
"group#02d914994d57c31885714356952db070957ebbd7665fcd53bf14f7ef0245747d":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"02d914994d57c31885714356952db070957ebbd7665fcd53bf14f7ef0245747d","unstructured":"unresolved","targets":["method_result:run#/methods/run/returns/$defs/ServiceStatus","method_result:shutdown#/methods/shutdown/returns/$defs/ServiceStatus"]},
"group#868284a86c707da389b3b6ffa21b0149af96309bd873efa3edfe3a82fb7d259d":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"868284a86c707da389b3b6ffa21b0149af96309bd873efa3edfe3a82fb7d259d","unstructured":"yes","targets":["method_result:run#/methods/run/returns/$defs/ServiceStatus/properties/active_state","method_result:shutdown#/methods/shutdown/returns/$defs/ServiceStatus/properties/active_state"]},
"group#21e30ecc4436f8fffdcca0abd64a5f04e2d8f9df70bf4f0b00ad8a6cdcd14360":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"21e30ecc4436f8fffdcca0abd64a5f04e2d8f9df70bf4f0b00ad8a6cdcd14360","unstructured":"no","targets":["method_result:run#/methods/run/returns/$defs/ServiceStatus/properties/main_pid","method_result:shutdown#/methods/shutdown/returns/$defs/ServiceStatus/properties/main_pid"]},
"group#d99caa5c340e77281115f68e6c13a958f81c922255bab2942017a5f906034f94":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d99caa5c340e77281115f68e6c13a958f81c922255bab2942017a5f906034f94","unstructured":"yes","targets":["method_result:run#/methods/run/returns/$defs/ServiceStatus/properties/name","method_result:shutdown#/methods/shutdown/returns/$defs/ServiceStatus/properties/name"]},
"group#007253e0928c28777e162f2e8807eed890f0ad4b7ce254260e8ff7b61f80c429":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"007253e0928c28777e162f2e8807eed890f0ad4b7ce254260e8ff7b61f80c429","unstructured":"yes","targets":["method_result:run#/methods/run/returns/$defs/ServiceStatus/properties/sub_state","method_result:shutdown#/methods/shutdown/returns/$defs/ServiceStatus/properties/sub_state"]},
"group#34d4d6e740350ad0645c9469c8eb803908a1f2bcfb421514ad162c8a3a90fe28":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"34d4d6e740350ad0645c9469c8eb803908a1f2bcfb421514ad162c8a3a90fe28","unstructured":"yes","targets":["method_result:run#/methods/run/returns/$defs/ServiceStatus/properties/up_time","method_result:shutdown#/methods/shutdown/returns/$defs/ServiceStatus/properties/up_time"]},
"group#f362d1bf9b6885085f213f5a4c1b9ec3fac4cb9b198b3f548c16d4fcbf724b93":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"f362d1bf9b6885085f213f5a4c1b9ec3fac4cb9b198b3f548c16d4fcbf724b93","unstructured":"yes","targets":["method_result:run#/methods/run/returns/properties/disposition"]},
"group#7ed188879cde2bb5bcd110fb6685856301f8e9cc1132d7ab28b55155d7cc142a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7ed188879cde2bb5bcd110fb6685856301f8e9cc1132d7ab28b55155d7cc142a","unstructured":"yes","targets":["method_result:run#/methods/run/returns/properties/name"]},
"group#5d1de07821272c32f4055fc6aa0aa59d85cb937dcf68df9dc4d34f9a3fb4e55d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"5d1de07821272c32f4055fc6aa0aa59d85cb937dcf68df9dc4d34f9a3fb4e55d","unstructured":"yes","targets":["method_result:run#/methods/run/returns/properties/operation"]},
"group#7361d97c67b576e558948d47706a1c5c5d021b4e2ae23d487ee237d761a18a9a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"7361d97c67b576e558948d47706a1c5c5d021b4e2ae23d487ee237d761a18a9a","unstructured":"unresolved","targets":["method_result:run#/methods/run/returns/properties/status"]},
"group#310bf89aae20ad0384aba6962ddc3ff62eae9cd7630fce535c003da79956f6cf":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"310bf89aae20ad0384aba6962ddc3ff62eae9cd7630fce535c003da79956f6cf","unstructured":"unresolved","targets":["method_result:run#/methods/run/returns/properties/status/anyOf/0"]},
"group#9e02fcb998bc9866a8a1d26cb973b1bf00a006b17d1270530c18354e2ec700c9":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9e02fcb998bc9866a8a1d26cb973b1bf00a006b17d1270530c18354e2ec700c9","unstructured":"no","targets":["method_result:run#/methods/run/returns/properties/status/anyOf/1"]},
"group#1a2648f7b78bb60e05c2b8055badfe2251df3ee6cd0c24a126f6e9047d013954":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1a2648f7b78bb60e05c2b8055badfe2251df3ee6cd0c24a126f6e9047d013954","unstructured":"no","targets":["method_input:shutdown#/methods/shutdown/args"]},
"group#6ce6fd0e36720dbec170fa3444a3df94c0756004e5e002a050d1ad1acb709072":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6ce6fd0e36720dbec170fa3444a3df94c0756004e5e002a050d1ad1acb709072","unstructured":"no","targets":["method_input:shutdown#/methods/shutdown/args/additionalProperties"]},
"group#dbbf10dd53c5ae00986bbb2cc09eb662f595d85702d4b97a2d40baa4edc8c022":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dbbf10dd53c5ae00986bbb2cc09eb662f595d85702d4b97a2d40baa4edc8c022","unstructured":"yes","targets":["method_input:shutdown#/methods/shutdown/args/properties/name"]},
"group#9a0347bfc8392e61cf506544ab60b6af39c1697b5f11829cca63667d1c06f4cb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9a0347bfc8392e61cf506544ab60b6af39c1697b5f11829cca63667d1c06f4cb","unstructured":"unresolved","targets":["method_result:shutdown#/methods/shutdown/returns"]},
"group#a24c2bfe1d19dfa6d425eb78d29d9b3a65f5f5c76af9f2dbd86796840e30d668":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"a24c2bfe1d19dfa6d425eb78d29d9b3a65f5f5c76af9f2dbd86796840e30d668","unstructured":"yes","targets":["method_result:shutdown#/methods/shutdown/returns/properties/disposition"]},
"group#ee53d07b2e2236f9fc79a87bc0c0eccc967624f3f7ff1d4582347b40e4c8c2a5":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ee53d07b2e2236f9fc79a87bc0c0eccc967624f3f7ff1d4582347b40e4c8c2a5","unstructured":"yes","targets":["method_result:shutdown#/methods/shutdown/returns/properties/name"]},
"group#deb4bafca534740573e9132008291c275b5005756a18286269da5454cfd4fee4":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"deb4bafca534740573e9132008291c275b5005756a18286269da5454cfd4fee4","unstructured":"yes","targets":["method_result:shutdown#/methods/shutdown/returns/properties/operation"]},
"group#656c953651da7684e897288d2c58394e09aa549eff5c874a84d417918abb0a79":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"656c953651da7684e897288d2c58394e09aa549eff5c874a84d417918abb0a79","unstructured":"unresolved","targets":["method_result:shutdown#/methods/shutdown/returns/properties/status"]},
"group#d6651a436b57c020df6c7c551350706b7549674555254eeed20403fe0be986c6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"d6651a436b57c020df6c7c551350706b7549674555254eeed20403fe0be986c6","unstructured":"no","targets":["method_result:shutdown#/methods/shutdown/returns/properties/status/anyOf/0"]},
"group#45b5315d8e627a67bdf7ed5ced477c72c4d423f9f9a76f80773cd355ccf50d1e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"45b5315d8e627a67bdf7ed5ced477c72c4d423f9f9a76f80773cd355ccf50d1e","unstructured":"no","targets":["method_result:shutdown#/methods/shutdown/returns/properties/status/anyOf/1"]}
}"####,
    }
}
// End source-owned Jev field context.
