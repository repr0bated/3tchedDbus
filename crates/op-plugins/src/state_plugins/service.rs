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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"application_component","ip":[30,980],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"ab485d5f33eb8ea1f1e10aa12c97e244e763d1f97527fe4964c231938145ab86","unstructured":"yes"} */ /// Optional expected native definition type; mismatches prevent enablement.
    #[serde(default)]
    pub service_type: String,
}

/// Run method input - start/running a service
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RunInput {
    /// Service name
    pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"application_component","ip":[90,920],"pii":[180,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"31a3283fc9e0670886f8a6fccbbf8c34a662d2bcb106c092ff4019d1be174c03","unstructured":"yes"} */ /// The supervisor executes the installed definition. Runtime argument overrides are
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure","ip":[10,990],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"d3985168a56b47f11da12fc866e7520438ae67584dfbeb83d976fd140fce2923","unstructured":"yes"} */ /// Host service observations, one per exact `{host_id}/{service}`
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"13fde7feda7103c640b8cd20d43616e184d131e4739abce52068d5e8a2e85525","unstructured":"yes"} */ /// The operation whose receipt carried this observation.
    pub operation_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"workflow_operation","ip":[10,1000],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"34cad04a8eec670c9dcf919c3a212703a447ecf5badc677693b48e0b3b622438","unstructured":"no"} */ /// Ledger order of that operation's admitted request.
    pub request_event_id: u64,
    pub binding_revision: Option<u64>,
    pub resources_revision: Option<u64>,
    pub observed_at: i64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"fff38deafb48a9f0a8231c62d62b67680d44139ba97a31fd5a79be57cb18d97b","unstructured":"yes"} */ /// The provider's own readback for this service only.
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
"group#ab485d5f33eb8ea1f1e10aa12c97e244e763d1f97527fe4964c231938145ab86":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"application_component","ip":[30,980],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"ab485d5f33eb8ea1f1e10aa12c97e244e763d1f97527fe4964c231938145ab86","unstructured":"yes","targets":["method_input:init#/methods/init/args/properties/service_type"]},
"group#31a3283fc9e0670886f8a6fccbbf8c34a662d2bcb106c092ff4019d1be174c03":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"application_component","ip":[90,920],"pii":[180,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"31a3283fc9e0670886f8a6fccbbf8c34a662d2bcb106c092ff4019d1be174c03","unstructured":"yes","targets":["method_input:run#/methods/run/args/properties/args"]},
"group#cce6c395b340b2aab54fba5cdee1c69f90f41cef73247e97616762ea4bf9ab3a":{"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_501fd17bf51db5d87b4098e1_structured-v2_456","chunk_sha256":"7217ea2a5e32030375357d9d193f3fc5f7b908637673054a993fd0e500155a52","source_sha256":"315eab4d8dab69940b20f818f476416be8b990eb18233a0e761b3126a53da626","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_501fd17bf51db5d87b4098e1"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"action","source_fingerprint":"cce6c395b340b2aab54fba5cdee1c69f90f41cef73247e97616762ea4bf9ab3a","unstructured":"no","targets":["method_input:shutdown#/methods/shutdown/args/properties/force"]},
"group#d3985168a56b47f11da12fc866e7520438ae67584dfbeb83d976fd140fce2923":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure","ip":[10,990],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"d3985168a56b47f11da12fc866e7520438ae67584dfbeb83d976fd140fce2923","unstructured":"yes","targets":["state#/fields/host_services"]},
"group#13fde7feda7103c640b8cd20d43616e184d131e4739abce52068d5e8a2e85525":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"13fde7feda7103c640b8cd20d43616e184d131e4739abce52068d5e8a2e85525","unstructured":"yes","targets":["state#/fields/host_services/field_type/map/json_schema/properties/operation_id"]},
"group#34cad04a8eec670c9dcf919c3a212703a447ecf5badc677693b48e0b3b622438":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"workflow_operation","ip":[10,1000],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"34cad04a8eec670c9dcf919c3a212703a447ecf5badc677693b48e0b3b622438","unstructured":"no","targets":["state#/fields/host_services/field_type/map/json_schema/properties/request_event_id"]},
"group#fff38deafb48a9f0a8231c62d62b67680d44139ba97a31fd5a79be57cb18d97b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"fff38deafb48a9f0a8231c62d62b67680d44139ba97a31fd5a79be57cb18d97b","unstructured":"yes","targets":["state#/fields/host_services/field_type/map/json_schema/properties/status"]},
"group#c16cb65d900e8a72c486d361d6d6f5806376d2d990c943d349c976a2a4687cce":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"code_schema","ip":[40,960],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c16cb65d900e8a72c486d361d6d6f5806376d2d990c943d349c976a2a4687cce","unstructured":"yes","targets":["state#/fields/host_services/field_type/map"]},
"group#e8cdafaf788ffffc2b9b8b1bac0aab5a73b9113cbed293f332ea2200be244c7b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"structural_metadata","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e8cdafaf788ffffc2b9b8b1bac0aab5a73b9113cbed293f332ea2200be244c7b","unstructured":"yes","targets":["state#/fields/host_services/field_type/map/@key"]},
"group#475142ea494703b4dabc2890ac1d7fe1c90f6525497c6ad4e85c69fee2deac16":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"infrastructure","ip":[20,980],"pii":[180,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"475142ea494703b4dabc2890ac1d7fe1c90f6525497c6ad4e85c69fee2deac16","unstructured":"unresolved","targets":["state#/fields/host_services/field_type/map/json_schema"]},
"group#14e5d80d96fb4c946d9b327124343463765eb0709ba4121fe3ee0e44a417a3b7":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"code_schema","ip":[50,960],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"14e5d80d96fb4c946d9b327124343463765eb0709ba4121fe3ee0e44a417a3b7","unstructured":"no","targets":["state#/fields/host_services/field_type/map/json_schema/additionalProperties"]},
"group#3c18bc30df586f48a28e28ea520a3e97bd009a5f6a74c1df08352fdae60a0c8a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3c18bc30df586f48a28e28ea520a3e97bd009a5f6a74c1df08352fdae60a0c8a","unstructured":"no","targets":["state#/fields/host_services/field_type/map/json_schema/properties/binding_revision"]},
"group#6462e6a2921e7b598646eb5f58b13aaf559e93843e7d5b3544c5dc0a5eb81a68":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"infrastructure","ip":[10,990],"pii":[150,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6462e6a2921e7b598646eb5f58b13aaf559e93843e7d5b3544c5dc0a5eb81a68","unstructured":"yes","targets":["state#/fields/host_services/field_type/map/json_schema/properties/host_id"]},
"group#8534c3ac7d42e18339694417a6f5b926d3db5299079c627fd44bd8f03e142c6a":{"direct_pii":"unresolved","domain":"observability","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"8534c3ac7d42e18339694417a6f5b926d3db5299079c627fd44bd8f03e142c6a","unstructured":"no","targets":["state#/fields/host_services/field_type/map/json_schema/properties/observed_at"]},
"group#a12b9828e1ac26a9046c37089b022294a7d9d951e874a55fe7ea040b97201428":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a12b9828e1ac26a9046c37089b022294a7d9d951e874a55fe7ea040b97201428","unstructured":"no","targets":["state#/fields/host_services/field_type/map/json_schema/properties/resources_revision"]},
"group#7a5a4ed0043aa8fc1cd605078f39819668cc89d08e6b2ec2fd55115739c91a8d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"infrastructure","ip":[30,970],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7a5a4ed0043aa8fc1cd605078f39819668cc89d08e6b2ec2fd55115739c91a8d","unstructured":"yes","targets":["state#/fields/host_services/field_type/map/json_schema/properties/service"]},
"group#18b7308b408db90e4e5901716edd2588c0df2aee110446191405ef8895cb9e1e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"application_component","ip":[80,930],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"18b7308b408db90e4e5901716edd2588c0df2aee110446191405ef8895cb9e1e","unstructured":"yes","targets":["state#/fields/services"]},
"group#3726ad75ce9ab906d65373a190ea2a1e6bb4b4f6c8978ac4851025b0ff005b60":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"code_schema","ip":[120,890],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3726ad75ce9ab906d65373a190ea2a1e6bb4b4f6c8978ac4851025b0ff005b60","unstructured":"unresolved","targets":["method_input:init#/methods/init/args"]},
"group#b45e25014aea2caa43367c7e0310c1c6dce5dee751d09f2f5c44896ab8d17399":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"code_schema","ip":[80,930],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b45e25014aea2caa43367c7e0310c1c6dce5dee751d09f2f5c44896ab8d17399","unstructured":"no","targets":["method_input:init#/methods/init/args/additionalProperties"]},
"group#01bc31522a772a63ae917b959ed07d0d772b5fbdeb264f61d831a688a59f0bba":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"code_schema","ip":[50,960],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"01bc31522a772a63ae917b959ed07d0d772b5fbdeb264f61d831a688a59f0bba","unstructured":"yes","targets":["method_input:init#/methods/init/args/properties/name"]},
"group#d4241d07500342881ab805bb628a09963828260a4271216bd5e06fd7f9f0f328":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"code_schema","ip":[70,940],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d4241d07500342881ab805bb628a09963828260a4271216bd5e06fd7f9f0f328","unstructured":"yes","targets":["method_result:init#/methods/init/returns"]},
"group#c1a6eea92016ff7ab1126dd5e792ff5dfa07f4746bf3da1eeddcab2e24957a37":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"code_schema","ip":[20,980],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c1a6eea92016ff7ab1126dd5e792ff5dfa07f4746bf3da1eeddcab2e24957a37","unstructured":"yes","targets":["method_result:init#/methods/init/returns/properties/definition_type"]},
"group#4df6195513173f8097a8a0a6bb5605b9eae572d3d67203bc8101b33f8c43db17":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"code_schema","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4df6195513173f8097a8a0a6bb5605b9eae572d3d67203bc8101b33f8c43db17","unstructured":"no","targets":["method_result:init#/methods/init/returns/properties/enabled"]},
"group#3f6dce5f761f910de8ec30948eb46e45b9a5a4e3bf6576af0e542581d9bc4ee0":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"code_schema","ip":[40,960],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3f6dce5f761f910de8ec30948eb46e45b9a5a4e3bf6576af0e542581d9bc4ee0","unstructured":"yes","targets":["method_result:init#/methods/init/returns/properties/name"]},
"group#a42225607b19abbb1880c3d716a9758d07fa4a386a298a4d5f49cf2ea48f4f2b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"code_schema","ip":[40,970],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a42225607b19abbb1880c3d716a9758d07fa4a386a298a4d5f49cf2ea48f4f2b","unstructured":"unresolved","targets":["method_input:inspect#/methods/inspect/args"]},
"group#bdce64bb2837a089de17e57f1dd6fcd1d911bac347be378f973ceb03cca26445":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"code_schema","ip":[30,970],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bdce64bb2837a089de17e57f1dd6fcd1d911bac347be378f973ceb03cca26445","unstructured":"no","targets":["method_input:inspect#/methods/inspect/args/additionalProperties"]},
"group#9d7cc772299fa6dfe2960ce36bf638e8b0ddf1321355f064e054bd32aa264769":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"infrastructure","ip":[30,980],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9d7cc772299fa6dfe2960ce36bf638e8b0ddf1321355f064e054bd32aa264769","unstructured":"yes","targets":["method_input:inspect#/methods/inspect/args/properties/name"]},
"group#ebf0ce867d4495a113e802c1189e8adf57924662c9ba5efd2cdc3a1e19f33ee5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"code_schema","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ebf0ce867d4495a113e802c1189e8adf57924662c9ba5efd2cdc3a1e19f33ee5","unstructured":"yes","targets":["method_result:inspect#/methods/inspect/returns"]},
"group#9b6909b76db740e59466033431afa75812c103cb58b753e925f5a8bf6d55b430":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"9b6909b76db740e59466033431afa75812c103cb58b753e925f5a8bf6d55b430","unstructured":"yes","targets":["method_result:inspect#/methods/inspect/returns/properties/active_state"]},
"group#71d060fb2e96da4ae1861dcc4fa554dc78cf3920d8ca00bf2cc7351d7dcab2a1":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"infrastructure","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"71d060fb2e96da4ae1861dcc4fa554dc78cf3920d8ca00bf2cc7351d7dcab2a1","unstructured":"no","targets":["method_result:inspect#/methods/inspect/returns/properties/main_pid"]},
"group#72919b82d2d6bb9023b982494fdf32faf38e1c951b3c4903d7dc95f73e1af934":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[20,980],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"72919b82d2d6bb9023b982494fdf32faf38e1c951b3c4903d7dc95f73e1af934","unstructured":"yes","targets":["method_result:inspect#/methods/inspect/returns/properties/name"]},
"group#40bd0e50a2fdb1c812b146631610843773037afbdd6ae2500632c977436c82c3":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"40bd0e50a2fdb1c812b146631610843773037afbdd6ae2500632c977436c82c3","unstructured":"yes","targets":["method_result:inspect#/methods/inspect/returns/properties/sub_state"]},
"group#3a9204dccbce57e3066f150c76ff42df6653ed9672145779144c9cd9e909c00d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":780,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"3a9204dccbce57e3066f150c76ff42df6653ed9672145779144c9cd9e909c00d","unstructured":"yes","targets":["method_result:inspect#/methods/inspect/returns/properties/up_time"]},
"group#d49e9a27a4db94e18e549a3310442075c21160c8315c10997800e6a992f64488":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"code_schema","ip":[30,980],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d49e9a27a4db94e18e549a3310442075c21160c8315c10997800e6a992f64488","unstructured":"yes","targets":["method_input:run#/methods/run/args"]},
"group#f513f0a1605154a7d18117347ef9413addb3e949bd3a2df5acb227fa3f63b94f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"code_schema","ip":[20,980],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f513f0a1605154a7d18117347ef9413addb3e949bd3a2df5acb227fa3f63b94f","unstructured":"no","targets":["method_input:run#/methods/run/args/additionalProperties"]},
"group#bcf6e8c09acbae99cb38603bf69a94e9341a446fa18b8102a1e9728af7af4653":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":240,"context":"code_schema","ip":[40,960],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bcf6e8c09acbae99cb38603bf69a94e9341a446fa18b8102a1e9728af7af4653","unstructured":"yes","targets":["method_input:run#/methods/run/args/properties/args/items"]},
"group#323a481dd81e03627fd7a2f0fe18e457af63dd839dde7d28d95d54a668d05383":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"infrastructure","ip":[20,980],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"323a481dd81e03627fd7a2f0fe18e457af63dd839dde7d28d95d54a668d05383","unstructured":"yes","targets":["method_input:run#/methods/run/args/properties/name"]},
"group#8805f61269e9c3938897d840ef173a24cb7b6cae6a532b053d1e58408302b4a1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"code_schema","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8805f61269e9c3938897d840ef173a24cb7b6cae6a532b053d1e58408302b4a1","unstructured":"yes","targets":["method_result:run#/methods/run/returns"]},
"group#b335e0a6b51921a26bac4bee7e76b8ec247b0aac2d997114d6e0ed3b55f1e3ca":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"code_schema","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b335e0a6b51921a26bac4bee7e76b8ec247b0aac2d997114d6e0ed3b55f1e3ca","unstructured":"unresolved","targets":["method_result:run#/methods/run/returns/$defs/ServiceStatus","method_result:shutdown#/methods/shutdown/returns/$defs/ServiceStatus"]},
"group#ef7e166e1600b14c8b4cd77cdb9f9a2ff9ff00364b0ac58fe1fea74fdc43fecd":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"code_schema","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"ef7e166e1600b14c8b4cd77cdb9f9a2ff9ff00364b0ac58fe1fea74fdc43fecd","unstructured":"yes","targets":["method_result:run#/methods/run/returns/$defs/ServiceStatus/properties/active_state","method_result:shutdown#/methods/shutdown/returns/$defs/ServiceStatus/properties/active_state"]},
"group#544aa268a0c9f1ea3560815c8d355c745715e9556cca3231d23f2268de5a3695":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"code_schema","ip":[10,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"544aa268a0c9f1ea3560815c8d355c745715e9556cca3231d23f2268de5a3695","unstructured":"no","targets":["method_result:run#/methods/run/returns/$defs/ServiceStatus/properties/main_pid","method_result:shutdown#/methods/shutdown/returns/$defs/ServiceStatus/properties/main_pid"]},
"group#c63ff2b9796e9fce9561d84f4f3504e73b5ce2af99071437d14c7b58abde7062":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"code_schema","ip":[30,970],"pii":[70,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c63ff2b9796e9fce9561d84f4f3504e73b5ce2af99071437d14c7b58abde7062","unstructured":"yes","targets":["method_result:run#/methods/run/returns/$defs/ServiceStatus/properties/name","method_result:shutdown#/methods/shutdown/returns/$defs/ServiceStatus/properties/name"]},
"group#34dd47f9bfe4cddd00095c71d3eb52f1f7fb3beb694174d384f257effaebe35e":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"34dd47f9bfe4cddd00095c71d3eb52f1f7fb3beb694174d384f257effaebe35e","unstructured":"yes","targets":["method_result:run#/methods/run/returns/$defs/ServiceStatus/properties/sub_state","method_result:shutdown#/methods/shutdown/returns/$defs/ServiceStatus/properties/sub_state"]},
"group#ab3b56d7435ec16cb308bdd601e71b0e26ad1af4aa3c50ebac7261e0281a44a4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"code_schema","ip":[10,1000],"pii":[40,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"ab3b56d7435ec16cb308bdd601e71b0e26ad1af4aa3c50ebac7261e0281a44a4","unstructured":"yes","targets":["method_result:run#/methods/run/returns/$defs/ServiceStatus/properties/up_time","method_result:shutdown#/methods/shutdown/returns/$defs/ServiceStatus/properties/up_time"]},
"group#cf0d6932f6f208ab7e4e5dd216a9704975dd515f9ed9d1dc7bb636295621bfc4":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"cf0d6932f6f208ab7e4e5dd216a9704975dd515f9ed9d1dc7bb636295621bfc4","unstructured":"yes","targets":["method_result:run#/methods/run/returns/properties/disposition"]},
"group#9a42a8c6addcc50cfa4c74989c50a9642164fdcb7381cd06e650f10888669bff":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"infrastructure","ip":[30,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9a42a8c6addcc50cfa4c74989c50a9642164fdcb7381cd06e650f10888669bff","unstructured":"yes","targets":["method_result:run#/methods/run/returns/properties/name"]},
"group#87999ce64ee591aa6aaaa3f79a5718e13db3cd66f2a4099706963911584dc671":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"87999ce64ee591aa6aaaa3f79a5718e13db3cd66f2a4099706963911584dc671","unstructured":"yes","targets":["method_result:run#/methods/run/returns/properties/operation"]},
"group#f9ce845fb01a8cac6e4aab7a99dd0938380f57d44b86ef2ed9c73f5c9684d4dc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"infrastructure","ip":[20,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"f9ce845fb01a8cac6e4aab7a99dd0938380f57d44b86ef2ed9c73f5c9684d4dc","unstructured":"unresolved","targets":["method_result:run#/methods/run/returns/properties/status"]},
"group#f3e4435dd1b5e29f93806f34987044c6cd2937a4e86cfc0e4c4d427419da02c1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"code_schema","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f3e4435dd1b5e29f93806f34987044c6cd2937a4e86cfc0e4c4d427419da02c1","unstructured":"unresolved","targets":["method_result:run#/methods/run/returns/properties/status/anyOf/0"]},
"group#0b1f0687c3dfac49eb4d666c11845085285d1d0309c5b060e6f247bcae28c952":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"code_schema","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0b1f0687c3dfac49eb4d666c11845085285d1d0309c5b060e6f247bcae28c952","unstructured":"no","targets":["method_result:run#/methods/run/returns/properties/status/anyOf/1"]},
"group#b29d4cfc09c193ad4d667aff296956f3656db1e899d64dab6a05b1e3a74515cc":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"code_schema","ip":[20,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b29d4cfc09c193ad4d667aff296956f3656db1e899d64dab6a05b1e3a74515cc","unstructured":"no","targets":["method_input:shutdown#/methods/shutdown/args"]},
"group#7fd3a78820ad8746344cc09929e1c7b9fee52ead3d95782ef061e5b9376d7ea4":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"code_schema","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7fd3a78820ad8746344cc09929e1c7b9fee52ead3d95782ef061e5b9376d7ea4","unstructured":"no","targets":["method_input:shutdown#/methods/shutdown/args/additionalProperties"]},
"group#03e570b0419d4582ed830d08bfd02b3e943fdacc7ee8c7b0944a6ff4df9ac3eb":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"code_schema","ip":[20,980],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"03e570b0419d4582ed830d08bfd02b3e943fdacc7ee8c7b0944a6ff4df9ac3eb","unstructured":"yes","targets":["method_input:shutdown#/methods/shutdown/args/properties/name"]},
"group#281d6ab1949a90f029639e99fd7a37ca4e1fc0e4b97a3fad60aa3469cc3a9875":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"code_schema","ip":[20,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"281d6ab1949a90f029639e99fd7a37ca4e1fc0e4b97a3fad60aa3469cc3a9875","unstructured":"unresolved","targets":["method_result:shutdown#/methods/shutdown/returns"]},
"group#625e0d6c08f71003f927034465d947b91872f23db0a35d68c8f512f3099f0723":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":240,"context":"workflow_operation","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"625e0d6c08f71003f927034465d947b91872f23db0a35d68c8f512f3099f0723","unstructured":"yes","targets":["method_result:shutdown#/methods/shutdown/returns/properties/disposition"]},
"group#6526925baef3a0a89c737648e959ee9eeff9195699b244c4dacc8acdb81b59e7":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"application_component","ip":[40,960],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6526925baef3a0a89c737648e959ee9eeff9195699b244c4dacc8acdb81b59e7","unstructured":"yes","targets":["method_result:shutdown#/methods/shutdown/returns/properties/name"]},
"group#1973b90cf446045e95ee0f1d4a9ed8d4af50e74658ed96e39994db44ca28f857":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"workflow_operation","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"1973b90cf446045e95ee0f1d4a9ed8d4af50e74658ed96e39994db44ca28f857","unstructured":"yes","targets":["method_result:shutdown#/methods/shutdown/returns/properties/operation"]},
"group#5386d7b179d1b0fd506c12d8bc3a855f034e01498c2aa6477c16147c7f6371ce":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":290,"context":"application_component","ip":[20,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"5386d7b179d1b0fd506c12d8bc3a855f034e01498c2aa6477c16147c7f6371ce","unstructured":"unresolved","targets":["method_result:shutdown#/methods/shutdown/returns/properties/status"]},
"group#58afff67a9bb985aa37df8770423659d4ff1061bd9605def119b6615715bf254":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"code_schema","ip":[20,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"58afff67a9bb985aa37df8770423659d4ff1061bd9605def119b6615715bf254","unstructured":"no","targets":["method_result:shutdown#/methods/shutdown/returns/properties/status/anyOf/0"]},
"group#70eae1d71f0e5da5f95c8258c1397ef040918bc114cf1939b67943e20113e6e0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"code_schema","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"70eae1d71f0e5da5f95c8258c1397ef040918bc114cf1939b67943e20113e6e0","unstructured":"no","targets":["method_result:shutdown#/methods/shutdown/returns/properties/status/anyOf/1"]}
}"####,
    }
}
// End source-owned Jev field context.
