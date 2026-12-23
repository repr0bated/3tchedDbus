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
