//! The sealed contract for the managed Linux installation (R8.10, design §5
//! and §8). Four typed operations with closed empty inputs are the whole
//! surface. The trusted installation binding supplies the installation, the
//! protected executor and its one approved unit; no argument can name a
//! unit, machine, command or force flag, and no host, guest or native-app
//! grant qualifies for any of them.

use super::plugin_scaffold_helpers::method_decl_from_schemars_with_output;
use anyhow::Result;
use async_trait::async_trait;
use op_state::{ApplyResult, Checkpoint, PluginCapabilities, StateDiff, StatePlugin};
use op_state_store::{CapabilityDecl, PluginSchema, SideEffect};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use simd_json::OwnedValue as Value;

pub const PLUGIN: &str = "linux_desktop";
/// The installation guard's enforcement read.
pub const GOVERNANCE_READ: &str = "cap.linux.desktop.governance.read@v1";
/// Process state of the approved unit only.
pub const SERVICE_INSPECT: &str = "cap.linux.desktop.service.inspect@v1";
pub const SERVICE_START: &str = "cap.linux.desktop.service.start@v1";
pub const SERVICE_STOP: &str = "cap.linux.desktop.service.stop@v1";
/// The only unit a managed installation exposes in V1.
pub const PILOT_UNIT: &str = "gnoppix-local-pilot.service";
/// Bound on the supervisor's state strings, in UTF-8 bytes.
pub const MAX_STATE_BYTES: usize = 64;

/// The exact grant each operation needs. It is its only grant: neither read
/// stands in for the other, and neither permits start or stop.
pub fn required_capability(method: &str) -> Option<&'static str> {
    match method {
        "get_enforcement_state" => Some(GOVERNANCE_READ),
        "inspect_service" => Some(SERVICE_INSPECT),
        "start_service" => Some(SERVICE_START),
        "stop_service" => Some(SERVICE_STOP),
        _ => None,
    }
}

/// Whether the operation acts on the approved unit rather than the guard.
pub fn targets_unit(method: &str) -> bool {
    matches!(method, "inspect_service" | "start_service" | "stop_service")
}

/// Every operation's input: nothing. The binding names what it acts on.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EmptyInput {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Evidence {
    Current,
    Stale,
    Unavailable,
}

/// The enforcement state of the running installation under the current
/// binding. Only current evidence of enforced policy permits `managed`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EnforcementState {
    pub managed: bool,
    pub evidence: Evidence,
    #[schemars(range(min = 1))]
    pub binding_revision: u64,
}

impl EnforcementState {
    /// Missing or old evidence never reads as managed.
    pub fn validate(&self) -> Result<(), LinuxDesktopErrorCode> {
        if self.binding_revision == 0 || (self.managed && self.evidence != Evidence::Current) {
            return Err(LinuxDesktopErrorCode::InvalidInput);
        }
        Ok(())
    }

    /// What the bridge reports when it holds no current evidence.
    pub fn unmanaged(evidence: Evidence, binding_revision: u64) -> Self {
        Self { managed: false, evidence, binding_revision }
    }
}

/// The one unit, by its fixed name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub enum PilotUnit {
    #[serde(rename = "gnoppix-local-pilot.service")]
    GnoppixLocalPilot,
}

/// The approved unit's process state as the local supervisor reports it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LocalServiceState {
    pub unit: PilotUnit,
    #[schemars(length(min = 1, max = 64))]
    pub active_state: String,
    #[schemars(length(min = 1, max = 64))]
    pub sub_state: String,
}

impl LocalServiceState {
    pub fn validate(&self) -> Result<(), LinuxDesktopErrorCode> {
        let word = |value: &str| {
            !value.is_empty()
                && value.len() <= MAX_STATE_BYTES
                && value.bytes().all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        };
        if word(&self.active_state) && word(&self.sub_state) {
            Ok(())
        } else {
            Err(LinuxDesktopErrorCode::InvalidInput)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ServiceAction {
    Start,
    Stop,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ActionDisposition {
    Accepted,
}

/// The supervisor accepted the job. It discloses no process state:
/// confirming the result takes a separately granted inspection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LocalServiceAction {
    pub action: ServiceAction,
    pub disposition: ActionDisposition,
}

impl LocalServiceAction {
    /// The result a method may return: its own action, accepted.
    pub fn validate_for(&self, method: &str) -> Result<(), LinuxDesktopErrorCode> {
        let expected = match method {
            "start_service" => ServiceAction::Start,
            "stop_service" => ServiceAction::Stop,
            _ => return Err(LinuxDesktopErrorCode::InvalidInput),
        };
        if self.action == expected {
            Ok(())
        } else {
            Err(LinuxDesktopErrorCode::InvalidInput)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema, thiserror::Error)]
#[serde(rename_all = "snake_case")]
pub enum LinuxDesktopErrorCode {
    #[error("invalid input")]
    InvalidInput,
    #[error("denied")]
    Denied,
    #[error("the installation is not managed")]
    NotManaged,
    #[error("no admitted executor can take this operation")]
    ExecutorUnavailable,
    #[error("the approved unit is not available")]
    UnitUnavailable,
    #[error("the installation binding changed")]
    StaleBinding,
    #[error("another local system operation is in progress")]
    Busy,
    #[error("the local supervisor refused")]
    ProviderRejected,
    #[error("the outcome is unknown")]
    OutcomeUnknown,
}

impl LinuxDesktopErrorCode {
    /// The closed code as it is reported.
    pub fn name(self) -> &'static str {
        match self {
            Self::InvalidInput => "invalid_input",
            Self::Denied => "denied",
            Self::NotManaged => "not_managed",
            Self::ExecutorUnavailable => "executor_unavailable",
            Self::UnitUnavailable => "unit_unavailable",
            Self::StaleBinding => "stale_binding",
            Self::Busy => "busy",
            Self::ProviderRejected => "provider_rejected",
            Self::OutcomeUnknown => "outcome_unknown",
        }
    }
}

/// No supervisor diagnostics or process details; correlation is the
/// envelope's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LinuxDesktopError {
    pub code: LinuxDesktopErrorCode,
}

/// Method-only plugin: enforcement and unit state live with the executor.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LinuxDesktopState {}

pub struct LinuxDesktopPlugin;

pub fn linux_desktop_schema() -> PluginSchema {
    let mut schema = super::schemars_adapter::plugin_schema_from_json(
        PLUGIN,
        "1.0.0",
        "The managed Linux installation: enforcement state and its one approved unit",
        &serde_json::to_value(schemars::schema_for!(LinuxDesktopState)).unwrap(),
    );
    super::schemars_adapter::apply_state_defaults(
        &mut schema,
        &simd_json::serde::to_owned_value(&LinuxDesktopState::default()).unwrap(),
    );
    for (name, decl) in [
        ("get_enforcement_state", method_decl_from_schemars_with_output::<EmptyInput, EnforcementState>(
            "get_enforcement_state", SideEffect::Read, true, GOVERNANCE_READ, "obs.software.linux-desktop.governance.enforcement@v1")),
        ("inspect_service", method_decl_from_schemars_with_output::<EmptyInput, LocalServiceState>(
            "inspect_service", SideEffect::Read, true, SERVICE_INSPECT, "obs.software.linux-desktop.service.inspect@v1")),
        ("start_service", method_decl_from_schemars_with_output::<EmptyInput, LocalServiceAction>(
            "start_service", SideEffect::Mutation, false, SERVICE_START, "mut.software.linux-desktop.service.start@v1")),
        ("stop_service", method_decl_from_schemars_with_output::<EmptyInput, LocalServiceAction>(
            "stop_service", SideEffect::Mutation, false, SERVICE_STOP, "mut.software.linux-desktop.service.stop@v1")),
    ] {
        schema.methods.insert(name.to_string(), decl);
    }
    for (id, description) in [
        (GOVERNANCE_READ, "Grants: the managed installation's enforcement state."),
        (SERVICE_INSPECT, "Grants: process state of the installation's approved unit."),
        (SERVICE_START, "Grants: starting the installation's approved unit."),
        (SERVICE_STOP, "Grants: orderly stop of the installation's approved unit."),
    ] {
        schema.capabilities.insert(
            id.to_string(),
            CapabilityDecl { id: id.to_string(), description: description.to_string() },
        );
    }
    schema
}

#[async_trait]
impl StatePlugin for LinuxDesktopPlugin {
    fn name(&self) -> &str {
        PLUGIN
    }

    fn version(&self) -> &str {
        "1.0.0"
    }

    fn schema(&self) -> Option<PluginSchema> {
        Some(linux_desktop_schema())
    }

    async fn calculate_diff(&self, _current: &Value, _desired: &Value) -> Result<StateDiff> {
        anyhow::bail!("the managed installation keeps no durable state here")
    }

    async fn apply_state(&self, _diff: &StateDiff) -> Result<ApplyResult> {
        anyhow::bail!("the managed installation is reached only through its typed operations")
    }

    async fn verify_state(&self, _desired: &Value) -> Result<bool> {
        anyhow::bail!("the managed installation keeps no durable state to verify")
    }

    async fn create_checkpoint(&self) -> Result<Checkpoint> {
        anyhow::bail!("the managed installation has no checkpoint surface")
    }

    async fn rollback(&self, _checkpoint: &Checkpoint) -> Result<()> {
        anyhow::bail!("the managed installation has no rollback surface")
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

inventory::submit! {
    crate::default_registry::PluginReg::new(PLUGIN, |_ctx| std::sync::Arc::new(LinuxDesktopPlugin))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn exactly_four_operations_each_with_its_own_grant() {
        let schema = linux_desktop_schema();
        let mut methods: Vec<_> = schema.methods.keys().cloned().collect();
        methods.sort();
        assert_eq!(methods, ["get_enforcement_state", "inspect_service", "start_service", "stop_service"]);
        let mut seen = std::collections::HashSet::new();
        for (name, decl) in &schema.methods {
            let required = required_capability(name).unwrap();
            assert_eq!(decl.required_capability.as_deref(), Some(required));
            assert!(seen.insert(required));
            assert!(required.starts_with("cap.linux.desktop."));
            assert_eq!(decl.side_effect == SideEffect::Mutation, matches!(name.as_str(), "start_service" | "stop_service"));
        }
        for absent in ["restart_service", "enable_service", "kill_service", "reload", "run"] {
            assert!(required_capability(absent).is_none());
        }
        assert!(!targets_unit("get_enforcement_state"));
        assert!(targets_unit("inspect_service") && targets_unit("start_service") && targets_unit("stop_service"));
    }

    #[test]
    fn inputs_are_closed_and_empty() {
        let _: EmptyInput = serde_json::from_value(json!({})).unwrap();
        for refused in [
            json!({"unit": PILOT_UNIT}),
            json!({"machine": "gnoppix-dev"}),
            json!({"force": true}),
            json!({"command": "systemctl start x"}),
            json!({"arguments": []}),
        ] {
            assert!(serde_json::from_value::<EmptyInput>(refused).is_err());
        }
    }

    #[test]
    fn missing_evidence_never_reads_as_managed() {
        assert!(EnforcementState { managed: true, evidence: Evidence::Current, binding_revision: 3 }.validate().is_ok());
        for evidence in [Evidence::Stale, Evidence::Unavailable] {
            assert!(EnforcementState { managed: true, evidence, binding_revision: 3 }.validate().is_err());
            assert!(EnforcementState::unmanaged(evidence, 3).validate().is_ok());
        }
        assert!(EnforcementState::unmanaged(Evidence::Current, 0).validate().is_err());
    }

    #[test]
    fn results_name_only_the_fixed_unit_and_their_own_action() {
        let state: LocalServiceState = serde_json::from_value(json!({
            "unit": PILOT_UNIT, "active_state": "active", "sub_state": "running"
        }))
        .unwrap();
        assert!(state.validate().is_ok());
        assert!(serde_json::from_value::<LocalServiceState>(json!({
            "unit": "sshd.service", "active_state": "active", "sub_state": "running"
        }))
        .is_err());
        assert!(serde_json::from_value::<LocalServiceState>(json!({
            "unit": PILOT_UNIT, "active_state": "active", "sub_state": "running", "main_pid": 42
        }))
        .is_err());
        let odd = LocalServiceState { unit: PilotUnit::GnoppixLocalPilot, active_state: "active\n".into(), sub_state: "running".into() };
        assert!(odd.validate().is_err());
        let started = LocalServiceAction { action: ServiceAction::Start, disposition: ActionDisposition::Accepted };
        assert!(started.validate_for("start_service").is_ok());
        assert!(started.validate_for("stop_service").is_err());
        assert!(serde_json::from_value::<LocalServiceAction>(json!({
            "action": "stop", "disposition": "accepted", "active_state": "inactive"
        }))
        .is_err());
    }
}

// Source-owned Jev field context. Candidate classifications require review.
inventory::submit! {
    op_blob::field_context::PluginFieldContexts {
        plugin_id: "linux_desktop",
        contract_sha256: "6eb30ca6f7380b7b6b3066f5f8cdda54ece18d06a327d2852c7cb7a047783e71",
        annotations_json: r####"{"version":2,"runs":[{"model":"jev-1.16.0","questions_sha256":"ccbfe5b0f3852cf895b03e49d8f616019e7b471535a6ecde2ba77def254c27a3","date":"2026-12-28"}],"categories":["compliance_privacy_grc","identifiers_references","devops_cloud_sre","networking_infrastructure_systems","enumerations_sets_choice"],"types":["version","service_ref","state","enum"],"restricted_reasons":[],"labels":[
{"run":0,"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_input:get_enforcement_state#/methods/get_enforcement_state/args"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",40,"schema"],"restricted":"no","targets":["method_input:get_enforcement_state#/methods/get_enforcement_state/args/additionalProperties"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_input:inspect_service#/methods/inspect_service/args"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_input:inspect_service#/methods/inspect_service/args/additionalProperties"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:start_service#/methods/start_service/args"]},
{"run":0,"secret":["no",50,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_input:start_service#/methods/start_service/args/additionalProperties"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:stop_service#/methods/stop_service/args"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_input:stop_service#/methods/stop_service/args/additionalProperties"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:get_enforcement_state#/methods/get_enforcement_state/returns"]},
{"run":0,"category":0,"secret":["no",30,"model"],"personal":["no",40,"model"],"restricted":"no","targets":["method_result:get_enforcement_state#/methods/get_enforcement_state/returns/$defs/Evidence"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:get_enforcement_state#/methods/get_enforcement_state/returns/additionalProperties"]},
{"run":0,"category":1,"type":[0,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_enforcement_state#/methods/get_enforcement_state/returns/properties/binding_revision"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",60,"contents"],"restricted":"no","targets":["method_result:get_enforcement_state#/methods/get_enforcement_state/returns/properties/evidence"]},
{"run":0,"category":2,"secret":["no",10,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:get_enforcement_state#/methods/get_enforcement_state/returns/properties/managed"]},
{"run":0,"secret":["no",100,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:inspect_service#/methods/inspect_service/returns"]},
{"run":0,"category":3,"type":[1,730],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:inspect_service#/methods/inspect_service/returns/$defs/PilotUnit"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:inspect_service#/methods/inspect_service/returns/additionalProperties"]},
{"run":0,"category":4,"type":[2,740],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:inspect_service#/methods/inspect_service/returns/properties/active_state"]},
{"run":0,"category":4,"type":[2,810],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:inspect_service#/methods/inspect_service/returns/properties/sub_state"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:inspect_service#/methods/inspect_service/returns/properties/unit"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:start_service#/methods/start_service/returns"]},
{"run":0,"category":4,"type":[3,960],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:start_service#/methods/start_service/returns/$defs/ActionDisposition","method_result:stop_service#/methods/stop_service/returns/$defs/ActionDisposition"]},
{"run":0,"category":4,"type":[3,830],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:start_service#/methods/start_service/returns/$defs/ServiceAction","method_result:stop_service#/methods/stop_service/returns/$defs/ServiceAction"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:start_service#/methods/start_service/returns/additionalProperties"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:start_service#/methods/start_service/returns/properties/action"]},
{"run":0,"category":4,"type":[3,910],"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:start_service#/methods/start_service/returns/properties/disposition"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:stop_service#/methods/stop_service/returns"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:stop_service#/methods/stop_service/returns/additionalProperties"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:stop_service#/methods/stop_service/returns/properties/action"]},
{"run":0,"category":4,"type":[3,940],"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:stop_service#/methods/stop_service/returns/properties/disposition"]}
]}"####,
    }
}
// End source-owned Jev field context.
