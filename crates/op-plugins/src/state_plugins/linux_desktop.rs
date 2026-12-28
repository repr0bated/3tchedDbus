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
        annotations_json: r####"{
"group#1ec0006a2d13eff80931f57ecae5c3adaee124c490c2da3dc26a8a98b678e769":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_13420","chunk_sha256":"ad2c6b5a9077509dec141cbd8b183201698ff1e3db6f0e2995e132f48559afa4","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"1ec0006a2d13eff80931f57ecae5c3adaee124c490c2da3dc26a8a98b678e769","st":[65,1000,2],"unstructured":"no","targets":["method_input:get_enforcement_state#/methods/get_enforcement_state/args"]},
"group#dbd2d84a2294afb45260b6a95133e1157c9c5ea3b70effcc261941dc2446f9dc":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_127","chunk_sha256":"da3e8e850c11045a6e1e81e67d064f9e4b0a5d7b7f70a6f09434c0d93107af3c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"dbd2d84a2294afb45260b6a95133e1157c9c5ea3b70effcc261941dc2446f9dc","st":[58,1000,2],"unstructured":"no","targets":["method_input:get_enforcement_state#/methods/get_enforcement_state/args/additionalProperties"]},
"group#03db979235b2b829b9383cd915cda6b30d36cfe6c4075a0e2fdbfe8dae6a616c":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_127","chunk_sha256":"da3e8e850c11045a6e1e81e67d064f9e4b0a5d7b7f70a6f09434c0d93107af3c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"observed_state","source_fingerprint":"03db979235b2b829b9383cd915cda6b30d36cfe6c4075a0e2fdbfe8dae6a616c","st":[65,1000,2],"unstructured":"no","targets":["method_result:get_enforcement_state#/methods/get_enforcement_state/returns"]},
"group#919227bd0f0dc290f84a3002e6b5c27a73e8d53a57ce14aa2adaab813389a7ab":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"919227bd0f0dc290f84a3002e6b5c27a73e8d53a57ce14aa2adaab813389a7ab","st":[66,550,3],"unstructured":"yes","targets":["method_result:get_enforcement_state#/methods/get_enforcement_state/returns/$defs/Evidence"]},
"group#b5acba98e88f260695dbee322ceb129c69265deca8e1f9e044b170d59796ced2":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_127","chunk_sha256":"da3e8e850c11045a6e1e81e67d064f9e4b0a5d7b7f70a6f09434c0d93107af3c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"b5acba98e88f260695dbee322ceb129c69265deca8e1f9e044b170d59796ced2","st":[58,1000,2],"unstructured":"no","targets":["method_result:get_enforcement_state#/methods/get_enforcement_state/returns/additionalProperties"]},
"group#0105ce42461445b0cf217b6539506452939d4983786a9e7710021c37e7be7b95":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0105ce42461445b0cf217b6539506452939d4983786a9e7710021c37e7be7b95","st":[76,750,3],"unstructured":"no","targets":["method_result:get_enforcement_state#/methods/get_enforcement_state/returns/properties/binding_revision"]},
"group#3967ba50f273c7e0f1b19c1010c95ab831d6366755a79721d8ef49232c3b441b":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"3967ba50f273c7e0f1b19c1010c95ab831d6366755a79721d8ef49232c3b441b","st":[59,700,3],"unstructured":"yes","targets":["method_result:get_enforcement_state#/methods/get_enforcement_state/returns/properties/evidence"]},
"group#4fd4d1d89fec93ac0c49750b1122c1ef7ec31182f1f76ca2e578fe7202a707ab":{"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_127","chunk_sha256":"da3e8e850c11045a6e1e81e67d064f9e4b0a5d7b7f70a6f09434c0d93107af3c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"observed_state","source_fingerprint":"4fd4d1d89fec93ac0c49750b1122c1ef7ec31182f1f76ca2e578fe7202a707ab","st":[1,900,3],"unstructured":"no","targets":["method_result:get_enforcement_state#/methods/get_enforcement_state/returns/properties/managed"]},
"group#6abefaae52cae8053a1a57dd280d625b9a186ae3cea9b827c7da81d33b77fbc4":{"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_13420","chunk_sha256":"ad2c6b5a9077509dec141cbd8b183201698ff1e3db6f0e2995e132f48559afa4","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"6abefaae52cae8053a1a57dd280d625b9a186ae3cea9b827c7da81d33b77fbc4","st":[65,1000,2],"unstructured":"no","targets":["method_input:inspect_service#/methods/inspect_service/args"]},
"group#df0fdc707e579987ed235f95325677bd8fa5bfd90efb5b29fd1b54797201d374":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_234957b91528e9e80d561836_structured-v3_3","chunk_sha256":"dc6846c0ae591127a15997888a555b768a40924b189e904e906857f161a6840a","source_sha256":"dee0eb55c0ebab7d00dd39a38557ae335f1f2e3745497f5cf3b6a9d46227f7e4","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/ra/ra-2.md","version_id":"ver_234957b91528e9e80d561836"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"df0fdc707e579987ed235f95325677bd8fa5bfd90efb5b29fd1b54797201d374","st":[58,1000,2],"unstructured":"no","targets":["method_input:inspect_service#/methods/inspect_service/args/additionalProperties"]},
"group#1a4be92e934e1b1032cc3b2840767cf084719763829e0622281bf5db48916696":{"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_127","chunk_sha256":"da3e8e850c11045a6e1e81e67d064f9e4b0a5d7b7f70a6f09434c0d93107af3c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"observed_state","source_fingerprint":"1a4be92e934e1b1032cc3b2840767cf084719763829e0622281bf5db48916696","st":[65,1000,2],"unstructured":"no","targets":["method_result:inspect_service#/methods/inspect_service/returns"]},
"group#dce9725764cc05f279a313cdf834fa2c4a8949de0486c6a17cce7ed2c2b2d6f3":{"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_13420","chunk_sha256":"ad2c6b5a9077509dec141cbd8b183201698ff1e3db6f0e2995e132f48559afa4","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"dce9725764cc05f279a313cdf834fa2c4a8949de0486c6a17cce7ed2c2b2d6f3","st":[57,750,3],"unstructured":"no","targets":["method_result:inspect_service#/methods/inspect_service/returns/$defs/PilotUnit"]},
"group#8113b56848ea7f7f82ff5c7712e3693acd546e6cbfb37eadd290532e684fa1bd":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_127","chunk_sha256":"da3e8e850c11045a6e1e81e67d064f9e4b0a5d7b7f70a6f09434c0d93107af3c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"8113b56848ea7f7f82ff5c7712e3693acd546e6cbfb37eadd290532e684fa1bd","st":[58,1000,2],"unstructured":"no","targets":["method_result:inspect_service#/methods/inspect_service/returns/additionalProperties"]},
"group#787ee207e2d516b9cd3cfaffd26c3307de083c60a3621fdc22f94dd4c0c4c1a4":{"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_127","chunk_sha256":"da3e8e850c11045a6e1e81e67d064f9e4b0a5d7b7f70a6f09434c0d93107af3c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"observed_state","source_fingerprint":"787ee207e2d516b9cd3cfaffd26c3307de083c60a3621fdc22f94dd4c0c4c1a4","st":[64,850,3],"unstructured":"no","targets":["method_result:inspect_service#/methods/inspect_service/returns/properties/active_state"]},
"group#9b26be1916c0f97b98c8887b2fd45294845520614fcc6f2983a692ebe128d1c0":{"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_127","chunk_sha256":"da3e8e850c11045a6e1e81e67d064f9e4b0a5d7b7f70a6f09434c0d93107af3c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"observed_state","source_fingerprint":"9b26be1916c0f97b98c8887b2fd45294845520614fcc6f2983a692ebe128d1c0","st":[64,850,3],"unstructured":"no","targets":["method_result:inspect_service#/methods/inspect_service/returns/properties/sub_state"]},
"group#d8cd17ad3d9bddbb1dce803f18cb2cb9df96fc18f4a10def7c693142d0bac883":{"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_8a7c1cd4af7964e33b9b6e46_structured-v3_8","chunk_sha256":"81a463ba7ea8c64773ad709cefad9457bc883742e5ad1a7857a349cdaf032321","source_sha256":"5b8f6f9b8117bb42ad8466d11d1695f0be9cc31350c2a3aea770614d96d70d3f","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_mapping_schema.json","version_id":"ver_8a7c1cd4af7964e33b9b6e46"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"reference","source_fingerprint":"d8cd17ad3d9bddbb1dce803f18cb2cb9df96fc18f4a10def7c693142d0bac883","st":[59,700,3],"unstructured":"no","targets":["method_result:inspect_service#/methods/inspect_service/returns/properties/unit"]},
"group#25feac06475eed9ea8b060dd0e68454083a83701853baf01d6eb74454625b01f":{"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_13420","chunk_sha256":"ad2c6b5a9077509dec141cbd8b183201698ff1e3db6f0e2995e132f48559afa4","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"25feac06475eed9ea8b060dd0e68454083a83701853baf01d6eb74454625b01f","st":[65,1000,2],"unstructured":"no","targets":["method_input:start_service#/methods/start_service/args"]},
"group#6c49cbf6973fc43d76e01e21887775843dc31b26c9b40b8be4416bd037b334fb":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_234957b91528e9e80d561836_structured-v3_3","chunk_sha256":"dc6846c0ae591127a15997888a555b768a40924b189e904e906857f161a6840a","source_sha256":"dee0eb55c0ebab7d00dd39a38557ae335f1f2e3745497f5cf3b6a9d46227f7e4","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/ra/ra-2.md","version_id":"ver_234957b91528e9e80d561836"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"6c49cbf6973fc43d76e01e21887775843dc31b26c9b40b8be4416bd037b334fb","st":[58,1000,2],"unstructured":"no","targets":["method_input:start_service#/methods/start_service/args/additionalProperties"]},
"group#cd861161f66ead648417eacdada026b050c1032888e0939e0b10912d2d2d2461":{"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_127","chunk_sha256":"da3e8e850c11045a6e1e81e67d064f9e4b0a5d7b7f70a6f09434c0d93107af3c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"outcome","source_fingerprint":"cd861161f66ead648417eacdada026b050c1032888e0939e0b10912d2d2d2461","st":[65,1000,2],"unstructured":"no","targets":["method_result:start_service#/methods/start_service/returns"]},
"group#a19bafadaa6774ba0118028b349b2403089274519ccdc2f9fc40b2b928b53b75":{"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_127","chunk_sha256":"da3e8e850c11045a6e1e81e67d064f9e4b0a5d7b7f70a6f09434c0d93107af3c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"outcome","source_fingerprint":"a19bafadaa6774ba0118028b349b2403089274519ccdc2f9fc40b2b928b53b75","st":[64,750,3],"unstructured":"no","targets":["method_result:start_service#/methods/start_service/returns/$defs/ActionDisposition","method_result:stop_service#/methods/stop_service/returns/$defs/ActionDisposition"]},
"group#ba6ff53daf7829c4d8de045c77ced8fe208bec4c571eb0c895b50eddb493a2fc":{"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_127","chunk_sha256":"da3e8e850c11045a6e1e81e67d064f9e4b0a5d7b7f70a6f09434c0d93107af3c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"action","source_fingerprint":"ba6ff53daf7829c4d8de045c77ced8fe208bec4c571eb0c895b50eddb493a2fc","st":[19,820,3],"unstructured":"no","targets":["method_result:start_service#/methods/start_service/returns/$defs/ServiceAction","method_result:stop_service#/methods/stop_service/returns/$defs/ServiceAction"]},
"group#e21f3178ac3729ed19bd8a11d3f69df5b20ffb01a637aac89d25d5686f26d195":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_127","chunk_sha256":"da3e8e850c11045a6e1e81e67d064f9e4b0a5d7b7f70a6f09434c0d93107af3c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"e21f3178ac3729ed19bd8a11d3f69df5b20ffb01a637aac89d25d5686f26d195","st":[58,1000,2],"unstructured":"no","targets":["method_result:start_service#/methods/start_service/returns/additionalProperties"]},
"group#84e97ce5381868c5c356f95e03f95a8c16efad8ede3bdd48532adbcf33434c3d":{"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_8a7c1cd4af7964e33b9b6e46_structured-v3_8","chunk_sha256":"81a463ba7ea8c64773ad709cefad9457bc883742e5ad1a7857a349cdaf032321","source_sha256":"5b8f6f9b8117bb42ad8466d11d1695f0be9cc31350c2a3aea770614d96d70d3f","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_mapping_schema.json","version_id":"ver_8a7c1cd4af7964e33b9b6e46"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"action","source_fingerprint":"84e97ce5381868c5c356f95e03f95a8c16efad8ede3bdd48532adbcf33434c3d","st":[19,800,3],"unstructured":"no","targets":["method_result:start_service#/methods/start_service/returns/properties/action"]},
"group#03148fb075f2fcfd3107fa017e13d166100822205cedf4254344018fb81def1f":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"03148fb075f2fcfd3107fa017e13d166100822205cedf4254344018fb81def1f","st":[64,850,3],"unstructured":"no","targets":["method_result:start_service#/methods/start_service/returns/properties/disposition"]},
"group#c310659836fa2321d95bb10028106da10e66a61c12494e9f1ad3c29a35fdb3ba":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c310659836fa2321d95bb10028106da10e66a61c12494e9f1ad3c29a35fdb3ba","st":[65,1000,2],"unstructured":"no","targets":["method_input:stop_service#/methods/stop_service/args"]},
"group#637e6b4a3ead42e5571b77fccda79ca96d2f7e883e39bec4ef959692dc9b8199":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"637e6b4a3ead42e5571b77fccda79ca96d2f7e883e39bec4ef959692dc9b8199","st":[58,1000,2],"unstructured":"no","targets":["method_input:stop_service#/methods/stop_service/args/additionalProperties"]},
"group#2c0f868981fef3bf51838931097d6b00e21ddcf06bd1021937ab0ad618e3c1c4":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"2c0f868981fef3bf51838931097d6b00e21ddcf06bd1021937ab0ad618e3c1c4","st":[65,1000,2],"unstructured":"no","targets":["method_result:stop_service#/methods/stop_service/returns"]},
"group#e3af420073c0752ebcf94bb831ac090e8cd426bdaaf136c795b2c687c49d868d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e3af420073c0752ebcf94bb831ac090e8cd426bdaaf136c795b2c687c49d868d","st":[58,1000,2],"unstructured":"no","targets":["method_result:stop_service#/methods/stop_service/returns/additionalProperties"]},
"group#ef128112e4bd31cbea1a8046386f9a3b98cc48c07bcaf7a2d356248e5c8b3b96":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"ef128112e4bd31cbea1a8046386f9a3b98cc48c07bcaf7a2d356248e5c8b3b96","st":[19,800,3],"unstructured":"no","targets":["method_result:stop_service#/methods/stop_service/returns/properties/action"]},
"group#626304449286dc93f7b60df3a3939ba0a1f7280f8061db8f957dd6764d1ea18e":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"626304449286dc93f7b60df3a3939ba0a1f7280f8061db8f957dd6764d1ea18e","st":[64,850,3],"unstructured":"no","targets":["method_result:stop_service#/methods/stop_service/returns/properties/disposition"]}
}"####,
    }
}
// End source-owned Jev field context.
