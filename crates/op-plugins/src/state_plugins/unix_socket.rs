//! The bridge-owned shared tonic listener. Registration metadata belongs to
//! shared_unix_socket; this plugin never creates an independent listener.

use anyhow::{Result, bail};
use async_trait::async_trait;
use op_state::{ApplyResult, Checkpoint, PluginCapabilities, StateDiff, StatePlugin};
use op_state_store::{CapabilityDecl, PluginSchema, SideEffect};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use simd_json::OwnedValue;

pub const SHARED_CONTAINER_SOCKET: &str = "/run/ghostbridge/container.sock";
fn default_protocol() -> String {
    "grpc".into()
}
fn default_backlog() -> u32 {
    128
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BindInput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"0922669868f2adb4cfc5b3160e103b5f68254771b9050947c370629a427e3cc6","unstructured":"yes"} */ /// Must equal the bridge's configured shared container socket path.
    pub path: String,
    #[serde(default = "default_protocol")]
    pub protocol: String,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListenInput {
    pub path: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[10,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"e403bd5b1a0e31e79cabbffaf5bbe6f00e6239e3086cb6fa050826c5361edce4","unstructured":"no"} */ /// Requested kernel backlog, 1..=65535; the kernel may cap it.
    #[serde(default = "default_backlog")]
    pub backlog: u32,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AcceptInput {
    pub path: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"084b0c23c451681cf16d2cf379ecb5946804e2a070d93618018158d9aa4ed485","unstructured":"no"} */ /// Observe tonic's next accepted transport connection after this cursor.
    /// Omission starts after the current tail; no socket/FD is transferred.
    #[serde(default)]
    pub after_sequence: Option<u64>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"adc9b2ea24eb52a38ff17defdb6adf058d22ce577dcca829f9605167c06170b0","unstructured":"yes"} */ /// Supply a previous observation's generation to detect bridge restart.
    #[serde(default)]
    pub generation: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1caf1adde49661c0aea9c5a13a522130cef5c0cd86679b54fdfaa94413bf0f8c","unstructured":"no"} */ /// Bounded wait, 0..=60 seconds. Omission is a nonblocking observation.
    #[serde(default)]
    pub timeout_secs: Option<u64>,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CloseInput {
    pub path: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"7a6ecbd5ad01e8fce004e1b6c38eef3fc2db76fef5243e5b463733bfdd86f0fa","unstructured":"no"} */ /// Shut down actual active connections as well as the listener. A caller
    /// using this socket can lose its own response; D-Bus/TCP remain available.
    #[serde(default)]
    pub force: bool,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.software.plugin.unix-socket.schema@v1"))]
#[schemars(extend("x-oscal-category" = "service"))]
pub struct UnixSocketState {
    #[schemars(extend("readOnly" = true))]
    pub path: String,
    #[schemars(extend("readOnly" = true))]
    pub protocol: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"d2e55d0227ee78c05896d3f32271c71e4912429da925267b7d0300a8eb5cec3c","unstructured":"unresolved"} */ /// closed, bound, or listening; reported by the actual listener owner.
    #[schemars(extend("readOnly" = true))]
    pub phase: String,
    #[schemars(extend("readOnly" = true))]
    pub generation: String,
    #[schemars(extend("readOnly" = true))]
    pub binding_generation: u64,
    #[schemars(extend("readOnly" = true))]
    pub requested_backlog: Option<u32>,
    #[schemars(extend("readOnly" = true))]
    pub active_connections: u64,
    #[schemars(extend("readOnly" = true))]
    pub accepted_connections: u64,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct AcceptedConnection {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"infrastructure","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"853619a57e06000f10c0ea1a0499d7b7af17150561e0f803929db89f20773395","unstructured":"no"} */ pub sequence: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[0,1000],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0e4e4ba5dfe88aa6534d7586ceeda2a322f229f23e7192053294b18f51cba0c7","unstructured":"yes"} */ /// Observation identifier only; never a usable descriptor or session ID.
    pub connection_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2a9515e9e0661276dcd7f87a3c7cc0f128d17eaae460f63f56d8fa8caa007578","unstructured":"no"} */ pub binding_generation: u64,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_47f8704e370d838fbc634288_structured-v2_398","chunk_sha256":"714ea4f634219a25fc761830eca828848bafca74b30aabde300e5a27548c0469","source_sha256":"b8ff7f2b7f8232bbd42b14a4fbbe4dddc12ce81d556efcd76d19dd89519499b3","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_LOW-baseline-resolved-profile_catalog.json","version_id":"ver_47f8704e370d838fbc634288"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":860,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"7af187ddb892be6b290a62d8bb25688aa5e0832b95762a788594ca63874b7c90","unstructured":"no"} */ pub accepted_at_unix_ms: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"identity_access","ip":[0,1000],"pii":[820,590]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"af190e6e97a0abcdf0ea62dd2472547835f73b27eb9185cb2ba14593453a6896","unstructured":"unresolved"} */ /// Kernel peer credentials, not proof of authenticated SID1/OIA1 identity.
    pub peer_uid: Option<u32>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"identity_access","ip":[0,1000],"pii":[500,510]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f402d4be59e9350d9df152002dea496c28aeca1643dbaeb286c674aba2cf1efe","unstructured":"no"} */ pub peer_gid: Option<u32>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[0,1000],"pii":[360,640]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5184d890eefe2e2f44559ad41bd980f11fe7453fb5104a5687499f80616be698","unstructured":"unresolved"} */ pub peer_pid: Option<i32>,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct AcceptOutput {
    pub event: Option<AcceptedConnection>,
    pub observed_generation: String,
    pub cursor: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"cf49404b4bdcbc211c5ff1d91940ebb3916a4db3ab23329acc86284ca7e3d63f","unstructured":"no"} */ /// True only when a positive requested wait expires without an event.
    pub timed_out: bool,
}

pub fn unix_socket_schema_derived() -> PluginSchema {
    use super::plugin_scaffold_helpers::method_decl_from_schemars_with_output as method;
    let root = serde_json::to_value(schemars::schema_for!(UnixSocketState)).expect("socket schema");
    let mut schema = super::schemars_adapter::plugin_schema_from_json(
        "unix_socket",
        "2.0.0",
        "Lifecycle and connection observations for the bridge-owned shared tonic listener",
        &root,
    );
    for (name, decl) in [
        (
            "bind",
            method::<BindInput, UnixSocketState>(
                "bind",
                SideEffect::Mutation,
                false,
                "network.write",
                "mut.service.unix-socket.bind@v1",
            ),
        ),
        (
            "listen",
            method::<ListenInput, UnixSocketState>(
                "listen",
                SideEffect::Mutation,
                false,
                "network.write",
                "mut.service.unix-socket.listen@v1",
            ),
        ),
        (
            "accept",
            method::<AcceptInput, AcceptOutput>(
                "accept",
                SideEffect::Read,
                true,
                "network.read",
                "obs.service.unix-socket.accept@v1",
            ),
        ),
        (
            "close",
            method::<CloseInput, UnixSocketState>(
                "close",
                SideEffect::Mutation,
                false,
                "network.write",
                "mut.service.unix-socket.close@v1",
            ),
        ),
    ] {
        schema.methods.insert(name.into(), decl);
    }
    for (id, description) in [
        ("network.write", "Grants: bind, listen, close."),
        (
            "network.read",
            "Grants: observe accepted transport connections.",
        ),
    ] {
        schema.capabilities.insert(
            id.into(),
            CapabilityDecl {
                id: id.into(),
                description: description.into(),
            },
        );
    }
    super::common::oscal::ensure_category_metadata_fields(&mut schema);
    schema
}

#[derive(Default)]
pub struct UnixSocketPlugin;
impl UnixSocketPlugin {
    pub fn new() -> Self {
        Self
    }
}
#[async_trait]
impl StatePlugin for UnixSocketPlugin {
    fn name(&self) -> &str {
        "unix_socket"
    }
    fn version(&self) -> &str {
        "2.0.0"
    }
    fn schema(&self) -> Option<PluginSchema> {
        Some(unix_socket_schema_derived().subsidiary(|_| false))
    }
    async fn calculate_diff(&self, _: &OwnedValue, _: &OwnedValue) -> Result<StateDiff> {
        bail!("listener lifecycle is controlled by the bridge-owned plugin methods")
    }
    async fn apply_state(&self, _: &StateDiff) -> Result<ApplyResult> {
        bail!("listener state cannot be applied outside its bridge owner")
    }
    async fn verify_state(&self, _: &OwnedValue) -> Result<bool> {
        bail!("listener verification requires the bridge-owned controller")
    }
    async fn create_checkpoint(&self) -> Result<Checkpoint> {
        bail!("live transport connections cannot be checkpointed")
    }
    async fn rollback(&self, _: &Checkpoint) -> Result<()> {
        bail!("live transport connections cannot be rolled back")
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
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn schema_is_typed_and_keeps_only_listener_inputs() {
        let schema = unix_socket_schema_derived();
        assert_eq!(schema.version, "2.0.0");
        assert_eq!(schema.methods.len(), 4);
        assert!(
            schema
                .methods
                .values()
                .all(|method| method.returns.is_some())
        );
        assert!(
            serde_json::from_value::<BindInput>(
                serde_json::json!({"path":"/tmp/x","name":"ignored"})
            )
            .is_err()
        );
        assert!(
            serde_json::from_value::<AcceptInput>(serde_json::json!({"path":"/tmp/x"})).is_ok()
        );
    }
}
inventory::submit! {
    crate::default_registry::PluginReg::new("unix_socket", |_ctx| std::sync::Arc::new(UnixSocketPlugin::new()))
}

// Source-owned Jev field context. Candidate classifications require review.
inventory::submit! {
    op_blob::field_context::PluginFieldContexts {
        plugin_id: "unix_socket",
        contract_sha256: "5b15dcafacf995295a041cbdf388e4c1f854a0c170e143671330b11de8395bb7",
        annotations_json: r####"{
"group#0922669868f2adb4cfc5b3160e103b5f68254771b9050947c370629a427e3cc6":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"0922669868f2adb4cfc5b3160e103b5f68254771b9050947c370629a427e3cc6","unstructured":"yes","targets":["method_input:bind#/methods/bind/args/properties/path"]},
"group#e403bd5b1a0e31e79cabbffaf5bbe6f00e6239e3086cb6fa050826c5361edce4":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[10,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"e403bd5b1a0e31e79cabbffaf5bbe6f00e6239e3086cb6fa050826c5361edce4","unstructured":"no","targets":["method_input:listen#/methods/listen/args/properties/backlog"]},
"group#084b0c23c451681cf16d2cf379ecb5946804e2a070d93618018158d9aa4ed485":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"084b0c23c451681cf16d2cf379ecb5946804e2a070d93618018158d9aa4ed485","unstructured":"no","targets":["method_input:accept#/methods/accept/args/properties/after_sequence"]},
"group#adc9b2ea24eb52a38ff17defdb6adf058d22ce577dcca829f9605167c06170b0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"adc9b2ea24eb52a38ff17defdb6adf058d22ce577dcca829f9605167c06170b0","unstructured":"yes","targets":["method_input:accept#/methods/accept/args/properties/generation"]},
"group#1caf1adde49661c0aea9c5a13a522130cef5c0cd86679b54fdfaa94413bf0f8c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1caf1adde49661c0aea9c5a13a522130cef5c0cd86679b54fdfaa94413bf0f8c","unstructured":"no","targets":["method_input:accept#/methods/accept/args/properties/timeout_secs"]},
"group#7a6ecbd5ad01e8fce004e1b6c38eef3fc2db76fef5243e5b463733bfdd86f0fa":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"7a6ecbd5ad01e8fce004e1b6c38eef3fc2db76fef5243e5b463733bfdd86f0fa","unstructured":"no","targets":["method_input:close#/methods/close/args/properties/force"]},
"group#d2e55d0227ee78c05896d3f32271c71e4912429da925267b7d0300a8eb5cec3c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"d2e55d0227ee78c05896d3f32271c71e4912429da925267b7d0300a8eb5cec3c","unstructured":"unresolved","targets":["method_result:bind#/methods/bind/returns/properties/phase","method_result:close#/methods/close/returns/properties/phase","method_result:listen#/methods/listen/returns/properties/phase","state#/fields/phase"]},
"group#853619a57e06000f10c0ea1a0499d7b7af17150561e0f803929db89f20773395":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"infrastructure","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"853619a57e06000f10c0ea1a0499d7b7af17150561e0f803929db89f20773395","unstructured":"no","targets":["method_result:accept#/methods/accept/returns/$defs/AcceptedConnection/properties/sequence"]},
"group#0e4e4ba5dfe88aa6534d7586ceeda2a322f229f23e7192053294b18f51cba0c7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[0,1000],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0e4e4ba5dfe88aa6534d7586ceeda2a322f229f23e7192053294b18f51cba0c7","unstructured":"yes","targets":["method_result:accept#/methods/accept/returns/$defs/AcceptedConnection/properties/connection_id"]},
"group#2a9515e9e0661276dcd7f87a3c7cc0f128d17eaae460f63f56d8fa8caa007578":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2a9515e9e0661276dcd7f87a3c7cc0f128d17eaae460f63f56d8fa8caa007578","unstructured":"no","targets":["method_result:accept#/methods/accept/returns/$defs/AcceptedConnection/properties/binding_generation"]},
"group#7af187ddb892be6b290a62d8bb25688aa5e0832b95762a788594ca63874b7c90":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_47f8704e370d838fbc634288_structured-v2_398","chunk_sha256":"714ea4f634219a25fc761830eca828848bafca74b30aabde300e5a27548c0469","source_sha256":"b8ff7f2b7f8232bbd42b14a4fbbe4dddc12ce81d556efcd76d19dd89519499b3","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_LOW-baseline-resolved-profile_catalog.json","version_id":"ver_47f8704e370d838fbc634288"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":860,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"7af187ddb892be6b290a62d8bb25688aa5e0832b95762a788594ca63874b7c90","unstructured":"no","targets":["method_result:accept#/methods/accept/returns/$defs/AcceptedConnection/properties/accepted_at_unix_ms"]},
"group#af190e6e97a0abcdf0ea62dd2472547835f73b27eb9185cb2ba14593453a6896":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"identity_access","ip":[0,1000],"pii":[820,590]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"af190e6e97a0abcdf0ea62dd2472547835f73b27eb9185cb2ba14593453a6896","unstructured":"unresolved","targets":["method_result:accept#/methods/accept/returns/$defs/AcceptedConnection/properties/peer_uid"]},
"group#f402d4be59e9350d9df152002dea496c28aeca1643dbaeb286c674aba2cf1efe":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"identity_access","ip":[0,1000],"pii":[500,510]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f402d4be59e9350d9df152002dea496c28aeca1643dbaeb286c674aba2cf1efe","unstructured":"no","targets":["method_result:accept#/methods/accept/returns/$defs/AcceptedConnection/properties/peer_gid"]},
"group#5184d890eefe2e2f44559ad41bd980f11fe7453fb5104a5687499f80616be698":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[0,1000],"pii":[360,640]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5184d890eefe2e2f44559ad41bd980f11fe7453fb5104a5687499f80616be698","unstructured":"unresolved","targets":["method_result:accept#/methods/accept/returns/$defs/AcceptedConnection/properties/peer_pid"]},
"group#cf49404b4bdcbc211c5ff1d91940ebb3916a4db3ab23329acc86284ca7e3d63f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"cf49404b4bdcbc211c5ff1d91940ebb3916a4db3ab23329acc86284ca7e3d63f","unstructured":"no","targets":["method_result:accept#/methods/accept/returns/properties/timed_out"]},
"group#f3638a389a863a37d4b47925df5722a0dcba08ffbfd8e8ce8bc5c8b12d8b7b03":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"f3638a389a863a37d4b47925df5722a0dcba08ffbfd8e8ce8bc5c8b12d8b7b03","unstructured":"no","targets":["state#/fields/accepted_connections"]},
"group#833d1b9e80b82b77e6dd3a0070be3146fc72dadb96a1317c725f8a9a1c8d5eaa":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"833d1b9e80b82b77e6dd3a0070be3146fc72dadb96a1317c725f8a9a1c8d5eaa","unstructured":"no","targets":["state#/fields/active_connections"]},
"group#4fe14bdef8a9091ed99fa82ad1eec6b7acf7bde956452e603201654ce0315576":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4fe14bdef8a9091ed99fa82ad1eec6b7acf7bde956452e603201654ce0315576","unstructured":"no","targets":["state#/fields/binding_generation"]},
"group#ec0b62488ae5eacd7e29d7e0c2e12cdb71094c317c77728d6ea287b4c73e8d63":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ec0b62488ae5eacd7e29d7e0c2e12cdb71094c317c77728d6ea287b4c73e8d63","unstructured":"yes","targets":["state#/fields/generation"]},
"group#7b7a655e22ea89e51314c6d0b91620ce8f2d61131c927394b753af8b0e60ddef":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[20,980],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7b7a655e22ea89e51314c6d0b91620ce8f2d61131c927394b753af8b0e60ddef","unstructured":"yes","targets":["state#/fields/path"]},
"group#a3ec521047a3ebca15b549c3b061316e29de7d3ea4675e8d2ffb2271b18054ce":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"a3ec521047a3ebca15b549c3b061316e29de7d3ea4675e8d2ffb2271b18054ce","unstructured":"yes","targets":["state#/fields/protocol"]},
"group#81f2bb7b01159b947d0a3515d79bea5b37b2662a05f11191980458430f85ab37":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"81f2bb7b01159b947d0a3515d79bea5b37b2662a05f11191980458430f85ab37","unstructured":"no","targets":["state#/fields/requested_backlog"]},
"group#4359936533f186885ba7085ad95283c844faaf34fcb4190d5af7f75a11ecc049":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"infrastructure","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4359936533f186885ba7085ad95283c844faaf34fcb4190d5af7f75a11ecc049","unstructured":"yes","targets":["method_input:accept#/methods/accept/args"]},
"group#79ba453f373529b6f97c6c669e37c74e08f68b9eafac20f7bbff56493afc67ce":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"code_schema","ip":[20,980],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"79ba453f373529b6f97c6c669e37c74e08f68b9eafac20f7bbff56493afc67ce","unstructured":"no","targets":["method_input:accept#/methods/accept/args/additionalProperties"]},
"group#14e47f82528d90fb089a176db9bae6b08f9ba793f95d81a539dd766da4378bd5":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_281d6a31c6061ee16378e499_structured-v3_14","chunk_sha256":"beb31117405b55c1f101ff90e29a41ef5e33223670729a2c7eca00e1ba873266","source_sha256":"800ac0212d43c1b228e55e931ca31c2c25ee7ec7b9d1702a2973a64553458acf","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/internal_spec_documents/caching_spec.md","version_id":"ver_281d6a31c6061ee16378e499"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":810,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"14e47f82528d90fb089a176db9bae6b08f9ba793f95d81a539dd766da4378bd5","unstructured":"yes","targets":["method_input:accept#/methods/accept/args/properties/path"]},
"group#fad7796f658a9fa6b662253ccca10e484531dd35b1ff61db98aecaeee574fa5e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"infrastructure","ip":[10,990],"pii":[180,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"fad7796f658a9fa6b662253ccca10e484531dd35b1ff61db98aecaeee574fa5e","unstructured":"unresolved","targets":["method_result:accept#/methods/accept/returns"]},
"group#9e04498413ac40f08973abe51b4ae4fb247c072a55175bd75e146ddd39ab11db":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"infrastructure","ip":[10,990],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9e04498413ac40f08973abe51b4ae4fb247c072a55175bd75e146ddd39ab11db","unstructured":"unresolved","targets":["method_result:accept#/methods/accept/returns/$defs/AcceptedConnection"]},
"group#5caf4bcbe8235fa37122dcc108d3aa6d5724c4b3515c9ef8b07d4ed3c39cb341":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5caf4bcbe8235fa37122dcc108d3aa6d5724c4b3515c9ef8b07d4ed3c39cb341","unstructured":"no","targets":["method_result:accept#/methods/accept/returns/properties/cursor"]},
"group#554174dd0e50e301720c803cd6fe28542a8535f97fbdb5d438a05ba2a8d357c2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[10,990],"pii":[230,780]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"554174dd0e50e301720c803cd6fe28542a8535f97fbdb5d438a05ba2a8d357c2","unstructured":"unresolved","targets":["method_result:accept#/methods/accept/returns/properties/event"]},
"group#8e097d834736cad917822650256461607c3f8414bfebac5bd4022ec573adf2b8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"infrastructure","ip":[10,990],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8e097d834736cad917822650256461607c3f8414bfebac5bd4022ec573adf2b8","unstructured":"unresolved","targets":["method_result:accept#/methods/accept/returns/properties/event/anyOf/0"]},
"group#2d8bd12ec0814b22076ee6e5966e0efc988bbc22ea008c46f8c629701deea8b6":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2d8bd12ec0814b22076ee6e5966e0efc988bbc22ea008c46f8c629701deea8b6","unstructured":"no","targets":["method_result:accept#/methods/accept/returns/properties/event/anyOf/1"]},
"group#7d391c7fe080c9bf6b6cf66882a549939c4639c7efcf91e8aa5991e3d87b3a1a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7d391c7fe080c9bf6b6cf66882a549939c4639c7efcf91e8aa5991e3d87b3a1a","unstructured":"yes","targets":["method_result:accept#/methods/accept/returns/properties/observed_generation"]},
"group#7ea3974cb25bd315f61b123ad41ce9fba779bdf0784c7b5198efc3a3efb576f7":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"infrastructure","ip":[10,990],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7ea3974cb25bd315f61b123ad41ce9fba779bdf0784c7b5198efc3a3efb576f7","unstructured":"unresolved","targets":["method_input:bind#/methods/bind/args"]},
"group#9d14c442dfd17f7ec75bcd7809e1ee43de1c236d606353af7b93ab9345d9efbe":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"code_schema","ip":[20,980],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9d14c442dfd17f7ec75bcd7809e1ee43de1c236d606353af7b93ab9345d9efbe","unstructured":"no","targets":["method_input:bind#/methods/bind/args/additionalProperties"]},
"group#5aca371e4b39889700264ca0a62555fae01c742b482ec576f30576cce15cabd2":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_281d6a31c6061ee16378e499_structured-v3_7","chunk_sha256":"86bd156ca577f9f86c93f49dcd68e54d933a925c599ceb49f42d62e45d130a5e","source_sha256":"800ac0212d43c1b228e55e931ca31c2c25ee7ec7b9d1702a2973a64553458acf","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/internal_spec_documents/caching_spec.md","version_id":"ver_281d6a31c6061ee16378e499"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":780,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"5aca371e4b39889700264ca0a62555fae01c742b482ec576f30576cce15cabd2","unstructured":"yes","targets":["method_input:bind#/methods/bind/args/properties/protocol"]},
"group#d8b4d1c356c516836f2bd5fbe418510c72228a9fef2010f8eb675fd5542a1ced":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"infrastructure","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d8b4d1c356c516836f2bd5fbe418510c72228a9fef2010f8eb675fd5542a1ced","unstructured":"yes","targets":["method_result:bind#/methods/bind/returns"]},
"group#aa36c90ccd066c83282aeaf6b39a97f473c32a4648f725062d62244cb396e47e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"aa36c90ccd066c83282aeaf6b39a97f473c32a4648f725062d62244cb396e47e","unstructured":"no","targets":["method_result:bind#/methods/bind/returns/properties/accepted_connections"]},
"group#9cac93d8bb6896505323f4662aaaea090eeaa69738b06e3aa21fa0c518d35c44":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9cac93d8bb6896505323f4662aaaea090eeaa69738b06e3aa21fa0c518d35c44","unstructured":"no","targets":["method_result:bind#/methods/bind/returns/properties/active_connections"]},
"group#673874441cef40f9bbe8920fd772226362f2354ab4b7612b51dc4ffc851c3921":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"673874441cef40f9bbe8920fd772226362f2354ab4b7612b51dc4ffc851c3921","unstructured":"no","targets":["method_result:bind#/methods/bind/returns/properties/binding_generation"]},
"group#06cc5d03f18e4b380b0ebfea28ecda8f788c31d18bbf9300ac3bfc6023c0bbb8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[20,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"06cc5d03f18e4b380b0ebfea28ecda8f788c31d18bbf9300ac3bfc6023c0bbb8","unstructured":"yes","targets":["method_result:bind#/methods/bind/returns/properties/generation"]},
"group#4d06dd2a452607e4b218ad75bf85608ce4b286dc1b2b94d0f294b9ad7b83930b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[20,980],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4d06dd2a452607e4b218ad75bf85608ce4b286dc1b2b94d0f294b9ad7b83930b","unstructured":"yes","targets":["method_result:bind#/methods/bind/returns/properties/path"]},
"group#b0ba7eae68cb0cadab2d60bb0fa1ed7df749d8aa15e35e097c576fae0c2b2904":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_2cce6fbde62d2997efd282ad_structured-v3_28","chunk_sha256":"786a3e282618266a4a6e7bedfd1e2b9a4399d46e020d6c5a8e1f07367c1247ff","source_sha256":"4f9e277a177adbcca9527612ce450a33dc6096773fa229d413d801d196c61985","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_assessment-results_schema.json","version_id":"ver_2cce6fbde62d2997efd282ad"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":890,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"b0ba7eae68cb0cadab2d60bb0fa1ed7df749d8aa15e35e097c576fae0c2b2904","unstructured":"yes","targets":["method_result:bind#/methods/bind/returns/properties/protocol"]},
"group#0e0508c2187cd8ee4f64ff6174313a38f39b44eaf985c7cbd2677750f976a7f6":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0e0508c2187cd8ee4f64ff6174313a38f39b44eaf985c7cbd2677750f976a7f6","unstructured":"no","targets":["method_result:bind#/methods/bind/returns/properties/requested_backlog"]},
"group#474d4e0342941f203f0c2162af70f28feb478f27ad4c70a451e6d944ed089c57":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"474d4e0342941f203f0c2162af70f28feb478f27ad4c70a451e6d944ed089c57","unstructured":"no","targets":["method_input:close#/methods/close/args"]},
"group#b4ffd621756b47c1220483049716b4605530c44a2a8b5b2c43474dbfebc5a823":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"code_schema","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b4ffd621756b47c1220483049716b4605530c44a2a8b5b2c43474dbfebc5a823","unstructured":"no","targets":["method_input:close#/methods/close/args/additionalProperties"]},
"group#fdea84481dd475a096f6b969bd89d9416d1376344db56365b116f9e48c687f8d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[20,980],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fdea84481dd475a096f6b969bd89d9416d1376344db56365b116f9e48c687f8d","unstructured":"yes","targets":["method_input:close#/methods/close/args/properties/path"]},
"group#567e32f470148477c6412a6e174e961f5aadd4604893796d116d704ea704dac1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"567e32f470148477c6412a6e174e961f5aadd4604893796d116d704ea704dac1","unstructured":"yes","targets":["method_result:close#/methods/close/returns"]},
"group#f793832e6ada970f10daf34c452f2c812bdaed738ffac00ab3352cb7f677f4a3":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"f793832e6ada970f10daf34c452f2c812bdaed738ffac00ab3352cb7f677f4a3","unstructured":"no","targets":["method_result:close#/methods/close/returns/properties/accepted_connections"]},
"group#d54af3753098ff223a1e52b9433e6fa27da5f08890758701ae16572c5e711fd4":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d54af3753098ff223a1e52b9433e6fa27da5f08890758701ae16572c5e711fd4","unstructured":"no","targets":["method_result:close#/methods/close/returns/properties/active_connections"]},
"group#61a7fffb4ee7366acfbf0e5a2aac3b6dab0d8713cdc346167483ec8eeb45d5cd":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"61a7fffb4ee7366acfbf0e5a2aac3b6dab0d8713cdc346167483ec8eeb45d5cd","unstructured":"no","targets":["method_result:close#/methods/close/returns/properties/binding_generation"]},
"group#907a1b55156ab9567e1eaaab720492ba03a6449f21908ee6340eb3c3430cb9b4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"907a1b55156ab9567e1eaaab720492ba03a6449f21908ee6340eb3c3430cb9b4","unstructured":"yes","targets":["method_result:close#/methods/close/returns/properties/generation"]},
"group#847cf215d6d1b13277e786a8b5f5bacbec556381a4807726e05195d691cc9908":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[20,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"847cf215d6d1b13277e786a8b5f5bacbec556381a4807726e05195d691cc9908","unstructured":"yes","targets":["method_result:close#/methods/close/returns/properties/path"]},
"group#6158b5593ab404b2fc4ce18685cc2f240205e5dc8e685b2a514e8554d58891c2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"6158b5593ab404b2fc4ce18685cc2f240205e5dc8e685b2a514e8554d58891c2","unstructured":"yes","targets":["method_result:close#/methods/close/returns/properties/protocol"]},
"group#494e108c18c736398b2fe72770940bc7f8adf9088ba939f8a6bfe080da60cdeb":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"494e108c18c736398b2fe72770940bc7f8adf9088ba939f8a6bfe080da60cdeb","unstructured":"no","targets":["method_result:close#/methods/close/returns/properties/requested_backlog"]},
"group#0f321ff59da0b27f7ebfd3370e583456067c68f981d51292633b00a25efc2fbe":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0f321ff59da0b27f7ebfd3370e583456067c68f981d51292633b00a25efc2fbe","unstructured":"no","targets":["method_input:listen#/methods/listen/args"]},
"group#2fabbc2ac651c4c29aa80575a54e71490c05690d4510606154ded3b9eea2ff11":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"infrastructure","ip":[10,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2fabbc2ac651c4c29aa80575a54e71490c05690d4510606154ded3b9eea2ff11","unstructured":"no","targets":["method_input:listen#/methods/listen/args/additionalProperties"]},
"group#ec8ff036c1fd66f0ffc17de8b7ab7b59918d6b5d966d592a9022f1b365bb8fda":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[30,980],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ec8ff036c1fd66f0ffc17de8b7ab7b59918d6b5d966d592a9022f1b365bb8fda","unstructured":"yes","targets":["method_input:listen#/methods/listen/args/properties/path"]},
"group#bd28cdccb1000f053ceaad6fd35a60b8f8eb294a337a8c8200c1667b2c3b9ac7":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"infrastructure","ip":[10,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"bd28cdccb1000f053ceaad6fd35a60b8f8eb294a337a8c8200c1667b2c3b9ac7","unstructured":"unresolved","targets":["method_result:listen#/methods/listen/returns"]},
"group#4bf10dd8f9458083599597ffd9d69f57724534d13ec968137d71039b7dcfa76b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"4bf10dd8f9458083599597ffd9d69f57724534d13ec968137d71039b7dcfa76b","unstructured":"no","targets":["method_result:listen#/methods/listen/returns/properties/accepted_connections"]},
"group#847ee8af7dacd0143831c2dde34f9ac763e43789deb698996f86224f93ef143a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"847ee8af7dacd0143831c2dde34f9ac763e43789deb698996f86224f93ef143a","unstructured":"no","targets":["method_result:listen#/methods/listen/returns/properties/active_connections"]},
"group#6a40bf7ddcde83450aafbc7934ff3b2a68afec8a4702de45650cd48595cb5a80":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6a40bf7ddcde83450aafbc7934ff3b2a68afec8a4702de45650cd48595cb5a80","unstructured":"no","targets":["method_result:listen#/methods/listen/returns/properties/binding_generation"]},
"group#8a115328ad7d1c725a6810613247790a29dc139cbb2cc99e9437505f39519822":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8a115328ad7d1c725a6810613247790a29dc139cbb2cc99e9437505f39519822","unstructured":"yes","targets":["method_result:listen#/methods/listen/returns/properties/generation"]},
"group#e90c09610720fb5f5b6731f684d1e030165df696ba93a74882119efcf39f017d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[20,980],"pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e90c09610720fb5f5b6731f684d1e030165df696ba93a74882119efcf39f017d","unstructured":"yes","targets":["method_result:listen#/methods/listen/returns/properties/path"]},
"group#11b26cccdc06d9f3bbc84f59a82ac6a6df6d17c197810073c970cd55e64ec847":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"11b26cccdc06d9f3bbc84f59a82ac6a6df6d17c197810073c970cd55e64ec847","unstructured":"yes","targets":["method_result:listen#/methods/listen/returns/properties/protocol"]},
"group#81d7eb30b6f16a2337d12142325eb709c2dc95cc671e26b45b44f9bf5aeb6d1d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"81d7eb30b6f16a2337d12142325eb709c2dc95cc671e26b45b44f9bf5aeb6d1d","unstructured":"no","targets":["method_result:listen#/methods/listen/returns/properties/requested_backlog"]}
}"####,
    }
}
// End source-owned Jev field context.
