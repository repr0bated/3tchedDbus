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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"dfdbbcdea3fcdd526d53fc67b13fc0306f45ccb7d6772948d8b0bbdf91dab9e0","st":[22,990,3],"unstructured":"yes","semantic_type_hint":"file_path"} */ /// Must equal the bridge's configured shared container socket path.
    pub path: String,
    #[serde(default = "default_protocol")]
    pub protocol: String,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListenInput {
    pub path: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[10,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"0712f5b7088c0f787319f3d859ca2b70e1699e47144a71deffe8670a89191a76","st":[8,900,3],"unstructured":"no","semantic_type_hint":"count"} */ /// Requested kernel backlog, 1..=65535; the kernel may cap it.
    #[serde(default = "default_backlog")]
    pub backlog: u32,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AcceptInput {
    pub path: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"effa32b03812dba7c67bf6ce93edf3202ae880e523a058d7a5f52ef904d0c93f","st":[29,660,3],"unstructured":"no","semantic_type_hint":"index"} */ /// Observe tonic's next accepted transport connection after this cursor.
    /// Omission starts after the current tail; no socket/FD is transferred.
    #[serde(default)]
    pub after_sequence: Option<u64>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1e3f8a0cff1147b311f09d9818433b9ed6aa0dfed21a3396912cdff8c2a32d64","st":[24,850,3],"unstructured":"yes","semantic_type_hint":"generic_identifier"} */ /// Supply a previous observation's generation to detect bridge restart.
    #[serde(default)]
    pub generation: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"906ed975a0a20af66b2a915352beea17b766405590b876e908aa04a6a3b35b1d","st":[17,1000,3],"unstructured":"no","semantic_type_hint":"duration"} */ /// Bounded wait, 0..=60 seconds. Omission is a nonblocking observation.
    #[serde(default)]
    pub timeout_secs: Option<u64>,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CloseInput {
    pub path: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"90b6627f8eae04135b5a0d33aef8857074b1a2d0f8ed780517ac969f57994476","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ /// Shut down actual active connections as well as the listener. A caller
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"466dd7e1d38319666a97688f2d9f550d245d436ce5e30972031496b7d6be5061","st":[64,980,3],"unstructured":"unresolved","semantic_type_hint":"status"} */ /// closed, bound, or listening; reported by the actual listener owner.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"infrastructure","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"037bd0c9c72e066662fb9a38862f23f1b50c33043fbdcb69083ce4ab815da2e9","st":[29,540,3],"unstructured":"no","semantic_type_hint":"unknown"} */ pub sequence: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[0,1000],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bcc1275cfa2ba3d0ea6354bc1e7c6114850abf1fb772bff9d2606b5d4ad4f540","st":[24,900,3],"unstructured":"yes","semantic_type_hint":"generic_identifier"} */ /// Observation identifier only; never a usable descriptor or session ID.
    pub connection_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"42a25b038ac994ea52d9f1639a1e89482cb85e90411bf8dfa60b98fed4ff66ab","st":[30,780,3],"unstructured":"no","semantic_type_hint":"integer"} */ pub binding_generation: u64,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_47f8704e370d838fbc634288_structured-v2_398","chunk_sha256":"714ea4f634219a25fc761830eca828848bafca74b30aabde300e5a27548c0469","source_sha256":"b8ff7f2b7f8232bbd42b14a4fbbe4dddc12ce81d556efcd76d19dd89519499b3","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_LOW-baseline-resolved-profile_catalog.json","version_id":"ver_47f8704e370d838fbc634288"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":860,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"addb4d5dddb9c70f92d43a81ea1e41bca8771c35d93f364dcb61ba2ff51e8be0","st":[68,990,3],"unstructured":"no","semantic_type_hint":"timestamp"} */ pub accepted_at_unix_ms: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"identity_access","ip":[0,1000],"pii":[820,590]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"a4d9047baac4860124b8185309359b7eda453133fa44cd7b85d86e89de0a3b8d","st":[72,990,3],"unstructured":"unresolved","semantic_type_hint":"user_identifier"} */ /// Kernel peer credentials, not proof of authenticated SID1/OIA1 identity.
    pub peer_uid: Option<u32>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"identity_access","ip":[0,1000],"pii":[500,510]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e7ed2f712c3dc779ba62ae2e9694f6e3c6e587a14b33503712ad0d954655aa5e","st":[30,510,3],"unstructured":"no","semantic_type_hint":"unknown"} */ pub peer_gid: Option<u32>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[0,1000],"pii":[360,640]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fede9674b1dfec0152d077f8bfe4fc9f3ce3b84d3101d07f267ae7ee4b6944f1","st":[30,710,3],"unstructured":"unresolved","semantic_type_hint":"integer"} */ pub peer_pid: Option<i32>,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct AcceptOutput {
    pub event: Option<AcceptedConnection>,
    pub observed_generation: String,
    pub cursor: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"4dba0029868accd18beab4435b90887d81c6afe7e1443ca21f1d7714ebbc51f1","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ /// True only when a positive requested wait expires without an event.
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
"group#dfdbbcdea3fcdd526d53fc67b13fc0306f45ccb7d6772948d8b0bbdf91dab9e0":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"dfdbbcdea3fcdd526d53fc67b13fc0306f45ccb7d6772948d8b0bbdf91dab9e0","st":[22,990,3],"unstructured":"yes","targets":["method_input:bind#/methods/bind/args/properties/path"]},
"group#0712f5b7088c0f787319f3d859ca2b70e1699e47144a71deffe8670a89191a76":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[10,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"0712f5b7088c0f787319f3d859ca2b70e1699e47144a71deffe8670a89191a76","st":[8,900,3],"unstructured":"no","targets":["method_input:listen#/methods/listen/args/properties/backlog"]},
"group#effa32b03812dba7c67bf6ce93edf3202ae880e523a058d7a5f52ef904d0c93f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"effa32b03812dba7c67bf6ce93edf3202ae880e523a058d7a5f52ef904d0c93f","st":[29,660,3],"unstructured":"no","targets":["method_input:accept#/methods/accept/args/properties/after_sequence"]},
"group#1e3f8a0cff1147b311f09d9818433b9ed6aa0dfed21a3396912cdff8c2a32d64":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1e3f8a0cff1147b311f09d9818433b9ed6aa0dfed21a3396912cdff8c2a32d64","st":[24,850,3],"unstructured":"yes","targets":["method_input:accept#/methods/accept/args/properties/generation"]},
"group#906ed975a0a20af66b2a915352beea17b766405590b876e908aa04a6a3b35b1d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"906ed975a0a20af66b2a915352beea17b766405590b876e908aa04a6a3b35b1d","st":[17,1000,3],"unstructured":"no","targets":["method_input:accept#/methods/accept/args/properties/timeout_secs"]},
"group#90b6627f8eae04135b5a0d33aef8857074b1a2d0f8ed780517ac969f57994476":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"90b6627f8eae04135b5a0d33aef8857074b1a2d0f8ed780517ac969f57994476","st":[1,1000,3],"unstructured":"no","targets":["method_input:close#/methods/close/args/properties/force"]},
"group#466dd7e1d38319666a97688f2d9f550d245d436ce5e30972031496b7d6be5061":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"466dd7e1d38319666a97688f2d9f550d245d436ce5e30972031496b7d6be5061","st":[64,980,3],"unstructured":"unresolved","targets":["method_result:bind#/methods/bind/returns/properties/phase","method_result:close#/methods/close/returns/properties/phase","method_result:listen#/methods/listen/returns/properties/phase","state#/fields/phase"]},
"group#037bd0c9c72e066662fb9a38862f23f1b50c33043fbdcb69083ce4ab815da2e9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"infrastructure","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"037bd0c9c72e066662fb9a38862f23f1b50c33043fbdcb69083ce4ab815da2e9","st":[29,540,3],"unstructured":"no","targets":["method_result:accept#/methods/accept/returns/$defs/AcceptedConnection/properties/sequence"]},
"group#bcc1275cfa2ba3d0ea6354bc1e7c6114850abf1fb772bff9d2606b5d4ad4f540":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[0,1000],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bcc1275cfa2ba3d0ea6354bc1e7c6114850abf1fb772bff9d2606b5d4ad4f540","st":[24,900,3],"unstructured":"yes","targets":["method_result:accept#/methods/accept/returns/$defs/AcceptedConnection/properties/connection_id"]},
"group#42a25b038ac994ea52d9f1639a1e89482cb85e90411bf8dfa60b98fed4ff66ab":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"42a25b038ac994ea52d9f1639a1e89482cb85e90411bf8dfa60b98fed4ff66ab","st":[30,780,3],"unstructured":"no","targets":["method_result:accept#/methods/accept/returns/$defs/AcceptedConnection/properties/binding_generation"]},
"group#addb4d5dddb9c70f92d43a81ea1e41bca8771c35d93f364dcb61ba2ff51e8be0":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_47f8704e370d838fbc634288_structured-v2_398","chunk_sha256":"714ea4f634219a25fc761830eca828848bafca74b30aabde300e5a27548c0469","source_sha256":"b8ff7f2b7f8232bbd42b14a4fbbe4dddc12ce81d556efcd76d19dd89519499b3","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_LOW-baseline-resolved-profile_catalog.json","version_id":"ver_47f8704e370d838fbc634288"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":860,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"addb4d5dddb9c70f92d43a81ea1e41bca8771c35d93f364dcb61ba2ff51e8be0","st":[68,990,3],"unstructured":"no","targets":["method_result:accept#/methods/accept/returns/$defs/AcceptedConnection/properties/accepted_at_unix_ms"]},
"group#a4d9047baac4860124b8185309359b7eda453133fa44cd7b85d86e89de0a3b8d":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"identity_access","ip":[0,1000],"pii":[820,590]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"a4d9047baac4860124b8185309359b7eda453133fa44cd7b85d86e89de0a3b8d","st":[72,990,3],"unstructured":"unresolved","targets":["method_result:accept#/methods/accept/returns/$defs/AcceptedConnection/properties/peer_uid"]},
"group#e7ed2f712c3dc779ba62ae2e9694f6e3c6e587a14b33503712ad0d954655aa5e":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"identity_access","ip":[0,1000],"pii":[500,510]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e7ed2f712c3dc779ba62ae2e9694f6e3c6e587a14b33503712ad0d954655aa5e","st":[30,510,3],"unstructured":"no","targets":["method_result:accept#/methods/accept/returns/$defs/AcceptedConnection/properties/peer_gid"]},
"group#fede9674b1dfec0152d077f8bfe4fc9f3ce3b84d3101d07f267ae7ee4b6944f1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[0,1000],"pii":[360,640]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fede9674b1dfec0152d077f8bfe4fc9f3ce3b84d3101d07f267ae7ee4b6944f1","st":[30,710,3],"unstructured":"unresolved","targets":["method_result:accept#/methods/accept/returns/$defs/AcceptedConnection/properties/peer_pid"]},
"group#4dba0029868accd18beab4435b90887d81c6afe7e1443ca21f1d7714ebbc51f1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"4dba0029868accd18beab4435b90887d81c6afe7e1443ca21f1d7714ebbc51f1","st":[1,1000,3],"unstructured":"no","targets":["method_result:accept#/methods/accept/returns/properties/timed_out"]},
"group#9a0148d461d3332c3fd7e7ad945d7a88e195b8a6083f19f87392bcbeaa213a64":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"9a0148d461d3332c3fd7e7ad945d7a88e195b8a6083f19f87392bcbeaa213a64","st":[8,880,3],"unstructured":"no","targets":["state#/fields/accepted_connections"]},
"group#5024a66ef4646e9b9650645120d6c8e15e1d70777206747af9a9ba61490c1767":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5024a66ef4646e9b9650645120d6c8e15e1d70777206747af9a9ba61490c1767","st":[8,970,3],"unstructured":"no","targets":["state#/fields/active_connections"]},
"group#b2f3dc8074398b5062bd4b650698b67944d88a4a335aabf555367acfa2fcdcb4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b2f3dc8074398b5062bd4b650698b67944d88a4a335aabf555367acfa2fcdcb4","st":[30,740,3],"unstructured":"no","targets":["state#/fields/binding_generation"]},
"group#fb0f6947479522f006da119a805919bb4f92ae3259c9989ff95b7ac9a07884bc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fb0f6947479522f006da119a805919bb4f92ae3259c9989ff95b7ac9a07884bc","st":[24,650,3],"unstructured":"yes","targets":["state#/fields/generation"]},
"group#ccebf921f2b42c6a4fa1fae213daa1ad38a2e2c5e9053dd85344bcde8fdfe424":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[20,980],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ccebf921f2b42c6a4fa1fae213daa1ad38a2e2c5e9053dd85344bcde8fdfe424","st":[22,880,3],"unstructured":"yes","targets":["state#/fields/path"]},
"group#f319f6fa9ea0d34cfe1258b9520ba42c12e4f8f310378326e26ebb5f8c371804":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"f319f6fa9ea0d34cfe1258b9520ba42c12e4f8f310378326e26ebb5f8c371804","st":[66,460,3],"unstructured":"yes","targets":["state#/fields/protocol"]},
"group#e5b2dfaa1ec5ef39ec239a686033b7affe4095ee59c1bcd32bbcc3cd406ce5ad":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e5b2dfaa1ec5ef39ec239a686033b7affe4095ee59c1bcd32bbcc3cd406ce5ad","st":[8,770,3],"unstructured":"no","targets":["state#/fields/requested_backlog"]},
"group#83f2746ef8fe59c1fae79d3077d898508c44efde1136b57150927363327f84cf":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"infrastructure","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"83f2746ef8fe59c1fae79d3077d898508c44efde1136b57150927363327f84cf","st":[65,1000,2],"unstructured":"yes","targets":["method_input:accept#/methods/accept/args"]},
"group#a688edbdc8b8f4aea10289a26f26f532f356841457282729cdf07ce4ed0bb578":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"code_schema","ip":[20,980],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a688edbdc8b8f4aea10289a26f26f532f356841457282729cdf07ce4ed0bb578","st":[58,1000,2],"unstructured":"no","targets":["method_input:accept#/methods/accept/args/additionalProperties"]},
"group#29994db4728103b2758a317b6c5662fef196100c840c4290856e90f420461699":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_281d6a31c6061ee16378e499_structured-v3_14","chunk_sha256":"beb31117405b55c1f101ff90e29a41ef5e33223670729a2c7eca00e1ba873266","source_sha256":"800ac0212d43c1b228e55e931ca31c2c25ee7ec7b9d1702a2973a64553458acf","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/internal_spec_documents/caching_spec.md","version_id":"ver_281d6a31c6061ee16378e499"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":810,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"29994db4728103b2758a317b6c5662fef196100c840c4290856e90f420461699","st":[22,920,3],"unstructured":"yes","targets":["method_input:accept#/methods/accept/args/properties/path"]},
"group#2b3429a89b7d14e86888a4ad1f9d5ed70f803ecafb7b882f25d56f273f7edfee":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"infrastructure","ip":[10,990],"pii":[180,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2b3429a89b7d14e86888a4ad1f9d5ed70f803ecafb7b882f25d56f273f7edfee","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:accept#/methods/accept/returns"]},
"group#adf700ff5f9acaadd150a3864cd4408c9ec6f9d657c21cf54dce96c50eff4609":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"infrastructure","ip":[10,990],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"adf700ff5f9acaadd150a3864cd4408c9ec6f9d657c21cf54dce96c50eff4609","st":[65,970,3],"unstructured":"unresolved","targets":["method_result:accept#/methods/accept/returns/$defs/AcceptedConnection"]},
"group#b5ba2e2cf104d191bb5534830ef62fc7ef0563e968350b9e7632a8736296f7ec":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b5ba2e2cf104d191bb5534830ef62fc7ef0563e968350b9e7632a8736296f7ec","st":[30,540,3],"unstructured":"no","targets":["method_result:accept#/methods/accept/returns/properties/cursor"]},
"group#3d2a7724ddfc49989e15076f68a0721177a9538e68b3407141922dfeae7584c3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[10,990],"pii":[230,780]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3d2a7724ddfc49989e15076f68a0721177a9538e68b3407141922dfeae7584c3","st":[70,480,3],"unstructured":"unresolved","targets":["method_result:accept#/methods/accept/returns/properties/event"]},
"group#d15d14325086e148721b71c0c19c27b0ff7ef8dc96a4747a38cdfb12d7e79a67":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"infrastructure","ip":[10,990],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d15d14325086e148721b71c0c19c27b0ff7ef8dc96a4747a38cdfb12d7e79a67","st":[59,1000,2],"unstructured":"unresolved","targets":["method_result:accept#/methods/accept/returns/properties/event/anyOf/0"]},
"group#f3aaa53fe78c056eef530433f091389201db77b98dbe32965ed65245dbcc8293":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f3aaa53fe78c056eef530433f091389201db77b98dbe32965ed65245dbcc8293","st":[40,1000,2],"unstructured":"no","targets":["method_result:accept#/methods/accept/returns/properties/event/anyOf/1"]},
"group#0acf6b59f3128c0bc28bffeb603dd4e5738f22adfb0896795b192050484e2731":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0acf6b59f3128c0bc28bffeb603dd4e5738f22adfb0896795b192050484e2731","st":[24,730,3],"unstructured":"yes","targets":["method_result:accept#/methods/accept/returns/properties/observed_generation"]},
"group#e380214d7144e3e38ea48bfe4d5bdf8a178953ebd4a38899755f915b80bd072e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"infrastructure","ip":[10,990],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e380214d7144e3e38ea48bfe4d5bdf8a178953ebd4a38899755f915b80bd072e","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:bind#/methods/bind/args"]},
"group#6c37a76015b81b5df3bcb6884eec9e2218ab36fb5238823bdff25a089fc2d0dd":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"code_schema","ip":[20,980],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6c37a76015b81b5df3bcb6884eec9e2218ab36fb5238823bdff25a089fc2d0dd","st":[58,1000,2],"unstructured":"no","targets":["method_input:bind#/methods/bind/args/additionalProperties"]},
"group#f03b998612f5130c02e32718a012434e73f958ef6e6109e57020ff698ae0c0d5":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_281d6a31c6061ee16378e499_structured-v3_7","chunk_sha256":"86bd156ca577f9f86c93f49dcd68e54d933a925c599ceb49f42d62e45d130a5e","source_sha256":"800ac0212d43c1b228e55e931ca31c2c25ee7ec7b9d1702a2973a64553458acf","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/internal_spec_documents/caching_spec.md","version_id":"ver_281d6a31c6061ee16378e499"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":780,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"f03b998612f5130c02e32718a012434e73f958ef6e6109e57020ff698ae0c0d5","st":[66,440,3],"unstructured":"yes","targets":["method_input:bind#/methods/bind/args/properties/protocol"]},
"group#4214b66b949341f8fa32f8e4379b8a5a3d6d1f2725aa8cceb7f45943f9344da5":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"infrastructure","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4214b66b949341f8fa32f8e4379b8a5a3d6d1f2725aa8cceb7f45943f9344da5","st":[65,1000,2],"unstructured":"yes","targets":["method_result:bind#/methods/bind/returns"]},
"group#7c569f771a929e4b3971ca1d19aca260cabbc83f52fdb6807902510355181d41":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"7c569f771a929e4b3971ca1d19aca260cabbc83f52fdb6807902510355181d41","st":[8,620,3],"unstructured":"no","targets":["method_result:bind#/methods/bind/returns/properties/accepted_connections"]},
"group#861f2376ee67cc8c02113482bce8ff05659d393440f94983688bb028dcbf9913":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"861f2376ee67cc8c02113482bce8ff05659d393440f94983688bb028dcbf9913","st":[8,940,3],"unstructured":"no","targets":["method_result:bind#/methods/bind/returns/properties/active_connections"]},
"group#d47955e0ca100454c25df444921ca3f6af89561606176934acfa75386318b15e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d47955e0ca100454c25df444921ca3f6af89561606176934acfa75386318b15e","st":[30,760,3],"unstructured":"no","targets":["method_result:bind#/methods/bind/returns/properties/binding_generation"]},
"group#67d75b37a19706fc4448c96cff951a166d17046273b39686a40d293160f7a907":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[20,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"67d75b37a19706fc4448c96cff951a166d17046273b39686a40d293160f7a907","st":[24,790,3],"unstructured":"yes","targets":["method_result:bind#/methods/bind/returns/properties/generation"]},
"group#5774600a7ec19f3d64231f39e98897bc49a1b5eb0e446f351e18f7bd280da963":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[20,980],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5774600a7ec19f3d64231f39e98897bc49a1b5eb0e446f351e18f7bd280da963","st":[22,890,3],"unstructured":"yes","targets":["method_result:bind#/methods/bind/returns/properties/path"]},
"group#9a84fe0166cf29403e54a742e66154d14d3c165620aa2c73bd9cef9fd4aeb964":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_2cce6fbde62d2997efd282ad_structured-v3_28","chunk_sha256":"786a3e282618266a4a6e7bedfd1e2b9a4399d46e020d6c5a8e1f07367c1247ff","source_sha256":"4f9e277a177adbcca9527612ce450a33dc6096773fa229d413d801d196c61985","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_assessment-results_schema.json","version_id":"ver_2cce6fbde62d2997efd282ad"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":890,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"9a84fe0166cf29403e54a742e66154d14d3c165620aa2c73bd9cef9fd4aeb964","st":[66,630,3],"unstructured":"yes","targets":["method_result:bind#/methods/bind/returns/properties/protocol"]},
"group#56bfafa7b0101e330849d06b5ebab93de9223091bc938f0c5e7be659c1e67cd5":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"56bfafa7b0101e330849d06b5ebab93de9223091bc938f0c5e7be659c1e67cd5","st":[8,830,3],"unstructured":"no","targets":["method_result:bind#/methods/bind/returns/properties/requested_backlog"]},
"group#ea88c2a2e45b68afa9e269b07037705435e690be9695dc0cc4edbb538a24e31a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ea88c2a2e45b68afa9e269b07037705435e690be9695dc0cc4edbb538a24e31a","st":[65,1000,2],"unstructured":"no","targets":["method_input:close#/methods/close/args"]},
"group#63d5eb98a6115a31eac3e7bc1012c22a5c65a8a37ea294db85ebc40a95561ea6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"code_schema","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"63d5eb98a6115a31eac3e7bc1012c22a5c65a8a37ea294db85ebc40a95561ea6","st":[58,1000,2],"unstructured":"no","targets":["method_input:close#/methods/close/args/additionalProperties"]},
"group#8c9667314253ddc09d2b50eecd7e18a9fe25248c4cadd5e852707c0ce69a2a35":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[20,980],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8c9667314253ddc09d2b50eecd7e18a9fe25248c4cadd5e852707c0ce69a2a35","st":[22,920,3],"unstructured":"yes","targets":["method_input:close#/methods/close/args/properties/path"]},
"group#137d527cef1e090abb2ac6f69beb6f3dcd1da24d1a6d8b0b93c30ebc2c891238":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"137d527cef1e090abb2ac6f69beb6f3dcd1da24d1a6d8b0b93c30ebc2c891238","st":[65,1000,2],"unstructured":"yes","targets":["method_result:close#/methods/close/returns"]},
"group#fa26fc1e8488fd3345d350eb6b679c696b5e958ac9de66edab1d56a077420e0f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"fa26fc1e8488fd3345d350eb6b679c696b5e958ac9de66edab1d56a077420e0f","st":[8,750,3],"unstructured":"no","targets":["method_result:close#/methods/close/returns/properties/accepted_connections"]},
"group#60677a93bfb97f2a246d2723aa867b3ceabe88323e03eb1d9c396d35b9042ada":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"60677a93bfb97f2a246d2723aa867b3ceabe88323e03eb1d9c396d35b9042ada","st":[8,940,3],"unstructured":"no","targets":["method_result:close#/methods/close/returns/properties/active_connections"]},
"group#0be6243a267685ebb6646cdc517ffe16676f719483658a6bfc629904244efdaa":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0be6243a267685ebb6646cdc517ffe16676f719483658a6bfc629904244efdaa","st":[30,740,3],"unstructured":"no","targets":["method_result:close#/methods/close/returns/properties/binding_generation"]},
"group#252b28faa71f08ca7f3239f73e39d1133a4b59a43ad65b942eecbb44df31e452":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"252b28faa71f08ca7f3239f73e39d1133a4b59a43ad65b942eecbb44df31e452","st":[24,720,3],"unstructured":"yes","targets":["method_result:close#/methods/close/returns/properties/generation"]},
"group#49844377590aa4d8d75d77b921b6aab54c6548d53a22e8a09c362c8ed52a0534":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[20,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"49844377590aa4d8d75d77b921b6aab54c6548d53a22e8a09c362c8ed52a0534","st":[22,940,3],"unstructured":"yes","targets":["method_result:close#/methods/close/returns/properties/path"]},
"group#b8902d27d422bfb93807236a984729d9ccb4d5e996cfb34e2c7863c241c7309c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"b8902d27d422bfb93807236a984729d9ccb4d5e996cfb34e2c7863c241c7309c","st":[66,440,3],"unstructured":"yes","targets":["method_result:close#/methods/close/returns/properties/protocol"]},
"group#e406a2ea333eeae7c78e831f552232387e3cc695d91dc40778f427274f10dfce":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e406a2ea333eeae7c78e831f552232387e3cc695d91dc40778f427274f10dfce","st":[8,860,3],"unstructured":"no","targets":["method_result:close#/methods/close/returns/properties/requested_backlog"]},
"group#356292c672636e557f4c3baf4182996abe396055b04b386bacbf67148479de16":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"356292c672636e557f4c3baf4182996abe396055b04b386bacbf67148479de16","st":[65,1000,2],"unstructured":"no","targets":["method_input:listen#/methods/listen/args"]},
"group#d74c253751b75ec6f2c53ebf7bc0da9c3e9400d107ce33f35944074a46ebbc4e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"infrastructure","ip":[10,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d74c253751b75ec6f2c53ebf7bc0da9c3e9400d107ce33f35944074a46ebbc4e","st":[58,1000,2],"unstructured":"no","targets":["method_input:listen#/methods/listen/args/additionalProperties"]},
"group#5e2c11a3b89c22630ad8ed5898bef491d3ec5d934eb5820e02cb534b18418639":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[30,980],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5e2c11a3b89c22630ad8ed5898bef491d3ec5d934eb5820e02cb534b18418639","st":[22,920,3],"unstructured":"yes","targets":["method_input:listen#/methods/listen/args/properties/path"]},
"group#b84194bfbf5c57aff6986953c3a4b7426eaa97d9fd4c15e068b847b81ca2bf26":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"infrastructure","ip":[10,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b84194bfbf5c57aff6986953c3a4b7426eaa97d9fd4c15e068b847b81ca2bf26","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:listen#/methods/listen/returns"]},
"group#5f8996b0b728bf4cf135c8c7ebcdc1fe7f9e6bc22246f3df0442e8121f6a5285":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"5f8996b0b728bf4cf135c8c7ebcdc1fe7f9e6bc22246f3df0442e8121f6a5285","st":[8,620,3],"unstructured":"no","targets":["method_result:listen#/methods/listen/returns/properties/accepted_connections"]},
"group#4fbec3ec81e31f5d91c3f126b87d9ba12a392b917d34ed2dbf9fde5180b6ec99":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4fbec3ec81e31f5d91c3f126b87d9ba12a392b917d34ed2dbf9fde5180b6ec99","st":[8,930,3],"unstructured":"no","targets":["method_result:listen#/methods/listen/returns/properties/active_connections"]},
"group#d4fc996d8f66fd195677ee2fbd3079678ee7952522b73db8f50906d4bbdc3479":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d4fc996d8f66fd195677ee2fbd3079678ee7952522b73db8f50906d4bbdc3479","st":[30,730,3],"unstructured":"no","targets":["method_result:listen#/methods/listen/returns/properties/binding_generation"]},
"group#ad5448a4170bb977c22deeeb6c847d1a41891747128f4501606195f06f99ee14":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ad5448a4170bb977c22deeeb6c847d1a41891747128f4501606195f06f99ee14","st":[24,650,3],"unstructured":"yes","targets":["method_result:listen#/methods/listen/returns/properties/generation"]},
"group#f8f2e2b7526d33ebeb1a1986de4693e667af16e1375278913542e5c87f71c96f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[20,980],"pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f8f2e2b7526d33ebeb1a1986de4693e667af16e1375278913542e5c87f71c96f","st":[22,940,3],"unstructured":"yes","targets":["method_result:listen#/methods/listen/returns/properties/path"]},
"group#9fc92fafb8b75e895d4dc96e35d8949569a38c1cd7553253af97bc01085edeed":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9fc92fafb8b75e895d4dc96e35d8949569a38c1cd7553253af97bc01085edeed","st":[66,590,3],"unstructured":"yes","targets":["method_result:listen#/methods/listen/returns/properties/protocol"]},
"group#1a3ab76989a20d29f6b4b7e5bec8a3d10859f7170fb8065857684c4f6754e8ae":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1a3ab76989a20d29f6b4b7e5bec8a3d10859f7170fb8065857684c4f6754e8ae","st":[8,750,3],"unstructured":"no","targets":["method_result:listen#/methods/listen/returns/properties/requested_backlog"]}
}"####,
    }
}
// End source-owned Jev field context.
