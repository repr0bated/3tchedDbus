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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"d11acc8881d2ac4cece02bf7732f9ce277bc333e3b147d156d36424394246729","unstructured":"yes"} */ /// Must equal the bridge's configured shared container socket path.
    pub path: String,
    #[serde(default = "default_protocol")]
    pub protocol: String,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListenInput {
    pub path: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"f6fe687c904be4485adc9690256f3885054bd39530a81387bd59d03f55bbc1d8","unstructured":"no"} */ /// Requested kernel backlog, 1..=65535; the kernel may cap it.
    #[serde(default = "default_backlog")]
    pub backlog: u32,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AcceptInput {
    pub path: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9ce026c72c81c5a9ebd2d5bd97da6bfc731d487f2fffe2674fd7dbe7a7b09fe7","unstructured":"no"} */ /// Observe tonic's next accepted transport connection after this cursor.
    /// Omission starts after the current tail; no socket/FD is transferred.
    #[serde(default)]
    pub after_sequence: Option<u64>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8c3ca65e255bd4dc334d4eef2065a9c7d8887581323f056832e22dfeedbe6515","unstructured":"yes"} */ /// Supply a previous observation's generation to detect bridge restart.
    #[serde(default)]
    pub generation: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8cdf2d1994f00ee2c94b9245799dcacf438c50befc908a65fce13319a817a5b4","unstructured":"no"} */ /// Bounded wait, 0..=60 seconds. Omission is a nonblocking observation.
    #[serde(default)]
    pub timeout_secs: Option<u64>,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CloseInput {
    pub path: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"ac809a1c64a73f6c5c54ed2fd79e8c0a55fab45158b6c06b7294cf2a849dab4a","unstructured":"no"} */ /// Shut down actual active connections as well as the listener. A caller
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"97849f0fde8c77b907a820fff25565948d2410c80aba10993f6ef78ef0583d6b","unstructured":"unresolved"} */ /// closed, bound, or listening; reported by the actual listener owner.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9a9e7d792b59571d27bf507cad2082baa729b1e1e1a54b49eccd2d8e1ba7ae78","unstructured":"no"} */ pub sequence: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c9802a703e667060518b0828a35f602e6bf71ed546af0fb69975bf71bee71317","unstructured":"yes"} */ /// Observation identifier only; never a usable descriptor or session ID.
    pub connection_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"162d6bca350f337ecbb667fcdb239ef1161fff75954fa48acd1825b4a1d2a199","unstructured":"no"} */ pub binding_generation: u64,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_47f8704e370d838fbc634288_structured-v2_398","chunk_sha256":"714ea4f634219a25fc761830eca828848bafca74b30aabde300e5a27548c0469","source_sha256":"b8ff7f2b7f8232bbd42b14a4fbbe4dddc12ce81d556efcd76d19dd89519499b3","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_LOW-baseline-resolved-profile_catalog.json","version_id":"ver_47f8704e370d838fbc634288"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"51a2ac043c5117cfdc89ac4a434db49968ef9ffcb0c16988213175c7d4a6b82b","unstructured":"no"} */ pub accepted_at_unix_ms: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"593c31b40e36250c4c7c575ecf6502643680cfcad6574acae9de548678f1d2b0","unstructured":"unresolved"} */ /// Kernel peer credentials, not proof of authenticated SID1/OIA1 identity.
    pub peer_uid: Option<u32>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5ef210dcd6068397832c8b290d043bcc2e63024038b5fd03fd2143ac189e07f8","unstructured":"no"} */ pub peer_gid: Option<u32>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7c746b3de56bd6bc3faaca0573f5036e170e801b29b1d65d3fd19da751ad755b","unstructured":"unresolved"} */ pub peer_pid: Option<i32>,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct AcceptOutput {
    pub event: Option<AcceptedConnection>,
    pub observed_generation: String,
    pub cursor: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"93d7033d88af6af2ac56e7dd484ea76cbc80080bd3cf82a659db5b02c4ea39b5","unstructured":"no"} */ /// True only when a positive requested wait expires without an event.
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
"group#d11acc8881d2ac4cece02bf7732f9ce277bc333e3b147d156d36424394246729":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"d11acc8881d2ac4cece02bf7732f9ce277bc333e3b147d156d36424394246729","unstructured":"yes","targets":["method_input:bind#/methods/bind/args/properties/path"]},
"group#f6fe687c904be4485adc9690256f3885054bd39530a81387bd59d03f55bbc1d8":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"f6fe687c904be4485adc9690256f3885054bd39530a81387bd59d03f55bbc1d8","unstructured":"no","targets":["method_input:listen#/methods/listen/args/properties/backlog"]},
"group#9ce026c72c81c5a9ebd2d5bd97da6bfc731d487f2fffe2674fd7dbe7a7b09fe7":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9ce026c72c81c5a9ebd2d5bd97da6bfc731d487f2fffe2674fd7dbe7a7b09fe7","unstructured":"no","targets":["method_input:accept#/methods/accept/args/properties/after_sequence"]},
"group#8c3ca65e255bd4dc334d4eef2065a9c7d8887581323f056832e22dfeedbe6515":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8c3ca65e255bd4dc334d4eef2065a9c7d8887581323f056832e22dfeedbe6515","unstructured":"yes","targets":["method_input:accept#/methods/accept/args/properties/generation"]},
"group#8cdf2d1994f00ee2c94b9245799dcacf438c50befc908a65fce13319a817a5b4":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8cdf2d1994f00ee2c94b9245799dcacf438c50befc908a65fce13319a817a5b4","unstructured":"no","targets":["method_input:accept#/methods/accept/args/properties/timeout_secs"]},
"group#ac809a1c64a73f6c5c54ed2fd79e8c0a55fab45158b6c06b7294cf2a849dab4a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"ac809a1c64a73f6c5c54ed2fd79e8c0a55fab45158b6c06b7294cf2a849dab4a","unstructured":"no","targets":["method_input:close#/methods/close/args/properties/force"]},
"group#97849f0fde8c77b907a820fff25565948d2410c80aba10993f6ef78ef0583d6b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"97849f0fde8c77b907a820fff25565948d2410c80aba10993f6ef78ef0583d6b","unstructured":"unresolved","targets":["method_result:bind#/methods/bind/returns/properties/phase","method_result:close#/methods/close/returns/properties/phase","method_result:listen#/methods/listen/returns/properties/phase","state#/fields/phase"]},
"group#9a9e7d792b59571d27bf507cad2082baa729b1e1e1a54b49eccd2d8e1ba7ae78":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9a9e7d792b59571d27bf507cad2082baa729b1e1e1a54b49eccd2d8e1ba7ae78","unstructured":"no","targets":["method_result:accept#/methods/accept/returns/$defs/AcceptedConnection/properties/sequence"]},
"group#c9802a703e667060518b0828a35f602e6bf71ed546af0fb69975bf71bee71317":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c9802a703e667060518b0828a35f602e6bf71ed546af0fb69975bf71bee71317","unstructured":"yes","targets":["method_result:accept#/methods/accept/returns/$defs/AcceptedConnection/properties/connection_id"]},
"group#162d6bca350f337ecbb667fcdb239ef1161fff75954fa48acd1825b4a1d2a199":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"162d6bca350f337ecbb667fcdb239ef1161fff75954fa48acd1825b4a1d2a199","unstructured":"no","targets":["method_result:accept#/methods/accept/returns/$defs/AcceptedConnection/properties/binding_generation"]},
"group#51a2ac043c5117cfdc89ac4a434db49968ef9ffcb0c16988213175c7d4a6b82b":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_47f8704e370d838fbc634288_structured-v2_398","chunk_sha256":"714ea4f634219a25fc761830eca828848bafca74b30aabde300e5a27548c0469","source_sha256":"b8ff7f2b7f8232bbd42b14a4fbbe4dddc12ce81d556efcd76d19dd89519499b3","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_LOW-baseline-resolved-profile_catalog.json","version_id":"ver_47f8704e370d838fbc634288"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"51a2ac043c5117cfdc89ac4a434db49968ef9ffcb0c16988213175c7d4a6b82b","unstructured":"no","targets":["method_result:accept#/methods/accept/returns/$defs/AcceptedConnection/properties/accepted_at_unix_ms"]},
"group#593c31b40e36250c4c7c575ecf6502643680cfcad6574acae9de548678f1d2b0":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"593c31b40e36250c4c7c575ecf6502643680cfcad6574acae9de548678f1d2b0","unstructured":"unresolved","targets":["method_result:accept#/methods/accept/returns/$defs/AcceptedConnection/properties/peer_uid"]},
"group#5ef210dcd6068397832c8b290d043bcc2e63024038b5fd03fd2143ac189e07f8":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5ef210dcd6068397832c8b290d043bcc2e63024038b5fd03fd2143ac189e07f8","unstructured":"no","targets":["method_result:accept#/methods/accept/returns/$defs/AcceptedConnection/properties/peer_gid"]},
"group#7c746b3de56bd6bc3faaca0573f5036e170e801b29b1d65d3fd19da751ad755b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7c746b3de56bd6bc3faaca0573f5036e170e801b29b1d65d3fd19da751ad755b","unstructured":"unresolved","targets":["method_result:accept#/methods/accept/returns/$defs/AcceptedConnection/properties/peer_pid"]},
"group#93d7033d88af6af2ac56e7dd484ea76cbc80080bd3cf82a659db5b02c4ea39b5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"93d7033d88af6af2ac56e7dd484ea76cbc80080bd3cf82a659db5b02c4ea39b5","unstructured":"no","targets":["method_result:accept#/methods/accept/returns/properties/timed_out"]},
"group#9aa40beb28984bef2f68ed839a6a09bda46c66749809b1f024ed0d070991f256":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"9aa40beb28984bef2f68ed839a6a09bda46c66749809b1f024ed0d070991f256","unstructured":"no","targets":["state#/fields/accepted_connections"]},
"group#d1c9d60ffdd25ae289d86f7ba3d97f22cb724c76275f8d27d9e8e42afdbbb079":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d1c9d60ffdd25ae289d86f7ba3d97f22cb724c76275f8d27d9e8e42afdbbb079","unstructured":"no","targets":["state#/fields/active_connections"]},
"group#2bbb53bb0fb89f18b6cdfff7ed98b16b6b8bfd9aa3503fecea5e1d29f0fe9ce1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2bbb53bb0fb89f18b6cdfff7ed98b16b6b8bfd9aa3503fecea5e1d29f0fe9ce1","unstructured":"no","targets":["state#/fields/binding_generation"]},
"group#ef662fdc6192d61d2faf5e9ec1d436ff5cbaff0e00c15e20cf45074ea1230a55":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ef662fdc6192d61d2faf5e9ec1d436ff5cbaff0e00c15e20cf45074ea1230a55","unstructured":"yes","targets":["state#/fields/generation"]},
"group#a68c89fd32a80d7612e18227f780502e1d4ace01e3d0c984f325e643d0bd016e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a68c89fd32a80d7612e18227f780502e1d4ace01e3d0c984f325e643d0bd016e","unstructured":"yes","targets":["state#/fields/path"]},
"group#b99961c00070da4ebf6bd0f215a500f8da7c9c7d9081b7c77387c320c646c018":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"b99961c00070da4ebf6bd0f215a500f8da7c9c7d9081b7c77387c320c646c018","unstructured":"yes","targets":["state#/fields/protocol"]},
"group#509be46f4ac3385547ee4b5d9da4d20f8e54d73492f39cae329c240e11464eb4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"509be46f4ac3385547ee4b5d9da4d20f8e54d73492f39cae329c240e11464eb4","unstructured":"no","targets":["state#/fields/requested_backlog"]},
"group#d4b4c809244361862a8b0ed69dcebdf04dfa7d96850ca9346aaae36e8e185fe8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d4b4c809244361862a8b0ed69dcebdf04dfa7d96850ca9346aaae36e8e185fe8","unstructured":"yes","targets":["method_input:accept#/methods/accept/args"]},
"group#260f4473524f7132946393a4e00e403c14f360bcf190a2065d7bb2c769f749af":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"260f4473524f7132946393a4e00e403c14f360bcf190a2065d7bb2c769f749af","unstructured":"no","targets":["method_input:accept#/methods/accept/args/additionalProperties"]},
"group#67faa564fb80716159a0289e48f239cb582ca5c341f34ba4217cdc3297694c50":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_281d6a31c6061ee16378e499_structured-v3_14","chunk_sha256":"beb31117405b55c1f101ff90e29a41ef5e33223670729a2c7eca00e1ba873266","source_sha256":"800ac0212d43c1b228e55e931ca31c2c25ee7ec7b9d1702a2973a64553458acf","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/internal_spec_documents/caching_spec.md","version_id":"ver_281d6a31c6061ee16378e499"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"67faa564fb80716159a0289e48f239cb582ca5c341f34ba4217cdc3297694c50","unstructured":"yes","targets":["method_input:accept#/methods/accept/args/properties/path"]},
"group#a878e151d2d3cc8028147c84041a74ebbbbca78421040f16c182b9645b12612c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a878e151d2d3cc8028147c84041a74ebbbbca78421040f16c182b9645b12612c","unstructured":"unresolved","targets":["method_result:accept#/methods/accept/returns"]},
"group#15e0505dc19546ee9078148e767ca23d433a1ebc4e31a82d797c71337e2e4d42":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"15e0505dc19546ee9078148e767ca23d433a1ebc4e31a82d797c71337e2e4d42","unstructured":"unresolved","targets":["method_result:accept#/methods/accept/returns/$defs/AcceptedConnection"]},
"group#5ba3983fdcb2d2e938fa2f4315dd3de028ef15be4f2dd8da75d56790f4af5fb9":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5ba3983fdcb2d2e938fa2f4315dd3de028ef15be4f2dd8da75d56790f4af5fb9","unstructured":"no","targets":["method_result:accept#/methods/accept/returns/properties/cursor"]},
"group#00e92528ca50b598031d5c95e72295fd8723b6bce948fc88ebf4a070036d56b6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"00e92528ca50b598031d5c95e72295fd8723b6bce948fc88ebf4a070036d56b6","unstructured":"unresolved","targets":["method_result:accept#/methods/accept/returns/properties/event"]},
"group#23d43bbded50f3bc476880188cc22c08384d719a4b3dcc318da2748af153494f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"23d43bbded50f3bc476880188cc22c08384d719a4b3dcc318da2748af153494f","unstructured":"unresolved","targets":["method_result:accept#/methods/accept/returns/properties/event/anyOf/0"]},
"group#7d369b865502c438f5dd68a138079089f0127708c6c4efe51e9d6041d8101f24":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7d369b865502c438f5dd68a138079089f0127708c6c4efe51e9d6041d8101f24","unstructured":"no","targets":["method_result:accept#/methods/accept/returns/properties/event/anyOf/1"]},
"group#0fef081f92cd2842f152a97b42afafda0b1c06966df8183f22fddd156e96d6e7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0fef081f92cd2842f152a97b42afafda0b1c06966df8183f22fddd156e96d6e7","unstructured":"yes","targets":["method_result:accept#/methods/accept/returns/properties/observed_generation"]},
"group#eb61151152e19a1be22e91dfdc4d1a2e144c706fa45d5e859d2dbf54fbef749e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"eb61151152e19a1be22e91dfdc4d1a2e144c706fa45d5e859d2dbf54fbef749e","unstructured":"unresolved","targets":["method_input:bind#/methods/bind/args"]},
"group#7a2e31793428eab0a549d264988df53b288521f585346f22110e6f047e5aedcc":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7a2e31793428eab0a549d264988df53b288521f585346f22110e6f047e5aedcc","unstructured":"no","targets":["method_input:bind#/methods/bind/args/additionalProperties"]},
"group#0e8bd3c7d6c2ce5134f24f2f765266e376b9954608f757801279cde5f7fe49bd":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_281d6a31c6061ee16378e499_structured-v3_7","chunk_sha256":"86bd156ca577f9f86c93f49dcd68e54d933a925c599ceb49f42d62e45d130a5e","source_sha256":"800ac0212d43c1b228e55e931ca31c2c25ee7ec7b9d1702a2973a64553458acf","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/internal_spec_documents/caching_spec.md","version_id":"ver_281d6a31c6061ee16378e499"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"0e8bd3c7d6c2ce5134f24f2f765266e376b9954608f757801279cde5f7fe49bd","unstructured":"yes","targets":["method_input:bind#/methods/bind/args/properties/protocol"]},
"group#80e3379db48861c5d707c8ee6773f4ae17a6ee78c5fcff2a37c4d504a6ff1f23":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"80e3379db48861c5d707c8ee6773f4ae17a6ee78c5fcff2a37c4d504a6ff1f23","unstructured":"yes","targets":["method_result:bind#/methods/bind/returns"]},
"group#a3d20402179d88112a6b092167465cf01ad5c5ef1121ce7d8b05024cd1d52372":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"a3d20402179d88112a6b092167465cf01ad5c5ef1121ce7d8b05024cd1d52372","unstructured":"no","targets":["method_result:bind#/methods/bind/returns/properties/accepted_connections"]},
"group#c19f8d131d21550ff8b87ead1b3684f7797918ac8dc048ce3a74c2de7865c948":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c19f8d131d21550ff8b87ead1b3684f7797918ac8dc048ce3a74c2de7865c948","unstructured":"no","targets":["method_result:bind#/methods/bind/returns/properties/active_connections"]},
"group#f048aafe52daa9c13ab7d08d3c4574d57ee3a109089edad636a12543f5bef406":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f048aafe52daa9c13ab7d08d3c4574d57ee3a109089edad636a12543f5bef406","unstructured":"no","targets":["method_result:bind#/methods/bind/returns/properties/binding_generation"]},
"group#d1e9ed6be62570e14876218534ca6220ca68e48964ef754edbf56ec5b162d989":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"d1e9ed6be62570e14876218534ca6220ca68e48964ef754edbf56ec5b162d989","unstructured":"yes","targets":["method_result:bind#/methods/bind/returns/properties/generation"]},
"group#1f026d289699eefcdfd4e67201a51bc34e0f200a0aa4118bf305e3a6f8437208":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1f026d289699eefcdfd4e67201a51bc34e0f200a0aa4118bf305e3a6f8437208","unstructured":"yes","targets":["method_result:bind#/methods/bind/returns/properties/path"]},
"group#76b0a17b65e538ffb8657729666787361559c557691ed6745822945b8c6512bd":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_2cce6fbde62d2997efd282ad_structured-v3_28","chunk_sha256":"786a3e282618266a4a6e7bedfd1e2b9a4399d46e020d6c5a8e1f07367c1247ff","source_sha256":"4f9e277a177adbcca9527612ce450a33dc6096773fa229d413d801d196c61985","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_assessment-results_schema.json","version_id":"ver_2cce6fbde62d2997efd282ad"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"76b0a17b65e538ffb8657729666787361559c557691ed6745822945b8c6512bd","unstructured":"yes","targets":["method_result:bind#/methods/bind/returns/properties/protocol"]},
"group#ae5616ea0d4dd91e33fb3aaa9ec0c73074a8a2528545bd23d64278f66a5927f0":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ae5616ea0d4dd91e33fb3aaa9ec0c73074a8a2528545bd23d64278f66a5927f0","unstructured":"no","targets":["method_result:bind#/methods/bind/returns/properties/requested_backlog"]},
"group#669db0abaaeb62a1387e01c0544199790dba9fd02b9d6658e8509bb3b6962731":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"669db0abaaeb62a1387e01c0544199790dba9fd02b9d6658e8509bb3b6962731","unstructured":"no","targets":["method_input:close#/methods/close/args"]},
"group#ba0104c80214d3fceddb77ea899557fd49e2b62e1fcc78e66b37a84b8d1398ca":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ba0104c80214d3fceddb77ea899557fd49e2b62e1fcc78e66b37a84b8d1398ca","unstructured":"no","targets":["method_input:close#/methods/close/args/additionalProperties"]},
"group#0525ca85963bd1d87521160066815f1ee965db4ed6effd92ec549dc029456e9b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0525ca85963bd1d87521160066815f1ee965db4ed6effd92ec549dc029456e9b","unstructured":"yes","targets":["method_input:close#/methods/close/args/properties/path"]},
"group#cea2f4dd08c4fc8e168ffebe349db6aa8a1d235950da6c117447b4bfed6848f3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"cea2f4dd08c4fc8e168ffebe349db6aa8a1d235950da6c117447b4bfed6848f3","unstructured":"yes","targets":["method_result:close#/methods/close/returns"]},
"group#32b1163a59ed85f82d82deda485ab48a0dd6bc6bfb86ed2cf12af826d9f07120":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"32b1163a59ed85f82d82deda485ab48a0dd6bc6bfb86ed2cf12af826d9f07120","unstructured":"no","targets":["method_result:close#/methods/close/returns/properties/accepted_connections"]},
"group#812eb65a985d685c5cb09439ac845d96f64a34bc9d9ee3791afdfa8498a1ecd7":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"812eb65a985d685c5cb09439ac845d96f64a34bc9d9ee3791afdfa8498a1ecd7","unstructured":"no","targets":["method_result:close#/methods/close/returns/properties/active_connections"]},
"group#e6cdb18f16e4b80f336b39fe7d371dff1a5180996a7a7e301687757f8d9879de":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e6cdb18f16e4b80f336b39fe7d371dff1a5180996a7a7e301687757f8d9879de","unstructured":"no","targets":["method_result:close#/methods/close/returns/properties/binding_generation"]},
"group#7ff4d43c337262de1b8cbc59aa406800fdd6d2febb0116bef41b01d8a4021a82":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7ff4d43c337262de1b8cbc59aa406800fdd6d2febb0116bef41b01d8a4021a82","unstructured":"yes","targets":["method_result:close#/methods/close/returns/properties/generation"]},
"group#9b40a960623228314bf174ba09dfc080d639e80cb59f3890eec7dbbbed511af5":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9b40a960623228314bf174ba09dfc080d639e80cb59f3890eec7dbbbed511af5","unstructured":"yes","targets":["method_result:close#/methods/close/returns/properties/path"]},
"group#8ac550c70f329b16c305cf44a5a9a399041120c3f5bbf75a422bf6596380ec72":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"8ac550c70f329b16c305cf44a5a9a399041120c3f5bbf75a422bf6596380ec72","unstructured":"yes","targets":["method_result:close#/methods/close/returns/properties/protocol"]},
"group#b303dd09475ba8a516f3a044e027cfbd2261edd00fa31cc1a86c4bb5865c9aa6":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b303dd09475ba8a516f3a044e027cfbd2261edd00fa31cc1a86c4bb5865c9aa6","unstructured":"no","targets":["method_result:close#/methods/close/returns/properties/requested_backlog"]},
"group#73e8137e3d1f5d3b55e11c88eab1d902a59aaa5f2c0e6f4313f5877f364e86c0":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"73e8137e3d1f5d3b55e11c88eab1d902a59aaa5f2c0e6f4313f5877f364e86c0","unstructured":"no","targets":["method_input:listen#/methods/listen/args"]},
"group#fed99819b9868dbc76df4a4ca2f580e24caf8291f4857cd817f2200d516009b4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fed99819b9868dbc76df4a4ca2f580e24caf8291f4857cd817f2200d516009b4","unstructured":"no","targets":["method_input:listen#/methods/listen/args/additionalProperties"]},
"group#5779126c8fe0465676cada6fbb6e762cb3576d2eebf31254f6f6212095c79c7d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5779126c8fe0465676cada6fbb6e762cb3576d2eebf31254f6f6212095c79c7d","unstructured":"yes","targets":["method_input:listen#/methods/listen/args/properties/path"]},
"group#74e7f395ccda153ad7d5a9733dfc98c22dae777ed757d2745ca382ffa35f4ea9":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"74e7f395ccda153ad7d5a9733dfc98c22dae777ed757d2745ca382ffa35f4ea9","unstructured":"unresolved","targets":["method_result:listen#/methods/listen/returns"]},
"group#c7cc8d9e76a8f0f1818d6f31f523ec9e087736c7b6dd5be6528f570c8eb3bb06":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"c7cc8d9e76a8f0f1818d6f31f523ec9e087736c7b6dd5be6528f570c8eb3bb06","unstructured":"no","targets":["method_result:listen#/methods/listen/returns/properties/accepted_connections"]},
"group#ac8f9f09693acc1ed06d96b29973dcf128fe09c81feac36a74a05f0d3a453be0":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ac8f9f09693acc1ed06d96b29973dcf128fe09c81feac36a74a05f0d3a453be0","unstructured":"no","targets":["method_result:listen#/methods/listen/returns/properties/active_connections"]},
"group#39cd8766d3f018b8aa10abe81de2c186fcdad7bfb88384bfa75a24de1d1a861e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"39cd8766d3f018b8aa10abe81de2c186fcdad7bfb88384bfa75a24de1d1a861e","unstructured":"no","targets":["method_result:listen#/methods/listen/returns/properties/binding_generation"]},
"group#e281341342c4a10940c912841aa5b52326001b019c817278739308d3e95c04d9":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e281341342c4a10940c912841aa5b52326001b019c817278739308d3e95c04d9","unstructured":"yes","targets":["method_result:listen#/methods/listen/returns/properties/generation"]},
"group#c81268419cb146b01574e262d08c27a71a8c3c215fc02b65a25e87f933e5f671":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c81268419cb146b01574e262d08c27a71a8c3c215fc02b65a25e87f933e5f671","unstructured":"yes","targets":["method_result:listen#/methods/listen/returns/properties/path"]},
"group#f98069e467ae9b7db8bc3b25e8f2cf38aa21a297fa2bff393e0d2d3a440edcda":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f98069e467ae9b7db8bc3b25e8f2cf38aa21a297fa2bff393e0d2d3a440edcda","unstructured":"yes","targets":["method_result:listen#/methods/listen/returns/properties/protocol"]},
"group#758299cb14113b6047cf3580cb7e614c02e720f2be6e75db318ba830eac3604b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"758299cb14113b6047cf3580cb7e614c02e720f2be6e75db318ba830eac3604b","unstructured":"no","targets":["method_result:listen#/methods/listen/returns/properties/requested_backlog"]}
}"####,
    }
}
// End source-owned Jev field context.
