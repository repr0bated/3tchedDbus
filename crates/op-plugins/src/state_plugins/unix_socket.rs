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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"6facb893f65b769dd92b272f81301d237e34bdea18addc9ecd98858bdf552bca","st":[22,990,3],"unstructured":"yes","semantic_type_hint":"file_path"} */ /// Must equal the bridge's configured shared container socket path.
    pub path: String,
    #[serde(default = "default_protocol")]
    pub protocol: String,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListenInput {
    pub path: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[10,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"83201f2653d6f1f7348730f81f480aa95cf59b92e344c93b9ec39f5b3a7fb449","st":[8,900,3],"unstructured":"no","semantic_type_hint":"count"} */ /// Requested kernel backlog, 1..=65535; the kernel may cap it.
    #[serde(default = "default_backlog")]
    pub backlog: u32,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AcceptInput {
    pub path: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"319be2feb4dbca92e201c2ffd1d99cea1680320b2faf597c752a7094dc175e0b","st":[29,660,3],"unstructured":"no","semantic_type_hint":"index"} */ /// Observe tonic's next accepted transport connection after this cursor.
    /// Omission starts after the current tail; no socket/FD is transferred.
    #[serde(default)]
    pub after_sequence: Option<u64>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"837ab192cd57925a1573a9c49f81e436226da1b1b5aede8216aa3b3c829ce03e","st":[24,850,3],"unstructured":"yes","semantic_type_hint":"generic_identifier"} */ /// Supply a previous observation's generation to detect bridge restart.
    #[serde(default)]
    pub generation: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1749072e86f846d3f38fbdf073a744bd896482d7fa0992faf630d7f951204533","st":[17,1000,3],"unstructured":"no","semantic_type_hint":"duration"} */ /// Bounded wait, 0..=60 seconds. Omission is a nonblocking observation.
    #[serde(default)]
    pub timeout_secs: Option<u64>,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CloseInput {
    pub path: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"d61e5d1df075861fa072e2d77994538f5f709f8b9239babd870f858e1227f96d","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ /// Shut down actual active connections as well as the listener. A caller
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"7161bf28a08a01a51a10312e466d914b39d9ac291fc50515ae9b298320aa14f6","st":[64,980,3],"unstructured":"unresolved","semantic_type_hint":"status"} */ /// closed, bound, or listening; reported by the actual listener owner.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"infrastructure","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"37eafa885422fe87eefe75b537c518171a91e99271478333e49dfeef199c81fa","st":[29,540,3],"unstructured":"no","semantic_type_hint":"unknown"} */ pub sequence: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[0,1000],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0e36a3307a2296b03b99b328cd05d1cccb3a965f3b37f005f652b67add87c1fe","st":[24,900,3],"unstructured":"yes","semantic_type_hint":"generic_identifier"} */ /// Observation identifier only; never a usable descriptor or session ID.
    pub connection_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bf1a3500fab41612e844f03886c786804940a10b6870e4394539424e08ca936d","st":[30,780,3],"unstructured":"no","semantic_type_hint":"integer"} */ pub binding_generation: u64,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_47f8704e370d838fbc634288_structured-v2_398","chunk_sha256":"714ea4f634219a25fc761830eca828848bafca74b30aabde300e5a27548c0469","source_sha256":"b8ff7f2b7f8232bbd42b14a4fbbe4dddc12ce81d556efcd76d19dd89519499b3","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_LOW-baseline-resolved-profile_catalog.json","version_id":"ver_47f8704e370d838fbc634288"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":860,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"c5ea11aece2e6ae86cdec4d5e8177d1acc4e8079fb86843e2386d0980df2ba34","st":[68,990,3],"unstructured":"no","semantic_type_hint":"timestamp"} */ pub accepted_at_unix_ms: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"identity_access","ip":[0,1000],"pii":[820,590]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"8dd32ed61e473fe289505121aabd5624ad7261fe244659a728bdd92e3fc22d1a","st":[72,990,3],"unstructured":"unresolved","semantic_type_hint":"user_identifier"} */ /// Kernel peer credentials, not proof of authenticated SID1/OIA1 identity.
    pub peer_uid: Option<u32>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"identity_access","ip":[0,1000],"pii":[500,510]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6ce04af926a80ad5c7aa1d055a28d62a2a3fae1cedf9da27e1aa5da73a4b93a3","st":[30,510,3],"unstructured":"no","semantic_type_hint":"unknown"} */ pub peer_gid: Option<u32>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[0,1000],"pii":[360,640]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"85feb3ccc6e39f0eafde7249f562ad31b44ac4e3958647c6397acab50559d0c2","st":[30,710,3],"unstructured":"unresolved","semantic_type_hint":"integer"} */ pub peer_pid: Option<i32>,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct AcceptOutput {
    pub event: Option<AcceptedConnection>,
    pub observed_generation: String,
    pub cursor: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"0d00cc8e9e28d1a4d99d23866020ea1e24a2e1abc83e8a3e5569ce5b96e57831","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ /// True only when a positive requested wait expires without an event.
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
"group#6facb893f65b769dd92b272f81301d237e34bdea18addc9ecd98858bdf552bca":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"6facb893f65b769dd92b272f81301d237e34bdea18addc9ecd98858bdf552bca","st":[22,990,3],"unstructured":"yes","targets":["method_input:bind#/methods/bind/args/properties/path"]},
"group#83201f2653d6f1f7348730f81f480aa95cf59b92e344c93b9ec39f5b3a7fb449":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[10,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"83201f2653d6f1f7348730f81f480aa95cf59b92e344c93b9ec39f5b3a7fb449","st":[8,900,3],"unstructured":"no","targets":["method_input:listen#/methods/listen/args/properties/backlog"]},
"group#319be2feb4dbca92e201c2ffd1d99cea1680320b2faf597c752a7094dc175e0b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"319be2feb4dbca92e201c2ffd1d99cea1680320b2faf597c752a7094dc175e0b","st":[29,660,3],"unstructured":"no","targets":["method_input:accept#/methods/accept/args/properties/after_sequence"]},
"group#837ab192cd57925a1573a9c49f81e436226da1b1b5aede8216aa3b3c829ce03e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"837ab192cd57925a1573a9c49f81e436226da1b1b5aede8216aa3b3c829ce03e","st":[24,850,3],"unstructured":"yes","targets":["method_input:accept#/methods/accept/args/properties/generation"]},
"group#1749072e86f846d3f38fbdf073a744bd896482d7fa0992faf630d7f951204533":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1749072e86f846d3f38fbdf073a744bd896482d7fa0992faf630d7f951204533","st":[17,1000,3],"unstructured":"no","targets":["method_input:accept#/methods/accept/args/properties/timeout_secs"]},
"group#d61e5d1df075861fa072e2d77994538f5f709f8b9239babd870f858e1227f96d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"d61e5d1df075861fa072e2d77994538f5f709f8b9239babd870f858e1227f96d","st":[1,1000,3],"unstructured":"no","targets":["method_input:close#/methods/close/args/properties/force"]},
"group#7161bf28a08a01a51a10312e466d914b39d9ac291fc50515ae9b298320aa14f6":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"7161bf28a08a01a51a10312e466d914b39d9ac291fc50515ae9b298320aa14f6","st":[64,980,3],"unstructured":"unresolved","targets":["method_result:bind#/methods/bind/returns/properties/phase","method_result:close#/methods/close/returns/properties/phase","method_result:listen#/methods/listen/returns/properties/phase","state#/fields/phase"]},
"group#37eafa885422fe87eefe75b537c518171a91e99271478333e49dfeef199c81fa":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"infrastructure","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"37eafa885422fe87eefe75b537c518171a91e99271478333e49dfeef199c81fa","st":[29,540,3],"unstructured":"no","targets":["method_result:accept#/methods/accept/returns/$defs/AcceptedConnection/properties/sequence"]},
"group#0e36a3307a2296b03b99b328cd05d1cccb3a965f3b37f005f652b67add87c1fe":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[0,1000],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0e36a3307a2296b03b99b328cd05d1cccb3a965f3b37f005f652b67add87c1fe","st":[24,900,3],"unstructured":"yes","targets":["method_result:accept#/methods/accept/returns/$defs/AcceptedConnection/properties/connection_id"]},
"group#bf1a3500fab41612e844f03886c786804940a10b6870e4394539424e08ca936d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bf1a3500fab41612e844f03886c786804940a10b6870e4394539424e08ca936d","st":[30,780,3],"unstructured":"no","targets":["method_result:accept#/methods/accept/returns/$defs/AcceptedConnection/properties/binding_generation"]},
"group#c5ea11aece2e6ae86cdec4d5e8177d1acc4e8079fb86843e2386d0980df2ba34":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_47f8704e370d838fbc634288_structured-v2_398","chunk_sha256":"714ea4f634219a25fc761830eca828848bafca74b30aabde300e5a27548c0469","source_sha256":"b8ff7f2b7f8232bbd42b14a4fbbe4dddc12ce81d556efcd76d19dd89519499b3","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_LOW-baseline-resolved-profile_catalog.json","version_id":"ver_47f8704e370d838fbc634288"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":860,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"c5ea11aece2e6ae86cdec4d5e8177d1acc4e8079fb86843e2386d0980df2ba34","st":[68,990,3],"unstructured":"no","targets":["method_result:accept#/methods/accept/returns/$defs/AcceptedConnection/properties/accepted_at_unix_ms"]},
"group#8dd32ed61e473fe289505121aabd5624ad7261fe244659a728bdd92e3fc22d1a":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"identity_access","ip":[0,1000],"pii":[820,590]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"8dd32ed61e473fe289505121aabd5624ad7261fe244659a728bdd92e3fc22d1a","st":[72,990,3],"unstructured":"unresolved","targets":["method_result:accept#/methods/accept/returns/$defs/AcceptedConnection/properties/peer_uid"]},
"group#6ce04af926a80ad5c7aa1d055a28d62a2a3fae1cedf9da27e1aa5da73a4b93a3":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"identity_access","ip":[0,1000],"pii":[500,510]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6ce04af926a80ad5c7aa1d055a28d62a2a3fae1cedf9da27e1aa5da73a4b93a3","st":[30,510,3],"unstructured":"no","targets":["method_result:accept#/methods/accept/returns/$defs/AcceptedConnection/properties/peer_gid"]},
"group#85feb3ccc6e39f0eafde7249f562ad31b44ac4e3958647c6397acab50559d0c2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[0,1000],"pii":[360,640]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"85feb3ccc6e39f0eafde7249f562ad31b44ac4e3958647c6397acab50559d0c2","st":[30,710,3],"unstructured":"unresolved","targets":["method_result:accept#/methods/accept/returns/$defs/AcceptedConnection/properties/peer_pid"]},
"group#0d00cc8e9e28d1a4d99d23866020ea1e24a2e1abc83e8a3e5569ce5b96e57831":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"0d00cc8e9e28d1a4d99d23866020ea1e24a2e1abc83e8a3e5569ce5b96e57831","st":[1,1000,3],"unstructured":"no","targets":["method_result:accept#/methods/accept/returns/properties/timed_out"]},
"group#e06aae831b15c0acb8a18cc0dde274cc083184ef220264be1dee4a23d47e539b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"e06aae831b15c0acb8a18cc0dde274cc083184ef220264be1dee4a23d47e539b","st":[8,880,3],"unstructured":"no","targets":["state#/fields/accepted_connections"]},
"group#18275abb6a40eb0145f4f02bde89f523cf083768aabc02259bcbed6ec1260561":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"18275abb6a40eb0145f4f02bde89f523cf083768aabc02259bcbed6ec1260561","st":[8,970,3],"unstructured":"no","targets":["state#/fields/active_connections"]},
"group#da269febfdffc954c6e6fbde998d8d5572521de305bb5deb935ee0f52eaeaae8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"da269febfdffc954c6e6fbde998d8d5572521de305bb5deb935ee0f52eaeaae8","st":[30,740,3],"unstructured":"no","targets":["state#/fields/binding_generation"]},
"group#36974b25a65ad62e5700afecf617cf883649a2414e6a65685403318417c1e53f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"36974b25a65ad62e5700afecf617cf883649a2414e6a65685403318417c1e53f","st":[24,650,3],"unstructured":"yes","targets":["state#/fields/generation"]},
"group#803771502fefa11d3b1449caabfc3a6f225ee9df0fc3c4c85b64ddd14f7746e3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[20,980],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"803771502fefa11d3b1449caabfc3a6f225ee9df0fc3c4c85b64ddd14f7746e3","st":[22,880,3],"unstructured":"yes","targets":["state#/fields/path"]},
"group#f71ce0158caefbbdfeec678b8002510b2ca15440f97dd339ba6bc4358b8eff90":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"f71ce0158caefbbdfeec678b8002510b2ca15440f97dd339ba6bc4358b8eff90","st":[66,460,3],"unstructured":"yes","targets":["state#/fields/protocol"]},
"group#e667a9958890514dc07bc43b7787d90b9c786c433b22f91534bb77172539120c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e667a9958890514dc07bc43b7787d90b9c786c433b22f91534bb77172539120c","st":[8,770,3],"unstructured":"no","targets":["state#/fields/requested_backlog"]},
"group#818de46e5ffeeb86c8bc3643450df4b0d9e956f8b0716d486d339e94aa5e9239":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"infrastructure","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"818de46e5ffeeb86c8bc3643450df4b0d9e956f8b0716d486d339e94aa5e9239","st":[65,1000,2],"unstructured":"yes","targets":["method_input:accept#/methods/accept/args"]},
"group#ead8e809e4c04c4c48ab4f3dcc9cb4137f71eb3b099cc8603f5974af09606ade":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"code_schema","ip":[20,980],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ead8e809e4c04c4c48ab4f3dcc9cb4137f71eb3b099cc8603f5974af09606ade","st":[58,1000,2],"unstructured":"no","targets":["method_input:accept#/methods/accept/args/additionalProperties"]},
"group#12356e4d9aed1458bcb7e72e2b5cd65fb75fede9aa0119f504fa9fa2344a8a31":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_281d6a31c6061ee16378e499_structured-v3_14","chunk_sha256":"beb31117405b55c1f101ff90e29a41ef5e33223670729a2c7eca00e1ba873266","source_sha256":"800ac0212d43c1b228e55e931ca31c2c25ee7ec7b9d1702a2973a64553458acf","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/internal_spec_documents/caching_spec.md","version_id":"ver_281d6a31c6061ee16378e499"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":810,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"12356e4d9aed1458bcb7e72e2b5cd65fb75fede9aa0119f504fa9fa2344a8a31","st":[22,920,3],"unstructured":"yes","targets":["method_input:accept#/methods/accept/args/properties/path"]},
"group#38413c23617239d31c754f28d51bf75c065d79c6ff6b219f50f51153bdba4154":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"infrastructure","ip":[10,990],"pii":[180,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"38413c23617239d31c754f28d51bf75c065d79c6ff6b219f50f51153bdba4154","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:accept#/methods/accept/returns"]},
"group#34277fdd83b43e2d94cbff02ff69a24f7694edf98bb5439a6223285076cfe8f3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"infrastructure","ip":[10,990],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"34277fdd83b43e2d94cbff02ff69a24f7694edf98bb5439a6223285076cfe8f3","st":[65,970,3],"unstructured":"unresolved","targets":["method_result:accept#/methods/accept/returns/$defs/AcceptedConnection"]},
"group#b05b58f2c29ef9225006627d3a5ea43073a2111ad7a7faa71f4d23e26558bc51":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b05b58f2c29ef9225006627d3a5ea43073a2111ad7a7faa71f4d23e26558bc51","st":[30,540,3],"unstructured":"no","targets":["method_result:accept#/methods/accept/returns/properties/cursor"]},
"group#76548039758bdee1c5e34c87e2c0fd17ab14c356ac86ae4f30bb93f21a1c85d3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[10,990],"pii":[230,780]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"76548039758bdee1c5e34c87e2c0fd17ab14c356ac86ae4f30bb93f21a1c85d3","st":[70,480,3],"unstructured":"unresolved","targets":["method_result:accept#/methods/accept/returns/properties/event"]},
"group#a904f84e28523c6e3d6fa43b0a1c6da81285a9120084deaff2a00ff602d6fc97":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"infrastructure","ip":[10,990],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a904f84e28523c6e3d6fa43b0a1c6da81285a9120084deaff2a00ff602d6fc97","st":[59,1000,2],"unstructured":"unresolved","targets":["method_result:accept#/methods/accept/returns/properties/event/anyOf/0"]},
"group#d6bbd4ce0960d144d5d6ae01e7ffbfe6d5cdbf26d626c4084e4c61b6553efcce":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d6bbd4ce0960d144d5d6ae01e7ffbfe6d5cdbf26d626c4084e4c61b6553efcce","st":[40,1000,2],"unstructured":"no","targets":["method_result:accept#/methods/accept/returns/properties/event/anyOf/1"]},
"group#718bb9b8009b58583c8918b0f8431894f219a331fb4b2efd7be1f979d37b2aa3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"718bb9b8009b58583c8918b0f8431894f219a331fb4b2efd7be1f979d37b2aa3","st":[24,730,3],"unstructured":"yes","targets":["method_result:accept#/methods/accept/returns/properties/observed_generation"]},
"group#8aa6bd82631a3adc3a2dc2569cd2a7eead13bb2314470f5935bf8b8634f065b5":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"infrastructure","ip":[10,990],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8aa6bd82631a3adc3a2dc2569cd2a7eead13bb2314470f5935bf8b8634f065b5","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:bind#/methods/bind/args"]},
"group#6f41faf90eca52bce4b03b6a6b2f7016f8071653a6318213bf29d6b6a819fe78":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"code_schema","ip":[20,980],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6f41faf90eca52bce4b03b6a6b2f7016f8071653a6318213bf29d6b6a819fe78","st":[58,1000,2],"unstructured":"no","targets":["method_input:bind#/methods/bind/args/additionalProperties"]},
"group#64f3a026122dbdbcabd1d11f24bfa7c6cda86880f637271c38f5d2cab26f0f81":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_281d6a31c6061ee16378e499_structured-v3_7","chunk_sha256":"86bd156ca577f9f86c93f49dcd68e54d933a925c599ceb49f42d62e45d130a5e","source_sha256":"800ac0212d43c1b228e55e931ca31c2c25ee7ec7b9d1702a2973a64553458acf","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/internal_spec_documents/caching_spec.md","version_id":"ver_281d6a31c6061ee16378e499"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":780,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"64f3a026122dbdbcabd1d11f24bfa7c6cda86880f637271c38f5d2cab26f0f81","st":[66,440,3],"unstructured":"yes","targets":["method_input:bind#/methods/bind/args/properties/protocol"]},
"group#98418ede8830969a1efdc37c4d8422382c9dd36c8ae083483a57c08059f76960":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"infrastructure","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"98418ede8830969a1efdc37c4d8422382c9dd36c8ae083483a57c08059f76960","st":[65,1000,2],"unstructured":"yes","targets":["method_result:bind#/methods/bind/returns"]},
"group#f5d165c2753f78f1edc8feb37e70ce6ca20fbe9d23650769330c415807c656c4":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"f5d165c2753f78f1edc8feb37e70ce6ca20fbe9d23650769330c415807c656c4","st":[8,620,3],"unstructured":"no","targets":["method_result:bind#/methods/bind/returns/properties/accepted_connections"]},
"group#751bb3422a86b6f527da8fb608662ce0e62b5ea2caa1d2213770f01026581987":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"751bb3422a86b6f527da8fb608662ce0e62b5ea2caa1d2213770f01026581987","st":[8,940,3],"unstructured":"no","targets":["method_result:bind#/methods/bind/returns/properties/active_connections"]},
"group#94296bcc1cddcb65661cc56802f297a256d55885ba1e7731ce738b04f4a6a2f2":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"94296bcc1cddcb65661cc56802f297a256d55885ba1e7731ce738b04f4a6a2f2","st":[30,760,3],"unstructured":"no","targets":["method_result:bind#/methods/bind/returns/properties/binding_generation"]},
"group#79f872903ca0083a66f43513e62fda5992cc07b775bcc3c2a141479d99879be9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[20,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"79f872903ca0083a66f43513e62fda5992cc07b775bcc3c2a141479d99879be9","st":[24,790,3],"unstructured":"yes","targets":["method_result:bind#/methods/bind/returns/properties/generation"]},
"group#af384424876ae65b6619b83d5368303ccfa3cd55d9df4177a94efc4c41e39884":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[20,980],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"af384424876ae65b6619b83d5368303ccfa3cd55d9df4177a94efc4c41e39884","st":[22,890,3],"unstructured":"yes","targets":["method_result:bind#/methods/bind/returns/properties/path"]},
"group#aca1d4f9b1810884c21c03e431e15d9ce8bc3a42adc000a40471aa7158a58114":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_2cce6fbde62d2997efd282ad_structured-v3_28","chunk_sha256":"786a3e282618266a4a6e7bedfd1e2b9a4399d46e020d6c5a8e1f07367c1247ff","source_sha256":"4f9e277a177adbcca9527612ce450a33dc6096773fa229d413d801d196c61985","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_assessment-results_schema.json","version_id":"ver_2cce6fbde62d2997efd282ad"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":890,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"aca1d4f9b1810884c21c03e431e15d9ce8bc3a42adc000a40471aa7158a58114","st":[66,630,3],"unstructured":"yes","targets":["method_result:bind#/methods/bind/returns/properties/protocol"]},
"group#4e496d9303bf4baa495ae90c3bacc81bd0ea044463246a0750f492d2f5c142c7":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4e496d9303bf4baa495ae90c3bacc81bd0ea044463246a0750f492d2f5c142c7","st":[8,830,3],"unstructured":"no","targets":["method_result:bind#/methods/bind/returns/properties/requested_backlog"]},
"group#ca227c8ad615f321fb16f8868675a3061fad99913094b91763aaff1079f45bc1":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ca227c8ad615f321fb16f8868675a3061fad99913094b91763aaff1079f45bc1","st":[65,1000,2],"unstructured":"no","targets":["method_input:close#/methods/close/args"]},
"group#324d5463f12af22ef0ed0a780598bc68e90078b06a1a4ccfe6b95948af8bad39":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"code_schema","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"324d5463f12af22ef0ed0a780598bc68e90078b06a1a4ccfe6b95948af8bad39","st":[58,1000,2],"unstructured":"no","targets":["method_input:close#/methods/close/args/additionalProperties"]},
"group#84de7c86145638a1d11354ad6079b5932dd6b3a023ce2c42661aba13e0422ea1":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[20,980],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"84de7c86145638a1d11354ad6079b5932dd6b3a023ce2c42661aba13e0422ea1","st":[22,920,3],"unstructured":"yes","targets":["method_input:close#/methods/close/args/properties/path"]},
"group#3329ba8b4a5d5f24d158f92fe64abff47321325cfb6ee49fd47d26431505a599":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3329ba8b4a5d5f24d158f92fe64abff47321325cfb6ee49fd47d26431505a599","st":[65,1000,2],"unstructured":"yes","targets":["method_result:close#/methods/close/returns"]},
"group#ba2edab0f1bbfd99e9634c9b24831595b2cd738683dd0fb499b5b2c735816e36":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"ba2edab0f1bbfd99e9634c9b24831595b2cd738683dd0fb499b5b2c735816e36","st":[8,750,3],"unstructured":"no","targets":["method_result:close#/methods/close/returns/properties/accepted_connections"]},
"group#967b9e64e9600841bc539fe06de88c3d7c4d555f716e905eb0097edb85c35ca6":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"967b9e64e9600841bc539fe06de88c3d7c4d555f716e905eb0097edb85c35ca6","st":[8,940,3],"unstructured":"no","targets":["method_result:close#/methods/close/returns/properties/active_connections"]},
"group#0a7c14f226ce2fbfe00dc5cf4479623a685894aed97d95235367e0837a89c3b6":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0a7c14f226ce2fbfe00dc5cf4479623a685894aed97d95235367e0837a89c3b6","st":[30,740,3],"unstructured":"no","targets":["method_result:close#/methods/close/returns/properties/binding_generation"]},
"group#fb5be27fc5aa4996ed45c47a2156be4de30fa3142271e7d9a9090a66614dfae3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fb5be27fc5aa4996ed45c47a2156be4de30fa3142271e7d9a9090a66614dfae3","st":[24,720,3],"unstructured":"yes","targets":["method_result:close#/methods/close/returns/properties/generation"]},
"group#a5011eca4488d6e41a15b81a20c3d9a64d53aeadbb6eee814ea30416f1fe94d7":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[20,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a5011eca4488d6e41a15b81a20c3d9a64d53aeadbb6eee814ea30416f1fe94d7","st":[22,940,3],"unstructured":"yes","targets":["method_result:close#/methods/close/returns/properties/path"]},
"group#ce955ace4e96d8bc5859bb934630f26a023f75f9c64717affde72b30cf4d0e58":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"ce955ace4e96d8bc5859bb934630f26a023f75f9c64717affde72b30cf4d0e58","st":[66,440,3],"unstructured":"yes","targets":["method_result:close#/methods/close/returns/properties/protocol"]},
"group#62d9c13601036532093f4d652e1f1d2ce49e0ee2ee6d1e36479adcafb0f34b9f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"62d9c13601036532093f4d652e1f1d2ce49e0ee2ee6d1e36479adcafb0f34b9f","st":[8,860,3],"unstructured":"no","targets":["method_result:close#/methods/close/returns/properties/requested_backlog"]},
"group#3142ea1de02bb191a97850860748e7cfb1908378283624340b9d7860cfa93237":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3142ea1de02bb191a97850860748e7cfb1908378283624340b9d7860cfa93237","st":[65,1000,2],"unstructured":"no","targets":["method_input:listen#/methods/listen/args"]},
"group#ed72108537f8125b06cbdd06406e559cddd87fc28c3178446d8d6638a4392708":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"infrastructure","ip":[10,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ed72108537f8125b06cbdd06406e559cddd87fc28c3178446d8d6638a4392708","st":[58,1000,2],"unstructured":"no","targets":["method_input:listen#/methods/listen/args/additionalProperties"]},
"group#d0768a6dfba7f9eefc0cc22c3d1b0fe59ee8af7cec7f36d4fe9d91f1609d5c2b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[30,980],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d0768a6dfba7f9eefc0cc22c3d1b0fe59ee8af7cec7f36d4fe9d91f1609d5c2b","st":[22,920,3],"unstructured":"yes","targets":["method_input:listen#/methods/listen/args/properties/path"]},
"group#064896772ddd65b0c7fa1e20c476c908279ba276e96500ba59b49ac6f35ab67f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"infrastructure","ip":[10,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"064896772ddd65b0c7fa1e20c476c908279ba276e96500ba59b49ac6f35ab67f","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:listen#/methods/listen/returns"]},
"group#ce7775426dff6a3867ff7cbd16512432190ac643e1be04a900f7d296a50a9f5a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"ce7775426dff6a3867ff7cbd16512432190ac643e1be04a900f7d296a50a9f5a","st":[8,620,3],"unstructured":"no","targets":["method_result:listen#/methods/listen/returns/properties/accepted_connections"]},
"group#a6de1bfb2a90d90f6aa66a163776cf4885db7e45ee100256d5aa850edfcab20c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a6de1bfb2a90d90f6aa66a163776cf4885db7e45ee100256d5aa850edfcab20c","st":[8,930,3],"unstructured":"no","targets":["method_result:listen#/methods/listen/returns/properties/active_connections"]},
"group#e665a4e7be5fd3f2b742e67e9f8fd058e7e1f0a31e963c9db1ed8df09162ca3e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e665a4e7be5fd3f2b742e67e9f8fd058e7e1f0a31e963c9db1ed8df09162ca3e","st":[30,730,3],"unstructured":"no","targets":["method_result:listen#/methods/listen/returns/properties/binding_generation"]},
"group#7e23b19d718cb8546b2f1f3a044fce3d3e982958588d1462bc59b486d58dcaae":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7e23b19d718cb8546b2f1f3a044fce3d3e982958588d1462bc59b486d58dcaae","st":[24,650,3],"unstructured":"yes","targets":["method_result:listen#/methods/listen/returns/properties/generation"]},
"group#8fd5fc1dda795a86c64e5d240ac8930bb123477d2719c34fe1f4ea9840bddb49":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[20,980],"pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8fd5fc1dda795a86c64e5d240ac8930bb123477d2719c34fe1f4ea9840bddb49","st":[22,940,3],"unstructured":"yes","targets":["method_result:listen#/methods/listen/returns/properties/path"]},
"group#6658ea822684e1b2bf86286724fd0bcfa97abcb07ec87cb1d48e9e7b8d1fdff7":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6658ea822684e1b2bf86286724fd0bcfa97abcb07ec87cb1d48e9e7b8d1fdff7","st":[66,590,3],"unstructured":"yes","targets":["method_result:listen#/methods/listen/returns/properties/protocol"]},
"group#e7781816fd1687d4818d547767103721e23291e54785450f6ed2754630f0bf9d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e7781816fd1687d4818d547767103721e23291e54785450f6ed2754630f0bf9d","st":[8,750,3],"unstructured":"no","targets":["method_result:listen#/methods/listen/returns/properties/requested_backlog"]}
}"####,
    }
}
// End source-owned Jev field context.
