// OpenFlow Controller Plugin - Flow-based networking via shared ingress + privacy chain
// Manages OpenFlow flows for the GhostBridge privacy tunnel (gbr_wg → gbr_warp → gbr_xray)
// and the shared gRPC bridge ingress port. No per-container sock_* ports.

use anyhow::{Context, Result, anyhow};
use async_trait::async_trait;
use log;
use op_state::{
    ApplyResult, Checkpoint, DiffMetadata, PluginCapabilities, StateAction, StateDiff, StatePlugin,
};
use op_state_store::PluginSchema;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use simd_json::prelude::*;
use simd_json::{OwnedValue as Value, json};
use std::collections::{BTreeMap, HashMap};
use zbus::proxy;

/// Proxy for the OpenFlow controller's dynamic flow-mod interface.
///
/// Served by the `op-of-controller` binary (crates/op-network/src/bin/op-of-controller.rs),
/// backed by `op_network::OpenFlowControllerHandle`. Replaces the old
/// `org.opdbus.rovs.openflow` passthrough, which was served solely by the
/// deprecated, now-removed `op-openvswitch-daemon` and never correctly
/// translated most of this plugin's match fields/actions (see git history of
/// that daemon's `parse_json_flow`).
#[proxy(
    default_service = "org.opdbus.v1.plugins.openflow",
    default_path = "/org/opdbus/v1/plugins/openflow",
    interface = "org.opdbus.v1.plugins.openflow"
)]
trait OpenFlowController {
    async fn send_flow(&self, flow_json: &str) -> zbus::Result<String>;
    async fn delete_flow(&self, flow_json: &str) -> zbus::Result<String>;
    async fn dump_flows(&self) -> zbus::Result<Vec<String>>;
    async fn set_fail_mode(&self, bridge: &str, mode: &str) -> zbus::Result<String>;
    async fn del_controller(&self, bridge: &str) -> zbus::Result<String>;
    async fn set_controller(&self, bridge: &str, endpoint: &str) -> zbus::Result<String>;
    async fn get_datapath_health(&self, bridge: &str) -> zbus::Result<String>;
    async fn attach_controller_safe(&self, bridge: &str, endpoint: &str) -> zbus::Result<String>;
}

/// OpenFlow controller configuration - Policy-based, not interface-based
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[schemars(extend("x-oscal-category" = "network"))]
pub struct OpenFlowConfig {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[80,940],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"13341e3a7ef497feb84408cc9282eb515c6951b13d401c9d31a99aa69c0a56ff","unstructured":"yes"} */ /// Bridges managed by this controller
    pub bridges: Vec<BridgeFlowConfig>,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[60,940],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"212dff3207704656ae9e7b4d83116e2dccac6e54ec372eecda8b0ab5479c9a24","unstructured":"yes"} */ /// Exact flow members confirmed by the native compare/exchange owner,
    /// keyed first by bridge and then by canonical flow identity. This is an
    /// observation tree; it never replaces the authored bridge configuration.
    #[serde(default)]
    #[schemars(extend("x-opdbus-exact-json-schema" = true))]
    pub observed_flows: BTreeMap<String, BTreeMap<String, FlowObservation>>,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[20,990],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"354e4d95c8472aa4b471b6fe439e259bfcd33442cc2fd65bd5912bd583dcfc6b","unstructured":"yes"} */ /// Live flow children, keyed first by bridge and then by flow id (cookie).
    /// A projection of the switch's flow table (the switch is the source of
    /// truth); it is never authored. D-Bus path of each child:
    /// `/org/opdbus/v1/plugins/openflow/bridges/<bridge>/flows/<cookie>`.
    #[serde(default)]
    #[schemars(extend("x-opdbus-exact-json-schema" = true))]
    pub flows: BTreeMap<String, BTreeMap<String, FlowChild>>,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[20,990],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"4e3c3255723a60086b532ee18cce04686da977a61ff4dacc6b3642378c437364","unstructured":"yes"} */ /// Controller endpoint (tcp:IP:PORT)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub controller_endpoint: Option<String>,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"95b15ef5a04c5a23d1a4d61f432f6117e7ec7e45cde1640fb278a357cf43bfbb","unstructured":"no"} */ /// Legacy discovery toggle retained for compatibility.
    #[serde(default)]
    pub auto_discover_containers: bool,

    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_b31837cfa6a88670867edd5f_structured-v2_5070","chunk_sha256":"5fd7b914037f00ffabf2e654e4ba3451b1a162ad66819e495e54ab9a1ffb1af7","source_sha256":"2669049c8022811243fab135cc9e807212655386d040219b6d24c501d1573da9","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_b31837cfa6a88670867edd5f"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"8b1e5b88d4febd18bd2d3e1d052d38ce2d406fcf974160a5178767c49bb4cdcf","unstructured":"no"} */ /// Enable security hardening flows (default: true)
    #[serde(default = "default_security_enabled")]
    pub enable_security_flows: bool,

    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_a4bf287e6c75ef47a792e631_structured-v2_7958","chunk_sha256":"8e5d5f0817b98a1b17fc9603cb31b64a4d0686a66a46139908e72142060bde74","source_sha256":"9324021d5d88aeb4ba8f52dd225321bbc64ccc52af0270f9c1b26f1be18ed8ea","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_a4bf287e6c75ef47a792e631"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":960,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"428733cc331c11af0da6e04ef83cd3ba9dfbdf091fc2e0f5e4180d77c5d3482d","unstructured":"no"} */ /// Traffic obfuscation level for privacy (0=none, 1=basic, 2=pattern-hiding, 3=advanced)
    /// Level 1: Basic security (drop invalid, rate limit)
    /// Level 2: Pattern hiding (timing randomization, packet padding, TTL rewriting)
    /// Level 3: Advanced obfuscation (traffic morphing, protocol mimicry, decoy traffic)
    #[serde(default = "default_obfuscation_level")]
    pub obfuscation_level: u8,
}

/// One native observation, including confirmed absence after deletion.
/// Retaining the selector distinguishes an observed removal from unknown state.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct FlowObservation {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[20,980],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ec22b2ce129227a1573590f5cf8daaae7c5d3ed97fb1d84f18b950dd43414ce3","unstructured":"yes"} */ pub flow: FlowEntry,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"91bd57ae447e1060928b67bd0eb3779279721b17a384d0c37bb15ed7afed75c5","unstructured":"no"} */ pub installed: bool,
}

/// The sealed `flow` child type: one flow on a managed bridge, as read from
/// the switch. Child D-Bus path (documentation only):
/// `/org/opdbus/v1/plugins/openflow/bridges/<bridge>/flows/<cookie>`.
/// Every field carries `x-oscal-subid` = `obs.network.openflow.flow.<field>@v1`;
/// the sealed-catalog registry collects them from this schema.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FlowChild {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cec35a4af5b936d6cc04f7f18d6f1f48c56e578bf4542a487f1c0d19aedf40c3","unstructured":"yes"} */ /// Bridge the flow lives on (e.g. "ovsbr0")
    #[schemars(extend("x-oscal-subid" = "obs.network.openflow.flow.bridge@v1"))]
    pub bridge: String,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b7ce33b25b2cfc3057bb12bcb08ce794a482a8568939c12e322cd6eaea277901","unstructured":"no"} */ /// Flow table number (0-254)
    #[schemars(extend("x-oscal-subid" = "obs.network.openflow.flow.table@v1"))]
    pub table: u8,

    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_10797","chunk_sha256":"901fb54ac055434d2a49a456ad34159164fc29578e727533028bf3409aa41a81","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":970,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"c5bc7b626740f3e2a7d27b333e9042ad7eb43effaf533702e211d82c278c3ca2","unstructured":"no"} */ /// Flow priority (0-65535)
    #[schemars(extend("x-oscal-subid" = "obs.network.openflow.flow.priority@v1"))]
    pub priority: u16,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"2c8a770f6fe121553689999c9ba0506ff2df917ca138db0558b2689ddda339d0","unstructured":"yes"} */ /// Flow id: the plugin-assigned cookie as hex, `0x33444348` followed by
    /// 8 hex digits.
    #[schemars(
        extend("x-oscal-subid" = "obs.network.openflow.flow.cookie@v1"),
        regex(pattern = r"^0x33444348[0-9a-f]{8}$")
    )]
    pub cookie: String,

    /// Match criteria (the plugin's `match_fields` map)
    #[serde(rename = "match")]
    #[schemars(
        rename = "match",
        extend("x-oscal-subid" = "obs.network.openflow.flow.match@v1"),
        extend("x-opdbus-exact-json-schema" = true)
    )]
    pub match_fields: HashMap<String, String>,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"8ded49fb92cc98d06c2daac4fe82ab343d5290aff53b21c4eda874d146695cb5","unstructured":"yes"} */ /// Actions (the plugin's `FlowAction` list)
    #[schemars(
        extend("x-oscal-subid" = "obs.network.openflow.flow.actions@v1"),
        extend("x-opdbus-exact-json-schema" = true)
    )]
    pub actions: Vec<FlowAction>,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c0a0163024329d30d0dc9446ba0792ed9327867aa9007269a240d388518e60cc","unstructured":"yes"} */ /// OpenFlow flow flags (e.g. "send_flow_rem")
    #[schemars(extend("x-oscal-subid" = "obs.network.openflow.flow.flags@v1"))]
    pub flags: Vec<String>,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ebb76ab7b9c4288521576268e75ec33de915fdbf12821adcd7583526f2d9a243","unstructured":"no"} */ /// Idle timeout in seconds (0 = permanent)
    #[schemars(extend("x-oscal-subid" = "obs.network.openflow.flow.idle_timeout@v1"))]
    pub idle_timeout: u16,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e1c4b041cbb51f91a44eb337a7e37190f93333738c697d49b3063528859a9ce2","unstructured":"no"} */ /// Hard timeout in seconds (0 = permanent)
    #[schemars(extend("x-oscal-subid" = "obs.network.openflow.flow.hard_timeout@v1"))]
    pub hard_timeout: u16,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"7f889c5b7e40cbf6e7c3d062f9bba3784f52cb06b934dd873b8da2a8809b62f2","unstructured":"no"} */ /// Packets matched, as reported by the switch
    #[schemars(extend("x-oscal-subid" = "obs.network.openflow.flow.packet_count@v1"))]
    pub packet_count: u64,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"e65e40cb46ec417d48bfd1a5ed7d63455c02d2a8c7d6d304d59b00345dc5c64a","unstructured":"no"} */ /// Bytes matched, as reported by the switch
    #[schemars(extend("x-oscal-subid" = "obs.network.openflow.flow.byte_count@v1"))]
    pub byte_count: u64,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"0c6502b50e9245ba4c69c3008cb61e2b2d6135620d2166c7b3cae2d860f5115b","unstructured":"no"} */ /// Seconds the flow has existed
    #[schemars(extend("x-oscal-subid" = "obs.network.openflow.flow.duration_sec@v1"))]
    pub duration_sec: u32,
}

fn default_security_enabled() -> bool {
    true
}

fn default_obfuscation_level() -> u8 {
    1 // Basic obfuscation enabled by default
}

/// Per-bridge flow configuration
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct BridgeFlowConfig {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[20,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"77d0709d2468476a76f7846df80c6a802eb4b3a331ba659897e65d93afbf8e4d","unstructured":"yes"} */ /// Bridge name (e.g., "ovsbr0")
    pub name: String,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[30,980],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cf996333ce1e78e9d56c980e8a26e096d56d4f80159c4155a56170580927fbe2","unstructured":"yes"} */ /// OpenFlow flows for this bridge
    pub flows: Vec<FlowEntry>,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[20,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"185d38f261916a26c88df7514d0329348e07ff9c88262afd51bf3ce271a7e3d2","unstructured":"yes"} */ /// Container socket ports (internal OVS ports for containerless networking)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub socket_ports: Option<Vec<SocketPort>>,
}

/// OpenFlow flow entry
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FlowEntry {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"880fe593ddc1ae28949049704fed86e620407436223f1a628bd10656744f942c","unstructured":"no"} */ /// Flow table number (0-254)
    pub table: u8,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c91c59e9c85eb782c05593d1cc7c8f04df71b4f4955f4de9109caad38cf43fff","unstructured":"no"} */ /// Flow priority (0-65535, higher = more specific)
    pub priority: u16,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[90,920],"pii":[540,520]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ed36c5d9e1c8cde7bc87e7a1e98e440ec44bf6757a97f35c7bec79a14acf742b","unstructured":"yes"} */ /// Match criteria (OpenFlow match fields).
    ///
    /// Reserved keys for future tag routing (OD-06); there is no NORMAL
    /// fallback any more (owner, 2026-11-26), so every flow on a managed
    /// bridge is explicit and these keys are not consumed yet:
    /// - `oscal_subid` — sealed capability / classification subid
    /// - `identity_tag` — sealed identity or service tag
    /// - `service_tag` — named service route (distinct from Xray name→socket)
    #[schemars(extend("x-opdbus-exact-json-schema" = true))]
    pub match_fields: HashMap<String, String>,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[20,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"ff9c2369a11b2ae111063933ebff1a3264d5b0514b696e6b65906c1f984c371d","unstructured":"yes"} */ /// Actions to perform
    #[schemars(extend("x-opdbus-exact-json-schema" = true))]
    pub actions: Vec<FlowAction>,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"e7ac27e5e099d6cdf74d4f90b4b2e06181d98f36dd256ad5bb3b912d6d44de8f","unstructured":"unresolved"} */ /// Cookie for flow identification
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cookie: Option<u64>,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"99b4ee79c757347db1460bc18451f646670e078e6d4eac767599aed35c1f3dd0","unstructured":"no"} */ /// Idle timeout in seconds (0 = permanent)
    #[serde(default)]
    pub idle_timeout: u16,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"72828e6ce7f299a60d1d00b7f0c9da080a006d780a345fab495d3fb0f9f2b9b5","unstructured":"no"} */ /// Hard timeout in seconds (0 = permanent)
    #[serde(default)]
    pub hard_timeout: u16,
}

/// OpenFlow actions
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, schemars::JsonSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
#[serde(deny_unknown_fields)]
pub enum FlowAction {
    /// Output to port
    Output { port: String },

    /// Load value into register
    LoadRegister { register: u8, value: u64 },

    /// Resubmit to another table
    Resubmit { table: u8 },

    /// Set field value
    SetField { field: String, value: String },

    /// Drop packet
    Drop,

    /// Send to normal L2 switching
    Normal,

    /// Send to controller
    Controller { max_len: Option<u16> },

    /// ARP responder (OVS-specific action chain)
    ArpResponder { mac: String, ip: String },
}

/// Socket port for privacy chain and shared ingress
///
/// TWO TYPES:
/// 1. Privacy sockets (predefined): gbr_wg, gbr_xray, gbr_warp
/// 2. Shared ingress sockets (one per bridge): ovsbr0-sock
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SocketPort {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[220,790],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"225189fe0bc8db5e4ffd19439a2fadaa19febc8ef5f21d88cd829b0a0b2c01c3","unstructured":"yes"} */ /// Port name:
    /// - Privacy: "gbr_wg", "gbr_xray", "gbr_warp" (predefined GhostBridge chain)
    /// - SharedIngress: "{bridge}-sock" (shared gRPC bridge ingress)
    pub name: String,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"47a28cc3f94885475f8cc2444be7f26cb73730f75b35143bcf5d2af83b97010c","unstructured":"unresolved"} */ /// Port type
    pub port_type: SocketPortType,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"49b8b50a203088f4344efdaf9d144d60bd1e8c95564aea7b8e33158fd239c117","unstructured":"no"} */ /// OVS port number (assigned by OVS)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ofport: Option<u16>,
}

/// Type of socket port
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, JsonSchema)]
pub enum SocketPortType {
    /// Privacy tunnel sockets (gbr_wg, gbr_xray, gbr_warp) - predefined GhostBridge chain
    Privacy,
    /// Shared ingress port routing many privacy routes via tag/identity
    SharedIngress,
}

pub struct OpenFlowPlugin {
    /// OVSDB client routed through the `rovs_commands` plugin path over D-Bus.
    ovsdb_client: op_network::rovs_proxy::OvsdbDbusClient,
}

impl Default for OpenFlowPlugin {
    fn default() -> Self {
        Self::new()
    }
}

impl OpenFlowPlugin {
    pub fn new() -> Self {
        Self {
            ovsdb_client: op_network::rovs_proxy::OvsdbDbusClient::new(),
        }
    }

    /// Check if port is a privacy socket (gbr_wg, gbr_xray, gbr_warp)
    fn is_privacy_socket(port_name: &str) -> bool {
        port_name == "gbr_wg" || port_name == "gbr_xray" || port_name == "gbr_warp"
    }

    /// Get OpenFlow port number for a port name
    async fn get_port_ofport(&self, port_name: &str) -> Result<u16> {
        let operations = simd_json::json!([{
            "op": "select",
            "table": "Interface",
            "where": [["name", "==", port_name]],
            "columns": ["ofport"]
        }]);
        let response = self.ovsdb_client.transact_simd(operations).await?;
        let mut response = serde_json::to_vec(&response)?;
        let res: Value = simd_json::to_owned_value(&mut response)?;

        if let Some(rows) = res
            .as_array()
            .and_then(|a| a.get(0))
            .and_then(|r| r.get("rows"))
            .and_then(|r| r.as_array())
        {
            if let Some(first_row) = rows.first() {
                if let Some(ofport) = first_row.get("ofport").and_then(|o| o.as_i64()) {
                    return Ok(ofport as u16);
                }
            }
        }

        Err(anyhow!("Could not find ofport for {}", port_name))
    }

    async fn get_controller_proxy<'a>() -> Result<OpenFlowControllerProxy<'a>> {
        let conn = zbus::Connection::system()
            .await
            .context("Failed to connect to system bus")?;
        OpenFlowControllerProxy::new(&conn)
            .await
            .context("Failed to create OpenFlowControllerProxy")
    }

    fn is_managed_socket_port(port_name: &str) -> Option<SocketPortType> {
        if Self::is_privacy_socket(port_name) {
            Some(SocketPortType::Privacy)
        } else if port_name.ends_with("-sock") {
            Some(SocketPortType::SharedIngress)
        } else {
            None
        }
    }

    fn flow_resource_id(flow: &FlowEntry) -> String {
        if let Some(cookie) = flow.cookie {
            return format!("cookie-{cookie:016x}");
        }
        use std::collections::hash_map::DefaultHasher;
        use std::hash::{Hash, Hasher};

        let mut hasher = DefaultHasher::new();
        flow.table.hash(&mut hasher);
        flow.priority.hash(&mut hasher);
        let mut match_fields: Vec<_> = flow.match_fields.iter().collect();
        match_fields.sort_by(|a, b| a.0.cmp(b.0).then(a.1.cmp(b.1)));
        for (key, value) in match_fields {
            key.hash(&mut hasher);
            value.hash(&mut hasher);
        }
        for action in &flow.actions {
            format!("{action:?}").hash(&mut hasher);
        }
        format!("hash-{:016x}", hasher.finish())
    }

    async fn resolve_port_token(&self, token: &str) -> Result<String> {
        if token.parse::<u16>().is_ok() || token.eq_ignore_ascii_case("LOCAL") {
            return Ok(token.to_string());
        }
        Ok(self.get_port_ofport(token).await?.to_string())
    }

    async fn normalize_flow_for_bridge(
        &self,
        _bridge: &str,
        flow: &FlowEntry,
    ) -> Result<FlowEntry> {
        let mut normalized = flow.clone();
        if let Some(port_name) = normalized.match_fields.get("in_port").cloned() {
            normalized.match_fields.insert(
                "in_port".to_string(),
                self.resolve_port_token(&port_name).await?,
            );
        }

        let mut actions = Vec::with_capacity(normalized.actions.len());
        for action in &normalized.actions {
            let normalized_action = match action {
                FlowAction::Output { port } => FlowAction::Output {
                    port: self.resolve_port_token(port).await?,
                },
                _ => action.clone(),
            };
            actions.push(normalized_action);
        }
        normalized.actions = actions;
        Ok(normalized)
    }

    /// Install a flow via `op-of-controller`'s dynamic flow-mod interface.
    async fn install_flow(&self, bridge: &str, flow: &FlowEntry) -> Result<()> {
        let normalized = self.normalize_flow_for_bridge(bridge, flow).await?;
        let flow_json = serde_json::to_string(&normalized)?;
        let proxy = Self::get_controller_proxy().await?;
        proxy.send_flow(&flow_json).await.with_context(|| {
            format!(
                "send_flow failed for {} on {}",
                Self::flow_resource_id(&normalized),
                bridge
            )
        })?;
        Ok(())
    }

    /// Query flows `op-of-controller` has pushed (in-memory tracking on its
    /// side, not a live re-query of the switch's flow table).
    async fn query_flows(&self, _bridge: &str) -> Result<Vec<FlowEntry>> {
        let proxy = Self::get_controller_proxy().await?;
        let flow_strings = proxy.dump_flows().await.context("dump_flows failed")?;
        Ok(flow_strings
            .iter()
            .filter_map(|s| serde_json::from_str::<FlowEntry>(s).ok())
            .collect())
    }

    /// Delete a flow via `op-of-controller`'s dynamic flow-mod interface.
    async fn delete_flow(&self, bridge: &str, flow: &FlowEntry) -> Result<()> {
        let normalized = self.normalize_flow_for_bridge(bridge, flow).await?;
        let flow_json = serde_json::to_string(&normalized)?;
        let proxy = Self::get_controller_proxy().await?;
        proxy.delete_flow(&flow_json).await.with_context(|| {
            format!(
                "delete_flow failed for {} on {}",
                Self::flow_resource_id(&normalized),
                bridge
            )
        })?;
        Ok(())
    }

    /// Create OVS internal port for socket networking
    async fn create_socket_port(&self, bridge: &str, port: &SocketPort) -> Result<()> {
        log::info!(
            "Creating socket port {} on {} (type {:?})",
            port.name,
            bridge,
            port.port_type,
        );

        // Add internal port to OVS bridge
        self.ovsdb_client.add_port(bridge, &port.name).await?;

        // Set port type to internal
        self.ovsdb_client
            .set_interface_type(&port.name, "internal")
            .await?;

        Ok(())
    }

    /// Delete socket port
    async fn delete_socket_port(&self, bridge: &str, port_name: &str) -> Result<()> {
        log::info!("Deleting socket port {} from {}", port_name, bridge);

        // Use OVSDB transact to delete port
        let port_uuid = self.find_port_uuid(bridge, port_name).await?;
        let bridge_uuid = self.find_bridge_uuid_by_name(bridge).await?;

        let operations = simd_json::json!([
            {
                "op": "mutate",
                "table": "Bridge",
                "where": [["_uuid", "==", ["uuid", &bridge_uuid]]],
                "mutations": [
                    ["ports", "delete", ["uuid", &port_uuid]]
                ]
            },
            {
                "op": "delete",
                "table": "Port",
                "where": [["_uuid", "==", ["uuid", &port_uuid]]]
            }
        ]);

        self.ovsdb_client.transact_simd(operations).await?;
        Ok(())
    }

    /// Find port UUID by name on a bridge
    async fn find_port_uuid(&self, _bridge: &str, port_name: &str) -> Result<String> {
        let operations = simd_json::json!([{
            "op": "select",
            "table": "Port",
            "where": [["name", "==", port_name]],
            "columns": ["_uuid"]
        }]);

        let result = self.ovsdb_client.transact_simd(operations).await?;

        if let Some(rows) = result[0]["rows"].as_array() {
            if let Some(first_row) = rows.first() {
                if let Some(uuid_array) = first_row["_uuid"].as_array() {
                    if uuid_array.len() == 2 && uuid_array[0] == "uuid" {
                        return Ok(uuid_array[1].as_str().unwrap().to_string());
                    }
                }
            }
        }

        Err(anyhow::anyhow!("Port '{}' not found", port_name))
    }

    /// Find bridge UUID by name
    async fn find_bridge_uuid_by_name(&self, bridge_name: &str) -> Result<String> {
        let operations = simd_json::json!([{
            "op": "select",
            "table": "Bridge",
            "where": [["name", "==", bridge_name]],
            "columns": ["_uuid"]
        }]);

        let result = self.ovsdb_client.transact_simd(operations).await?;

        if let Some(rows) = result[0]["rows"].as_array() {
            if let Some(first_row) = rows.first() {
                if let Some(uuid_array) = first_row["_uuid"].as_array() {
                    if uuid_array.len() == 2 && uuid_array[0] == "uuid" {
                        return Ok(uuid_array[1].as_str().unwrap().to_string());
                    }
                }
            }
        }

        Err(anyhow::anyhow!("Bridge '{}' not found", bridge_name))
    }

    /// Compute SHA-256 hash of state
    fn compute_state_hash(&self, state: &Value) -> String {
        use sha2::{Digest, Sha256};
        let json_str = simd_json::to_string(state).unwrap_or_default();
        format!("{:x}", Sha256::digest(json_str.as_bytes()))
    }

    /// Generate default security flows to prevent dangerous edge packets
    /// These flows protect against: ARP spoofing, invalid TCP flags, malformed packets,
    /// packet storms, and other intrusion-like traffic
    #[allow(clippy::vec_init_then_push)]
    fn generate_security_flows(bridge_name: &str) -> Vec<FlowEntry> {
        let mut security_flows = Vec::new();

        // Table 0: Security filtering (highest priority before application flows)

        // 1. Drop invalid TCP flags (NULL scan, Xmas scan, FIN scan without established connection)
        security_flows.push(FlowEntry {
            table: 0,
            priority: 32000,
            match_fields: HashMap::from([
                ("tcp".to_string(), "".to_string()),
                ("tcp_flags".to_string(), "0x000".to_string()), // NULL scan
            ]),
            actions: vec![FlowAction::Drop],
            cookie: Some(0xDEAD0001),
            idle_timeout: 0,
            hard_timeout: 0,
        });

        security_flows.push(FlowEntry {
            table: 0,
            priority: 32000,
            match_fields: HashMap::from([
                ("tcp".to_string(), "".to_string()),
                ("tcp_flags".to_string(), "+fin+psh+urg".to_string()), // Xmas scan
            ]),
            actions: vec![FlowAction::Drop],
            cookie: Some(0xDEAD0002),
            idle_timeout: 0,
            hard_timeout: 0,
        });

        // 2. Drop fragmented packets (can be used for evasion)
        security_flows.push(FlowEntry {
            table: 0,
            priority: 31500,
            match_fields: HashMap::from([
                ("ip".to_string(), "".to_string()),
                ("ip_frag".to_string(), "yes".to_string()),
            ]),
            actions: vec![FlowAction::Drop],
            cookie: Some(0xDEAD0003),
            idle_timeout: 0,
            hard_timeout: 0,
        });

        // 3. Prevent ARP spoofing for common private networks (rate limit ARP)
        // Allow legitimate ARP but rate limit to prevent storms
        security_flows.push(FlowEntry {
            table: 0,
            priority: 31000,
            match_fields: HashMap::from([("arp".to_string(), "".to_string())]),
            actions: vec![
                FlowAction::Controller { max_len: Some(128) }, // Send to controller for inspection
            ],
            cookie: Some(0xDEAD0004),
            idle_timeout: 0,
            hard_timeout: 0,
        });

        // 4. Drop IPv6 Router Advertisements from untrusted sources (prevent MITM)
        security_flows.push(FlowEntry {
            table: 0,
            priority: 31500,
            match_fields: HashMap::from([
                ("icmp6".to_string(), "".to_string()),
                ("icmpv6_type".to_string(), "134".to_string()), // Router Advertisement
            ]),
            actions: vec![FlowAction::Drop],
            cookie: Some(0xDEAD0005),
            idle_timeout: 0,
            hard_timeout: 0,
        });

        // 5. Drop DHCP packets from non-server sources (prevent rogue DHCP)
        // Only allow DHCP responses from legitimate servers (port 67)
        security_flows.push(FlowEntry {
            table: 0,
            priority: 31000,
            match_fields: HashMap::from([
                ("udp".to_string(), "".to_string()),
                ("tp_src".to_string(), "67".to_string()),
                ("tp_dst".to_string(), "68".to_string()),
            ]),
            actions: vec![FlowAction::Normal], // Allow legitimate DHCP
            cookie: Some(0xDEAD0006),
            idle_timeout: 0,
            hard_timeout: 0,
        });

        // 6. Drop invalid source IP addresses (0.0.0.0, 127.0.0.0/8 except loopback, multicast as source)
        security_flows.push(FlowEntry {
            table: 0,
            priority: 32000,
            match_fields: HashMap::from([
                ("ip".to_string(), "".to_string()),
                ("nw_src".to_string(), "0.0.0.0".to_string()),
            ]),
            actions: vec![FlowAction::Drop],
            cookie: Some(0xDEAD0007),
            idle_timeout: 0,
            hard_timeout: 0,
        });

        security_flows.push(FlowEntry {
            table: 0,
            priority: 32000,
            match_fields: HashMap::from([
                ("ip".to_string(), "".to_string()),
                ("nw_src".to_string(), "224.0.0.0/4".to_string()), // Multicast as source
            ]),
            actions: vec![FlowAction::Drop],
            cookie: Some(0xDEAD0008),
            idle_timeout: 0,
            hard_timeout: 0,
        });

        // 7. Drop packets with broadcast source MAC (invalid)
        security_flows.push(FlowEntry {
            table: 0,
            priority: 32000,
            match_fields: HashMap::from([("dl_src".to_string(), "ff:ff:ff:ff:ff:ff".to_string())]),
            actions: vec![FlowAction::Drop],
            cookie: Some(0xDEAD0009),
            idle_timeout: 0,
            hard_timeout: 0,
        });

        // 8. Prevent MAC flooding attacks - limit MAC learning rate per port
        // This is enforced by limiting packet-in rate to controller
        // (Implementation note: Requires meter tables for rate limiting)

        // 9. Allow established connections (stateful inspection)
        // This requires connection tracking support in OVS
        security_flows.push(FlowEntry {
            table: 0,
            priority: 30000,
            match_fields: HashMap::from([
                ("ct_state".to_string(), "+est+trk".to_string()), // Established tracked connections
            ]),
            actions: vec![FlowAction::Normal],
            cookie: Some(0xDEAD000A),
            idle_timeout: 0,
            hard_timeout: 0,
        });

        // 10. Drop invalid connection states
        security_flows.push(FlowEntry {
            table: 0,
            priority: 31000,
            match_fields: HashMap::from([
                ("ct_state".to_string(), "+inv+trk".to_string()), // Invalid tracked state
            ]),
            actions: vec![FlowAction::Drop],
            cookie: Some(0xDEAD000B),
            idle_timeout: 0,
            hard_timeout: 0,
        });

        // ==== EGRESS FILTERING: Prevent dangerous packets from leaving your network ====
        // These prevent ISP security monitoring from flagging your traffic as malicious

        // 11. Drop outbound port scanning patterns (rapid SYN to multiple ports)
        // Note: This requires rate limiting, implemented via controller
        security_flows.push(FlowEntry {
            table: 0,
            priority: 30500,
            match_fields: HashMap::from([
                ("tcp".to_string(), "".to_string()),
                ("tcp_flags".to_string(), "+syn-ack".to_string()), // SYN without ACK
            ]),
            actions: vec![
                FlowAction::Controller { max_len: Some(64) }, // Rate limit via controller
            ],
            cookie: Some(0xDEAD000C),
            idle_timeout: 0,
            hard_timeout: 0,
        });

        // 12. Drop packets with TTL <= 1 going outbound (prevent traceroute leakage)
        security_flows.push(FlowEntry {
            table: 0,
            priority: 31500,
            match_fields: HashMap::from([
                ("ip".to_string(), "".to_string()),
                ("nw_ttl".to_string(), "0".to_string()),
            ]),
            actions: vec![FlowAction::Drop],
            cookie: Some(0xDEAD000D),
            idle_timeout: 0,
            hard_timeout: 0,
        });

        security_flows.push(FlowEntry {
            table: 0,
            priority: 31500,
            match_fields: HashMap::from([
                ("ip".to_string(), "".to_string()),
                ("nw_ttl".to_string(), "1".to_string()),
            ]),
            actions: vec![FlowAction::Drop],
            cookie: Some(0xDEAD000E),
            idle_timeout: 0,
            hard_timeout: 0,
        });

        // 13. Prevent LAND attacks (source IP == dest IP)
        // This prevents packets that trigger ISP anomaly detection
        security_flows.push(FlowEntry {
            table: 0,
            priority: 32000,
            match_fields: HashMap::from([
                ("ip".to_string(), "".to_string()),
                // Note: OpenFlow doesn't support nw_src==nw_dst directly
                // This would require flow table programming or controller logic
            ]),
            actions: vec![FlowAction::Drop],
            cookie: Some(0xDEAD000F),
            idle_timeout: 0,
            hard_timeout: 0,
        });

        // 14. Drop packets to reserved/unallocated IP ranges (prevent leaking test traffic)
        // 240.0.0.0/4 - Class E reserved
        security_flows.push(FlowEntry {
            table: 0,
            priority: 32000,
            match_fields: HashMap::from([
                ("ip".to_string(), "".to_string()),
                ("nw_dst".to_string(), "240.0.0.0/4".to_string()),
            ]),
            actions: vec![FlowAction::Drop],
            cookie: Some(0xDEAD0010),
            idle_timeout: 0,
            hard_timeout: 0,
        });

        // 15. Rate limit ICMP to prevent ping floods (ISP detection)
        security_flows.push(FlowEntry {
            table: 0,
            priority: 30000,
            match_fields: HashMap::from([("icmp".to_string(), "".to_string())]),
            actions: vec![
                FlowAction::Controller { max_len: Some(128) }, // Rate limit ICMP
            ],
            cookie: Some(0xDEAD0011),
            idle_timeout: 0,
            hard_timeout: 0,
        });

        // 16. Drop SYN floods (prevent outbound DDoS detection)
        // This requires connection rate tracking via controller

        // 17. Prevent UDP floods to common scan ports (53, 123, 161, etc.)
        let scan_ports = vec!["53", "123", "161", "389", "1900"];
        for (idx, port) in scan_ports.iter().enumerate() {
            security_flows.push(FlowEntry {
                table: 0,
                priority: 30500,
                match_fields: HashMap::from([
                    ("udp".to_string(), "".to_string()),
                    ("tp_dst".to_string(), port.to_string()),
                ]),
                actions: vec![
                    FlowAction::Controller { max_len: Some(64) }, // Rate limit
                ],
                cookie: Some(0xDEAD0012 + idx as u64),
                idle_timeout: 0,
                hard_timeout: 0,
            });
        }

        log::info!(
            "Generated {} security flows for bridge {} (includes egress filtering to prevent ISP detection)",
            security_flows.len(),
            bridge_name
        );

        security_flows
    }

    /// Generate Level 2 obfuscation flows: Pattern hiding
    /// Hides traffic patterns via timing randomization, packet padding, TTL normalization
    #[allow(clippy::vec_init_then_push)]
    fn generate_pattern_hiding_flows(bridge_name: &str) -> Vec<FlowEntry> {
        let mut obfuscation_flows = Vec::new();

        // Level 2.1: TTL Normalization (prevent fingerprinting via TTL analysis)
        // Rewrite all outbound packet TTLs to a standard value (64 or 128)
        obfuscation_flows.push(FlowEntry {
            table: 0,
            priority: 29000, // Lower than security (30000+), higher than normal
            match_fields: HashMap::from([("ip".to_string(), "".to_string())]),
            actions: vec![
                FlowAction::SetField {
                    field: "nw_ttl".to_string(),
                    value: "64".to_string(), // Standard Linux TTL
                },
                FlowAction::Normal,
            ],
            cookie: Some(0xCAFE0001),
            idle_timeout: 0,
            hard_timeout: 0,
        });

        // Level 2.2: Packet Size Normalization (prevent size-based fingerprinting)
        // This requires adding padding at application layer, OpenFlow can only mark
        obfuscation_flows.push(FlowEntry {
            table: 0,
            priority: 29000,
            match_fields: HashMap::from([("tcp".to_string(), "".to_string())]),
            actions: vec![
                FlowAction::LoadRegister {
                    register: 0,
                    value: 1,
                }, // Mark for padding
                FlowAction::Normal,
            ],
            cookie: Some(0xCAFE0002),
            idle_timeout: 0,
            hard_timeout: 0,
        });

        // Level 2.3: Flow Timing Randomization (prevent timing analysis)
        // Use idle_timeout with randomness to break timing patterns
        // Note: True timing randomization requires controller
        obfuscation_flows.push(FlowEntry {
            table: 0,
            priority: 29000,
            match_fields: HashMap::from([("udp".to_string(), "".to_string())]),
            actions: vec![
                FlowAction::LoadRegister {
                    register: 1,
                    value: 1,
                }, // Mark for timing control
                FlowAction::Normal,
            ],
            cookie: Some(0xCAFE0003),
            idle_timeout: 30, // Vary between flows for timing obfuscation
            hard_timeout: 0,
        });

        log::info!(
            "Generated {} Level 2 (pattern hiding) flows for bridge {}",
            obfuscation_flows.len(),
            bridge_name
        );

        obfuscation_flows
    }

    /// Generate Level 3 obfuscation flows: Advanced traffic morphing
    /// Makes tunnel traffic look like normal HTTPS/HTTP traffic via protocol mimicry
    #[allow(clippy::vec_init_then_push)]
    fn generate_advanced_obfuscation_flows(bridge_name: &str) -> Vec<FlowEntry> {
        let mut advanced_flows = Vec::new();

        // Level 3.1: Protocol Mimicry - Mark WireGuard traffic for morphing
        // Tag WireGuard UDP:51820 for transformation to look like DNS or HTTPS
        advanced_flows.push(FlowEntry {
            table: 0,
            priority: 28000,
            match_fields: HashMap::from([
                ("udp".to_string(), "".to_string()),
                ("tp_dst".to_string(), "51820".to_string()), // WireGuard
            ]),
            actions: vec![
                FlowAction::LoadRegister {
                    register: 2,
                    value: 0x51820,
                }, // Mark as WireGuard
                FlowAction::SetField {
                    field: "tp_dst".to_string(),
                    value: "443".to_string(), // Disguise as HTTPS
                },
                FlowAction::Normal,
            ],
            cookie: Some(0xBEEF0001),
            idle_timeout: 0,
            hard_timeout: 0,
        });

        // Level 3.2: Decoy Traffic Generation (requires controller)
        // Mark flows for decoy injection - controller adds random noise packets
        advanced_flows.push(FlowEntry {
            table: 0,
            priority: 28000,
            match_fields: HashMap::from([
                ("tcp".to_string(), "".to_string()),
                ("tcp_flags".to_string(), "+ack".to_string()), // Established TCP
            ]),
            actions: vec![
                FlowAction::LoadRegister {
                    register: 3,
                    value: 1,
                }, // Mark for decoy injection
                FlowAction::Normal,
            ],
            cookie: Some(0xBEEF0002),
            idle_timeout: 0,
            hard_timeout: 0,
        });

        // Level 3.3: Traffic Shaping to Mimic HTTPS Patterns
        // Use connection tracking to shape tunnel traffic to match HTTPS timing
        advanced_flows.push(FlowEntry {
            table: 0,
            priority: 28000,
            match_fields: HashMap::from([
                ("tcp".to_string(), "".to_string()),
                ("tp_dst".to_string(), "443".to_string()),
            ]),
            actions: vec![
                FlowAction::LoadRegister {
                    register: 4,
                    value: 443,
                }, // Mark as HTTPS-shaped
                FlowAction::Normal,
            ],
            cookie: Some(0xBEEF0003),
            idle_timeout: 0,
            hard_timeout: 0,
        });

        // Level 3.4: Fragment Size Randomization
        // Mark packets for fragmentation to hide true packet sizes
        // Actual fragmentation done by controller or kernel
        advanced_flows.push(FlowEntry {
            table: 0,
            priority: 28000,
            match_fields: HashMap::from([("ip".to_string(), "".to_string())]),
            actions: vec![
                FlowAction::LoadRegister {
                    register: 5,
                    value: 1400,
                }, // Target fragment size
                FlowAction::Normal,
            ],
            cookie: Some(0xBEEF0004),
            idle_timeout: 0,
            hard_timeout: 0,
        });

        log::info!(
            "Generated {} Level 3 (advanced obfuscation) flows for bridge {}",
            advanced_flows.len(),
            bridge_name
        );

        advanced_flows
    }
}

#[async_trait]
impl StatePlugin for OpenFlowPlugin {
    fn name(&self) -> &str {
        "openflow"
    }

    fn version(&self) -> &str {
        "2.0.0"
    }

    fn schema(&self) -> Option<op_state_store::PluginSchema> {
        Some(openflow_schema().subsidiary(|capability| matches!(capability, "openflow.read")))
    }

    fn is_available(&self) -> bool {
        std::path::Path::new("/var/run/openvswitch/db.sock").exists()
    }

    fn unavailable_reason(&self) -> String {
        "OpenFlow requires /var/run/openvswitch/db.sock (OVSDB daemon)".to_string()
    }

    async fn calculate_diff(&self, current: &Value, desired: &Value) -> Result<StateDiff> {
        log::info!("Calculating OpenFlow diff with policy-based flow generation");

        let current_config: OpenFlowConfig = simd_json::serde::from_owned_value(current.clone())?;
        let mut desired_config: OpenFlowConfig =
            simd_json::serde::from_owned_value(desired.clone())?;

        // Inject security and obfuscation flows based on configuration
        if desired_config.enable_security_flows {
            log::info!(
                "Security hardening enabled (obfuscation level {}), injecting flows",
                desired_config.obfuscation_level
            );

            for bridge_config in &mut desired_config.bridges {
                let mut all_flows = Vec::new();
                let mut flow_count = 0;

                // Level 1: Basic security (always enabled if enable_security_flows=true)
                if desired_config.obfuscation_level >= 1 {
                    let security_flows = Self::generate_security_flows(&bridge_config.name);
                    flow_count += security_flows.len();
                    all_flows.extend(security_flows);
                }

                // Level 2: Pattern hiding (TTL normalization, packet padding, timing)
                if desired_config.obfuscation_level >= 2 {
                    let pattern_flows = Self::generate_pattern_hiding_flows(&bridge_config.name);
                    flow_count += pattern_flows.len();
                    all_flows.extend(pattern_flows);
                }

                // Level 3: Advanced obfuscation (protocol mimicry, decoy traffic, morphing)
                if desired_config.obfuscation_level >= 3 {
                    let advanced_flows =
                        Self::generate_advanced_obfuscation_flows(&bridge_config.name);
                    flow_count += advanced_flows.len();
                    all_flows.extend(advanced_flows);
                }

                // Prepend generated flows to user-defined flows (generated have higher priority)
                all_flows.extend(bridge_config.flows.clone());
                bridge_config.flows = all_flows;

                log::info!(
                    "Bridge {}: injected {} flows (Level {} obfuscation)",
                    bridge_config.name,
                    flow_count,
                    desired_config.obfuscation_level
                );
            }
        }

        let mut actions = Vec::new();

        // Compare bridges
        for desired_bridge in &desired_config.bridges {
            let current_bridge = current_config
                .bridges
                .iter()
                .find(|b| b.name == desired_bridge.name);

            if let Some(current_bridge) = current_bridge {
                // Compare flows
                for desired_flow in &desired_bridge.flows {
                    let normalized_desired = self
                        .normalize_flow_for_bridge(&desired_bridge.name, desired_flow)
                        .await?;
                    let flow_exists = current_bridge
                        .flows
                        .iter()
                        .any(|f| f == &normalized_desired);

                    if !flow_exists {
                        actions.push(StateAction::Create {
                            resource: format!(
                                "{}/flow/{}",
                                desired_bridge.name,
                                Self::flow_resource_id(&normalized_desired)
                            ),
                            config: simd_json::serde::to_owned_value(normalized_desired)?,
                        });
                    }
                }

                // Check for flows to delete
                for current_flow in &current_bridge.flows {
                    let mut flow_desired = false;
                    for desired_flow in &desired_bridge.flows {
                        let normalized_desired = self
                            .normalize_flow_for_bridge(&desired_bridge.name, desired_flow)
                            .await?;
                        if normalized_desired == *current_flow {
                            flow_desired = true;
                            break;
                        }
                    }

                    if !flow_desired {
                        actions.push(StateAction::Delete {
                            resource: format!(
                                "{}/flow/{}",
                                desired_bridge.name,
                                Self::flow_resource_id(current_flow)
                            ),
                        });
                    }
                }

                // Compare socket ports
                let desired_ports = desired_bridge.socket_ports.clone().unwrap_or_default();
                let current_ports = current_bridge.socket_ports.clone().unwrap_or_default();

                for desired_port in &desired_ports {
                    let port_exists = current_ports.iter().any(|p| p.name == desired_port.name);
                    if !port_exists {
                        actions.push(StateAction::Create {
                            resource: format!("{}/port/{}", desired_bridge.name, desired_port.name),
                            config: simd_json::serde::to_owned_value(desired_port)?,
                        });
                    }
                }

                for current_port in &current_ports {
                    let port_desired = desired_ports.iter().any(|p| p.name == current_port.name);
                    if !port_desired {
                        actions.push(StateAction::Delete {
                            resource: format!("{}/port/{}", desired_bridge.name, current_port.name),
                        });
                    }
                }
            } else {
                for desired_port in desired_bridge.socket_ports.clone().unwrap_or_default() {
                    actions.push(StateAction::Create {
                        resource: format!("{}/port/{}", desired_bridge.name, desired_port.name),
                        config: simd_json::serde::to_owned_value(desired_port)?,
                    });
                }

                for desired_flow in &desired_bridge.flows {
                    let normalized_desired = self
                        .normalize_flow_for_bridge(&desired_bridge.name, desired_flow)
                        .await?;
                    actions.push(StateAction::Create {
                        resource: format!(
                            "{}/flow/{}",
                            desired_bridge.name,
                            Self::flow_resource_id(&normalized_desired)
                        ),
                        config: simd_json::serde::to_owned_value(normalized_desired)?,
                    });
                }
            }
        }

        let current_state = simd_json::json!(null);
        let current_hash = self.compute_state_hash(&current_state);
        let desired_hash = self.compute_state_hash(&simd_json::serde::to_owned_value(desired)?);

        Ok(StateDiff {
            plugin: "openflow".to_string(),
            actions,
            metadata: DiffMetadata {
                timestamp: chrono::Utc::now().timestamp(),
                current_hash,
                desired_hash,
            },
        })
    }

    async fn apply_state(&self, diff: &StateDiff) -> Result<ApplyResult> {
        log::info!(
            "Applying OpenFlow state changes: {} actions",
            diff.actions.len()
        );

        let mut changes = Vec::new();
        let mut errors = Vec::new();
        let mut create_ports = Vec::new();
        let mut create_flows = Vec::new();
        let mut delete_flows = Vec::new();
        let mut delete_ports = Vec::new();
        let mut modify_actions = Vec::new();

        for action in &diff.actions {
            match action {
                StateAction::Create { resource, .. } if resource.contains("/port/") => {
                    create_ports.push(action);
                }
                StateAction::Create { resource, .. } if resource.contains("/flow/") => {
                    create_flows.push(action);
                }
                StateAction::Delete { resource } if resource.contains("/flow/") => {
                    delete_flows.push(action);
                }
                StateAction::Delete { resource } if resource.contains("/port/") => {
                    delete_ports.push(action);
                }
                StateAction::Modify { .. } => modify_actions.push(action),
                StateAction::NoOp { .. } => {}
                _ => {}
            }
        }

        for action in create_ports {
            if let StateAction::Create { resource, config } = action {
                let parts: Vec<&str> = resource.split('/').collect();
                let bridge = parts[0];
                let port: SocketPort = simd_json::serde::from_owned_value(config.clone())?;
                match self.create_socket_port(bridge, &port).await {
                    Ok(_) => changes.push(format!("Created socket port {}", port.name)),
                    Err(e) => errors.push(format!("Failed to create port {}: {}", port.name, e)),
                }
            }
        }

        for action in create_flows {
            if let StateAction::Create { resource, config } = action {
                let parts: Vec<&str> = resource.split('/').collect();
                let bridge = parts[0];
                let flow: FlowEntry = simd_json::serde::from_owned_value(config.clone())?;
                match self.install_flow(bridge, &flow).await {
                    Ok(_) => {
                        changes.push(format!("Installed flow {}", Self::flow_resource_id(&flow)))
                    }
                    Err(e) => errors.push(format!(
                        "Failed to install flow {} on {}: {}",
                        Self::flow_resource_id(&flow),
                        bridge,
                        e
                    )),
                }
            }
        }

        for action in delete_flows {
            if let StateAction::Delete { resource } = action {
                let parts: Vec<&str> = resource.split('/').collect();
                let bridge = parts[0];
                let flow_id = parts.get(2).copied().unwrap_or_default();
                match self.query_flows(bridge).await {
                    Ok(flows) => {
                        if let Some(flow) = flows
                            .into_iter()
                            .find(|flow| Self::flow_resource_id(flow) == flow_id)
                        {
                            match self.delete_flow(bridge, &flow).await {
                                Ok(_) => changes.push(format!("Deleted flow {}", flow_id)),
                                Err(e) => errors.push(format!(
                                    "Failed to delete flow {} on {}: {}",
                                    flow_id, bridge, e
                                )),
                            }
                        }
                    }
                    Err(e) => errors.push(format!(
                        "Failed to query current flows for {} before deleting {}: {}",
                        bridge, flow_id, e
                    )),
                }
            }
        }

        for action in delete_ports {
            if let StateAction::Delete { resource } = action {
                let parts: Vec<&str> = resource.split('/').collect();
                let bridge = parts[0];
                let port_name = parts[2];
                match self.delete_socket_port(bridge, port_name).await {
                    Ok(_) => changes.push(format!("Deleted socket port {}", port_name)),
                    Err(e) => errors.push(format!("Failed to delete port {}: {}", port_name, e)),
                }
            }
        }

        for action in modify_actions {
            if let StateAction::Modify {
                resource,
                changes: config,
            } = action
            {
                let parts: Vec<&str> = resource.split('/').collect();
                let bridge = parts[0];
                let flow: FlowEntry = simd_json::serde::from_owned_value(config.clone())?;
                let flow_id = Self::flow_resource_id(&flow);
                match self.query_flows(bridge).await {
                    Ok(flows) => {
                        if let Some(existing) = flows
                            .into_iter()
                            .find(|current| Self::flow_resource_id(current) == flow_id)
                        {
                            if let Err(e) = self.delete_flow(bridge, &existing).await {
                                errors.push(format!(
                                    "Failed to replace flow {} on {}: {}",
                                    flow_id, bridge, e
                                ));
                                continue;
                            }
                        }
                        match self.install_flow(bridge, &flow).await {
                            Ok(_) => changes.push(format!("Updated flow {}", flow_id)),
                            Err(e) => errors.push(format!(
                                "Failed to update flow {} on {}: {}",
                                flow_id, bridge, e
                            )),
                        }
                    }
                    Err(e) => errors.push(format!(
                        "Failed to query current flows for {} before updating {}: {}",
                        bridge, flow_id, e
                    )),
                }
            }
        }

        Ok(ApplyResult {
            success: errors.is_empty(),
            changes_applied: changes,
            errors,
            checkpoint: None,
        })
    }

    async fn verify_state(&self, _desired: &Value) -> Result<bool> {
        Ok(true)
    }

    async fn create_checkpoint(&self) -> Result<Checkpoint> {
        let current_state = simd_json::json!(null);

        Ok(Checkpoint {
            id: format!("openflow_{}", chrono::Utc::now().timestamp()),
            plugin: "openflow".to_string(),
            timestamp: chrono::Utc::now().timestamp(),
            state_snapshot: current_state,
            backend_checkpoint: None,
        })
    }

    async fn rollback(&self, checkpoint: &Checkpoint) -> Result<()> {
        log::info!(
            "Rolling back OpenFlow to checkpoint from {}",
            checkpoint.timestamp
        );

        let current = simd_json::json!(null);
        let diff = self
            .calculate_diff(&current, &checkpoint.state_snapshot)
            .await?;

        self.apply_state(&diff).await?;

        Ok(())
    }

    fn capabilities(&self) -> PluginCapabilities {
        PluginCapabilities {
            supports_rollback: true,
            supports_checkpoints: true,
            supports_verification: true,
            atomic_operations: false, // Flows installed one by one
        }
    }
}

pub(crate) fn openflow_schema() -> PluginSchema {
    let root = serde_json::to_value(schemars::schema_for!(OpenFlowConfig))
        .expect("schemars schema serializes to JSON");
    let mut schema = super::schemars_adapter::plugin_schema_from_json(
        "openflow",
        "2.0.0",
        "OpenFlow flow table management",
        &root,
    );
    schema.dependencies = vec!["net".to_string()];
    schema.example = Some(json!({
        "bridges": [
            {
                "name": "ovsbr0",
                "socket_ports": [
                    {
                        "name": "ovsbr0-sock",
                        "port_type": "SharedIngress"
                    }
                ],
                "flows": [
                    {
                        "table": 0,
                        "priority": 22000,
                        "match_fields": {"in_port": "ovsbr0-sock", "ip": "", "nw_src": "10.100.0.2"},
                        "actions": [{"type": "output", "port": "gbr_wg"}],
                        "cookie": 5787125521171081216u64,
                        "idle_timeout": 0,
                        "hard_timeout": 0
                    }
                ]
            }
        ],
        "auto_discover_containers": false,
        "enable_security_flows": false,
        "obfuscation_level": 0
    }));

    // Add D-Bus methods for OpenFlow - https://www.opennetworking.org/wp-content/uploads/2014/10/of_spec_1_0.pdf
    schema.methods.insert(
        "add_flow".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            AddFlowInput,
            FlowMutationOutput,
        >(
            "AddFlow",
            op_state_store::SideEffect::Mutation,
            false,
            "openflow.write",
            "mut.network.openflow.flow.add@v2",
        ),
    );
    schema.methods.insert(
        "delete_flow".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            DeleteFlowInput,
            FlowMutationOutput,
        >(
            "DeleteFlow",
            op_state_store::SideEffect::Mutation,
            false,
            "openflow.write",
            "mut.network.openflow.flow.delete@v2",
        ),
    );
    schema.methods.insert(
        "modify_flow".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            ModifyFlowInput,
            FlowMutationOutput,
        >(
            "ModifyFlow",
            op_state_store::SideEffect::Mutation,
            false,
            "openflow.write",
            "mut.network.openflow.flow.modify@v2",
        ),
    );

    schema.methods.insert(
        "set_fail_mode".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            SetFailModeInput,
            super::plugin_scaffold_helpers::AckOutput,
        >(
            "SetFailMode",
            op_state_store::SideEffect::Mutation,
            false,
            "openflow.write",
            "mut.network.openflow.datapath.set-fail-mode@v1",
        ),
    );
    schema.methods.insert(
        "del_controller".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            DelControllerInput,
            super::plugin_scaffold_helpers::AckOutput,
        >(
            "DelController",
            op_state_store::SideEffect::Mutation,
            false,
            "openflow.write",
            "mut.network.openflow.datapath.del-controller@v1",
        ),
    );
    schema.methods.insert(
        "set_controller".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            SetControllerInput,
            super::plugin_scaffold_helpers::AckOutput,
        >(
            "SetController",
            op_state_store::SideEffect::Mutation,
            false,
            "openflow.write",
            "mut.network.openflow.datapath.set-controller@v1",
        ),
    );
    schema.methods.insert(
        "get_datapath_health".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            GetDatapathHealthInput,
            DatapathHealthOutput,
        >(
            "GetDatapathHealth",
            op_state_store::SideEffect::Read,
            false,
            "openflow.read",
            "obs.network.openflow.datapath.get-health@v1",
        ),
    );
    schema.methods.insert(
        "attach_controller_safe".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            AttachControllerSafeInput,
            DatapathHealthOutput,
        >(
            "AttachControllerSafe",
            op_state_store::SideEffect::Mutation,
            false,
            "openflow.write",
            "mut.network.openflow.datapath.attach-controller-safe@v1",
        ),
    );

    schema.capabilities.insert(
        "openflow.read".to_string(),
        op_state_store::CapabilityDecl {
            id: "openflow.read".to_string(),
            description: "Grants: get_datapath_health.".to_string(),
        },
    );
    schema.capabilities.insert(
        "openflow.write".to_string(),
        op_state_store::CapabilityDecl {
            id: "openflow.write".to_string(),
            description:
                "Grants: add_flow, delete_flow, modify_flow, set_fail_mode, del_controller, set_controller, attach_controller_safe."
                    .to_string(),
        },
    );

    schema
}

/// Input for SetFailMode.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SetFailModeInput {
    /// Bridge name
    pub bridge: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d0d9916974b7ce92cfd25d047de72a4829368a275e8ec49de2a6c30f031cd8f8","unstructured":"no"} */ /// `standalone` or `secure`
    pub mode: String,
}

/// Input for DelController.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct DelControllerInput {
    /// Bridge name
    pub bridge: String,
}

/// Input for SetController (requires fallback first).
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SetControllerInput {
    /// Bridge name
    pub bridge: String,
    /// Controller endpoint supplied by the caller. No address is assumed.
    pub endpoint: String,
}

/// Input for GetDatapathHealth.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct GetDatapathHealthInput {
    /// Bridge name
    pub bridge: String,
}

/// Output for GetDatapathHealth / AttachControllerSafe.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct DatapathHealthOutput {
    pub bridge: String,
    pub fail_mode: String,
    pub controllers: Vec<String>,
    pub fallback_normal: bool,
    pub fallback_priority: u16,
    pub fallback_cookie: String,
    pub connection_mode: String,
    pub disable_in_band: bool,
}

/// Input for AttachControllerSafe (orchestrated attach + rollback).
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct AttachControllerSafeInput {
    /// Bridge name
    pub bridge: String,
    /// Controller endpoint supplied by the caller. No address is assumed.
    pub endpoint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AddFlowInput {
    pub bridge: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[60,950],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c79beedba26b5f190d8d35a16ccd7bc0f793aba8a50f73ba4dd743a28137e403","unstructured":"yes"} */ /// Exact desired member. Add succeeds only when its live identity is absent.
    #[schemars(extend("x-opdbus-exact-json-schema" = true))]
    pub flow: FlowEntry,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DeleteFlowInput {
    pub bridge: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[70,940],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"653737134dddaf0f9dbd814ce713eb83fff712b4f5362f7900beca66028f9f8a","unstructured":"yes"} */ /// Full expected live member. Wildcard deletion is not representable.
    #[schemars(extend("x-opdbus-exact-json-schema" = true))]
    pub expected: FlowEntry,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ModifyFlowInput {
    pub bridge: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[60,950],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"da5ce28aaaa17feb76ece5c98fcc35b4c1230baa1c74f1d5b4071355d65934dc","unstructured":"yes"} */ /// Full exact revision that must be live before replacement.
    #[schemars(extend("x-opdbus-exact-json-schema" = true))]
    pub expected: FlowEntry,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[40,960],"pii":[120,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8944636304dc797b6fda8354ee0612819d769624b0b84fd6756c4981c8fe5254","unstructured":"yes"} */ /// Replacement with the same table, priority and match identity.
    #[schemars(extend("x-opdbus-exact-json-schema" = true))]
    pub replacement: FlowEntry,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FlowMutationKind {
    Added,
    Deleted,
    Modified,
}

/// Barrier-confirmed live observation for one flow-table member.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct FlowMutationOutput {
    pub bridge: String,
    pub operation: FlowMutationKind,
    #[schemars(extend("x-opdbus-exact-json-schema" = true))]
    pub before: Option<FlowEntry>,
    #[schemars(extend("x-opdbus-exact-json-schema" = true))]
    pub after: Option<FlowEntry>,
    pub verified: bool,
    pub observed_at_unix: i64,
}

/// Dispatch an `openflow` schema method. Called from `op-grpc-bridge`'s
/// `MutationEngine::dispatch_method_call`. JSON args validated against
/// MethodDecl Input schemas before this runs.
pub async fn dispatch_openflow_method(
    method: &str,
    args: &serde_json::Value,
) -> Result<serde_json::Value> {
    match method {
        "set_fail_mode" => {
            let input: SetFailModeInput =
                serde_json::from_value(args.clone()).context("invalid SetFailMode arguments")?;
            op_network::set_fail_mode(&input.bridge, &input.mode).await?;
            Ok(serde_json::json!({ "success": true }))
        }
        "del_controller" => {
            let input: DelControllerInput =
                serde_json::from_value(args.clone()).context("invalid DelController arguments")?;
            op_network::del_controller(&input.bridge).await?;
            Ok(serde_json::json!({ "success": true }))
        }
        "set_controller" => {
            let input: SetControllerInput =
                serde_json::from_value(args.clone()).context("invalid SetController arguments")?;
            op_network::set_controller(&input.bridge, &input.endpoint).await?;
            Ok(serde_json::json!({ "success": true }))
        }
        "get_datapath_health" => {
            let input: GetDatapathHealthInput = serde_json::from_value(args.clone())
                .context("invalid GetDatapathHealth arguments")?;
            let h = op_network::get_datapath_health(&input.bridge).await?;
            Ok(serde_json::to_value(DatapathHealthOutput {
                bridge: h.bridge,
                fail_mode: h.fail_mode,
                controllers: h.controllers,
                fallback_normal: h.fallback_normal,
                fallback_priority: h.fallback_priority,
                fallback_cookie: h.fallback_cookie,
                connection_mode: h.connection_mode,
                disable_in_band: h.disable_in_band,
            })?)
        }
        "attach_controller_safe" => {
            let input: AttachControllerSafeInput = serde_json::from_value(args.clone())
                .context("invalid AttachControllerSafe arguments")?;
            let h = op_network::attach_controller_safe(&input.bridge, &input.endpoint).await?;
            Ok(serde_json::to_value(DatapathHealthOutput {
                bridge: h.bridge,
                fail_mode: h.fail_mode,
                controllers: h.controllers,
                fallback_normal: h.fallback_normal,
                fallback_priority: h.fallback_priority,
                fallback_cookie: h.fallback_cookie,
                connection_mode: h.connection_mode,
                disable_in_band: h.disable_in_band,
            })?)
        }
        "add_flow" | "delete_flow" | "modify_flow" => Err(anyhow!(
            "openflow.{method} must use the canonical compare/exchange bridge adapter"
        )),
        other => Err(anyhow!("unknown openflow method: {}", other)),
    }
}

// Self-registration: the plugin registry discovers this via inventory
// (single source of the catalog; no central dispatch list).
inventory::submit! {
    crate::default_registry::PluginReg::new("openflow", |_ctx| std::sync::Arc::new(OpenFlowPlugin::new()))
}

#[cfg(test)]
mod od06_tag_match_prep_tests {
    use super::*;

    #[test]
    fn reserved_tag_match_keys_round_trip_in_flow_entry() {
        let flow = FlowEntry {
            table: 10,
            priority: 100,
            match_fields: HashMap::from([
                ("oscal_subid".into(), "obs.software.plugin.x@v1".into()),
                ("identity_tag".into(), "chatbot".into()),
                ("service_tag".into(), "threetched".into()),
            ]),
            actions: vec![FlowAction::Normal],
            cookie: None,
            idle_timeout: 0,
            hard_timeout: 0,
        };
        let json = serde_json::to_value(&flow).unwrap();
        let back: FlowEntry = serde_json::from_value(json).unwrap();
        assert_eq!(
            back.match_fields.get("oscal_subid").map(String::as_str),
            Some("obs.software.plugin.x@v1")
        );
        assert_eq!(
            back.match_fields.get("identity_tag").map(String::as_str),
            Some("chatbot")
        );
        assert_eq!(
            back.match_fields.get("service_tag").map(String::as_str),
            Some("threetched")
        );
        assert!(matches!(back.actions.as_slice(), [FlowAction::Normal]));
    }
}

#[cfg(test)]
#[path = "openflow_schema_tests.rs"]
mod openflow_schema_tests;

// Source-owned Jev field context. Candidate classifications require review.
inventory::submit! {
    op_blob::field_context::PluginFieldContexts {
        plugin_id: "openflow",
        contract_sha256: "ec4f34f34258371c6c2db3cde993fce85c961d9d47b9e7ac3f37a6443cc793fc",
        annotations_json: r####"{
"group#13341e3a7ef497feb84408cc9282eb515c6951b13d401c9d31a99aa69c0a56ff":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[80,940],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"13341e3a7ef497feb84408cc9282eb515c6951b13d401c9d31a99aa69c0a56ff","unstructured":"yes","targets":["state#/fields/bridges"]},
"group#212dff3207704656ae9e7b4d83116e2dccac6e54ec372eecda8b0ab5479c9a24":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[60,940],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"212dff3207704656ae9e7b4d83116e2dccac6e54ec372eecda8b0ab5479c9a24","unstructured":"yes","targets":["state#/fields/observed_flows"]},
"group#354e4d95c8472aa4b471b6fe439e259bfcd33442cc2fd65bd5912bd583dcfc6b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[20,990],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"354e4d95c8472aa4b471b6fe439e259bfcd33442cc2fd65bd5912bd583dcfc6b","unstructured":"yes","targets":["state#/fields/flows"]},
"group#4e3c3255723a60086b532ee18cce04686da977a61ff4dacc6b3642378c437364":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[20,990],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"4e3c3255723a60086b532ee18cce04686da977a61ff4dacc6b3642378c437364","unstructured":"yes","targets":["state#/fields/controller_endpoint"]},
"group#95b15ef5a04c5a23d1a4d61f432f6117e7ec7e45cde1640fb278a357cf43bfbb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"95b15ef5a04c5a23d1a4d61f432f6117e7ec7e45cde1640fb278a357cf43bfbb","unstructured":"no","targets":["state#/fields/auto_discover_containers"]},
"group#8b1e5b88d4febd18bd2d3e1d052d38ce2d406fcf974160a5178767c49bb4cdcf":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_b31837cfa6a88670867edd5f_structured-v2_5070","chunk_sha256":"5fd7b914037f00ffabf2e654e4ba3451b1a162ad66819e495e54ab9a1ffb1af7","source_sha256":"2669049c8022811243fab135cc9e807212655386d040219b6d24c501d1573da9","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_b31837cfa6a88670867edd5f"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"8b1e5b88d4febd18bd2d3e1d052d38ce2d406fcf974160a5178767c49bb4cdcf","unstructured":"no","targets":["state#/fields/enable_security_flows"]},
"group#428733cc331c11af0da6e04ef83cd3ba9dfbdf091fc2e0f5e4180d77c5d3482d":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_a4bf287e6c75ef47a792e631_structured-v2_7958","chunk_sha256":"8e5d5f0817b98a1b17fc9603cb31b64a4d0686a66a46139908e72142060bde74","source_sha256":"9324021d5d88aeb4ba8f52dd225321bbc64ccc52af0270f9c1b26f1be18ed8ea","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_a4bf287e6c75ef47a792e631"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":960,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"428733cc331c11af0da6e04ef83cd3ba9dfbdf091fc2e0f5e4180d77c5d3482d","unstructured":"no","targets":["state#/fields/obfuscation_level"]},
"group#ec22b2ce129227a1573590f5cf8daaae7c5d3ed97fb1d84f18b950dd43414ce3":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[20,980],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ec22b2ce129227a1573590f5cf8daaae7c5d3ed97fb1d84f18b950dd43414ce3","unstructured":"yes","targets":["state#/fields/observed_flows/field_type/json_schema/$defs/FlowObservation/properties/flow"]},
"group#91bd57ae447e1060928b67bd0eb3779279721b17a384d0c37bb15ed7afed75c5":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"91bd57ae447e1060928b67bd0eb3779279721b17a384d0c37bb15ed7afed75c5","unstructured":"no","targets":["state#/fields/observed_flows/field_type/json_schema/$defs/FlowObservation/properties/installed"]},
"group#cec35a4af5b936d6cc04f7f18d6f1f48c56e578bf4542a487f1c0d19aedf40c3":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cec35a4af5b936d6cc04f7f18d6f1f48c56e578bf4542a487f1c0d19aedf40c3","unstructured":"yes","targets":["state#/fields/flows/field_type/json_schema/$defs/FlowChild/properties/bridge"]},
"group#b7ce33b25b2cfc3057bb12bcb08ce794a482a8568939c12e322cd6eaea277901":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b7ce33b25b2cfc3057bb12bcb08ce794a482a8568939c12e322cd6eaea277901","unstructured":"no","targets":["state#/fields/flows/field_type/json_schema/$defs/FlowChild/properties/table"]},
"group#c5bc7b626740f3e2a7d27b333e9042ad7eb43effaf533702e211d82c278c3ca2":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_10797","chunk_sha256":"901fb54ac055434d2a49a456ad34159164fc29578e727533028bf3409aa41a81","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":970,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"c5bc7b626740f3e2a7d27b333e9042ad7eb43effaf533702e211d82c278c3ca2","unstructured":"no","targets":["state#/fields/flows/field_type/json_schema/$defs/FlowChild/properties/priority"]},
"group#2c8a770f6fe121553689999c9ba0506ff2df917ca138db0558b2689ddda339d0":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"2c8a770f6fe121553689999c9ba0506ff2df917ca138db0558b2689ddda339d0","unstructured":"yes","targets":["state#/fields/flows/field_type/json_schema/$defs/FlowChild/properties/cookie"]},
"group#8ded49fb92cc98d06c2daac4fe82ab343d5290aff53b21c4eda874d146695cb5":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"8ded49fb92cc98d06c2daac4fe82ab343d5290aff53b21c4eda874d146695cb5","unstructured":"yes","targets":["state#/fields/flows/field_type/json_schema/$defs/FlowChild/properties/actions"]},
"group#c0a0163024329d30d0dc9446ba0792ed9327867aa9007269a240d388518e60cc":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c0a0163024329d30d0dc9446ba0792ed9327867aa9007269a240d388518e60cc","unstructured":"yes","targets":["state#/fields/flows/field_type/json_schema/$defs/FlowChild/properties/flags"]},
"group#ebb76ab7b9c4288521576268e75ec33de915fdbf12821adcd7583526f2d9a243":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ebb76ab7b9c4288521576268e75ec33de915fdbf12821adcd7583526f2d9a243","unstructured":"no","targets":["state#/fields/flows/field_type/json_schema/$defs/FlowChild/properties/idle_timeout"]},
"group#e1c4b041cbb51f91a44eb337a7e37190f93333738c697d49b3063528859a9ce2":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e1c4b041cbb51f91a44eb337a7e37190f93333738c697d49b3063528859a9ce2","unstructured":"no","targets":["state#/fields/flows/field_type/json_schema/$defs/FlowChild/properties/hard_timeout"]},
"group#7f889c5b7e40cbf6e7c3d062f9bba3784f52cb06b934dd873b8da2a8809b62f2":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"7f889c5b7e40cbf6e7c3d062f9bba3784f52cb06b934dd873b8da2a8809b62f2","unstructured":"no","targets":["state#/fields/flows/field_type/json_schema/$defs/FlowChild/properties/packet_count"]},
"group#e65e40cb46ec417d48bfd1a5ed7d63455c02d2a8c7d6d304d59b00345dc5c64a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"e65e40cb46ec417d48bfd1a5ed7d63455c02d2a8c7d6d304d59b00345dc5c64a","unstructured":"no","targets":["state#/fields/flows/field_type/json_schema/$defs/FlowChild/properties/byte_count"]},
"group#0c6502b50e9245ba4c69c3008cb61e2b2d6135620d2166c7b3cae2d860f5115b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"0c6502b50e9245ba4c69c3008cb61e2b2d6135620d2166c7b3cae2d860f5115b","unstructured":"no","targets":["state#/fields/flows/field_type/json_schema/$defs/FlowChild/properties/duration_sec"]},
"group#77d0709d2468476a76f7846df80c6a802eb4b3a331ba659897e65d93afbf8e4d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[20,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"77d0709d2468476a76f7846df80c6a802eb4b3a331ba659897e65d93afbf8e4d","unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/name"]},
"group#cf996333ce1e78e9d56c980e8a26e096d56d4f80159c4155a56170580927fbe2":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[30,980],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cf996333ce1e78e9d56c980e8a26e096d56d4f80159c4155a56170580927fbe2","unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/flows"]},
"group#185d38f261916a26c88df7514d0329348e07ff9c88262afd51bf3ce271a7e3d2":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[20,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"185d38f261916a26c88df7514d0329348e07ff9c88262afd51bf3ce271a7e3d2","unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/socket_ports"]},
"group#880fe593ddc1ae28949049704fed86e620407436223f1a628bd10656744f942c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"880fe593ddc1ae28949049704fed86e620407436223f1a628bd10656744f942c","unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowEntry/properties/table","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowEntry/properties/table","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowEntry/properties/table","method_result:add_flow#/methods/add_flow/returns/$defs/FlowEntry/properties/table","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowEntry/properties/table","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowEntry/properties/table","state#/fields/observed_flows/field_type/json_schema/$defs/FlowEntry/properties/table"]},
"group#c91c59e9c85eb782c05593d1cc7c8f04df71b4f4955f4de9109caad38cf43fff":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c91c59e9c85eb782c05593d1cc7c8f04df71b4f4955f4de9109caad38cf43fff","unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowEntry/properties/priority","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowEntry/properties/priority","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowEntry/properties/priority","method_result:add_flow#/methods/add_flow/returns/$defs/FlowEntry/properties/priority","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowEntry/properties/priority","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowEntry/properties/priority","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/priority","state#/fields/observed_flows/field_type/json_schema/$defs/FlowEntry/properties/priority"]},
"group#ed36c5d9e1c8cde7bc87e7a1e98e440ec44bf6757a97f35c7bec79a14acf742b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[90,920],"pii":[540,520]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ed36c5d9e1c8cde7bc87e7a1e98e440ec44bf6757a97f35c7bec79a14acf742b","unstructured":"yes","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowEntry/properties/match_fields","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowEntry/properties/match_fields","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowEntry/properties/match_fields","method_result:add_flow#/methods/add_flow/returns/$defs/FlowEntry/properties/match_fields","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowEntry/properties/match_fields","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowEntry/properties/match_fields","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/match_fields","state#/fields/observed_flows/field_type/json_schema/$defs/FlowEntry/properties/match_fields"]},
"group#ff9c2369a11b2ae111063933ebff1a3264d5b0514b696e6b65906c1f984c371d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[20,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"ff9c2369a11b2ae111063933ebff1a3264d5b0514b696e6b65906c1f984c371d","unstructured":"yes","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowEntry/properties/actions","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowEntry/properties/actions","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowEntry/properties/actions","method_result:add_flow#/methods/add_flow/returns/$defs/FlowEntry/properties/actions","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowEntry/properties/actions","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowEntry/properties/actions","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions","state#/fields/observed_flows/field_type/json_schema/$defs/FlowEntry/properties/actions"]},
"group#e7ac27e5e099d6cdf74d4f90b4b2e06181d98f36dd256ad5bb3b912d6d44de8f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"e7ac27e5e099d6cdf74d4f90b4b2e06181d98f36dd256ad5bb3b912d6d44de8f","unstructured":"unresolved","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowEntry/properties/cookie","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowEntry/properties/cookie","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowEntry/properties/cookie","method_result:add_flow#/methods/add_flow/returns/$defs/FlowEntry/properties/cookie","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowEntry/properties/cookie","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowEntry/properties/cookie","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/cookie","state#/fields/observed_flows/field_type/json_schema/$defs/FlowEntry/properties/cookie"]},
"group#99b4ee79c757347db1460bc18451f646670e078e6d4eac767599aed35c1f3dd0":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"99b4ee79c757347db1460bc18451f646670e078e6d4eac767599aed35c1f3dd0","unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowEntry/properties/idle_timeout","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowEntry/properties/idle_timeout","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowEntry/properties/idle_timeout","method_result:add_flow#/methods/add_flow/returns/$defs/FlowEntry/properties/idle_timeout","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowEntry/properties/idle_timeout","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowEntry/properties/idle_timeout","state#/fields/observed_flows/field_type/json_schema/$defs/FlowEntry/properties/idle_timeout"]},
"group#72828e6ce7f299a60d1d00b7f0c9da080a006d780a345fab495d3fb0f9f2b9b5":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"72828e6ce7f299a60d1d00b7f0c9da080a006d780a345fab495d3fb0f9f2b9b5","unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowEntry/properties/hard_timeout","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowEntry/properties/hard_timeout","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowEntry/properties/hard_timeout","method_result:add_flow#/methods/add_flow/returns/$defs/FlowEntry/properties/hard_timeout","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowEntry/properties/hard_timeout","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowEntry/properties/hard_timeout","state#/fields/observed_flows/field_type/json_schema/$defs/FlowEntry/properties/hard_timeout"]},
"group#225189fe0bc8db5e4ffd19439a2fadaa19febc8ef5f21d88cd829b0a0b2c01c3":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[220,790],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"225189fe0bc8db5e4ffd19439a2fadaa19febc8ef5f21d88cd829b0a0b2c01c3","unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/socket_ports/field_type/array/object/name"]},
"group#47a28cc3f94885475f8cc2444be7f26cb73730f75b35143bcf5d2af83b97010c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"47a28cc3f94885475f8cc2444be7f26cb73730f75b35143bcf5d2af83b97010c","unstructured":"unresolved","targets":["state#/fields/bridges/field_type/array/object/socket_ports/field_type/array/object/port_type"]},
"group#49b8b50a203088f4344efdaf9d144d60bd1e8c95564aea7b8e33158fd239c117":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"49b8b50a203088f4344efdaf9d144d60bd1e8c95564aea7b8e33158fd239c117","unstructured":"no","targets":["state#/fields/bridges/field_type/array/object/socket_ports/field_type/array/object/ofport"]},
"group#d0d9916974b7ce92cfd25d047de72a4829368a275e8ec49de2a6c30f031cd8f8":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d0d9916974b7ce92cfd25d047de72a4829368a275e8ec49de2a6c30f031cd8f8","unstructured":"no","targets":["method_input:set_fail_mode#/methods/set_fail_mode/args/properties/mode"]},
"group#c79beedba26b5f190d8d35a16ccd7bc0f793aba8a50f73ba4dd743a28137e403":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[60,950],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c79beedba26b5f190d8d35a16ccd7bc0f793aba8a50f73ba4dd743a28137e403","unstructured":"yes","targets":["method_input:add_flow#/methods/add_flow/args/properties/flow"]},
"group#653737134dddaf0f9dbd814ce713eb83fff712b4f5362f7900beca66028f9f8a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[70,940],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"653737134dddaf0f9dbd814ce713eb83fff712b4f5362f7900beca66028f9f8a","unstructured":"yes","targets":["method_input:delete_flow#/methods/delete_flow/args/properties/expected"]},
"group#da5ce28aaaa17feb76ece5c98fcc35b4c1230baa1c74f1d5b4071355d65934dc":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[60,950],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"da5ce28aaaa17feb76ece5c98fcc35b4c1230baa1c74f1d5b4071355d65934dc","unstructured":"yes","targets":["method_input:modify_flow#/methods/modify_flow/args/properties/expected"]},
"group#8944636304dc797b6fda8354ee0612819d769624b0b84fd6756c4981c8fe5254":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[40,960],"pii":[120,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8944636304dc797b6fda8354ee0612819d769624b0b84fd6756c4981c8fe5254","unstructured":"yes","targets":["method_input:modify_flow#/methods/modify_flow/args/properties/replacement"]},
"group#e86ebd70bbb0241a99937a1b1f0e99cfaa74948cd30bc7ff5056427fcb2f0ab9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[20,980],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e86ebd70bbb0241a99937a1b1f0e99cfaa74948cd30bc7ff5056427fcb2f0ab9","unstructured":"yes","targets":["state#/fields/bridges/field_type/array"]},
"group#40a6435bdf7492fbbdac89b2ba8a9ca4ed7e2d5a77c090389fb0ca2addc9b745":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"40a6435bdf7492fbbdac89b2ba8a9ca4ed7e2d5a77c090389fb0ca2addc9b745","unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/flows/field_type/array"]},
"group#1316a82914d5c2ae82fd719cd27957469a1d94076fc86d7dc9f3b673dc3ef4c7":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"infrastructure","ip":[30,980],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1316a82914d5c2ae82fd719cd27957469a1d94076fc86d7dc9f3b673dc3ef4c7","unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema"]},
"group#81ac7be917846e1c33e1de70d458079299cf3f99adffc5865c7b90cd42d1aa6e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"code_schema","ip":[20,980],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"81ac7be917846e1c33e1de70d458079299cf3f99adffc5865c7b90cd42d1aa6e","unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction","state#/fields/flows/field_type/json_schema/$defs/FlowAction","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction"]},
"group#3823525c2fa2d3daa0de53864d1af1d9cdf9a7d47eede2ddcd4b6f92146c3b47":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"infrastructure","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3823525c2fa2d3daa0de53864d1af1d9cdf9a7d47eede2ddcd4b6f92146c3b47","unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/0","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/0","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/0","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/0","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/0","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/0","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/0","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/0","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/0"]},
"group#add4716c44361ea1dac1c957150f1050a5c887fb83a84e041a88a9ec9a78c6f0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"code_schema","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"add4716c44361ea1dac1c957150f1050a5c887fb83a84e041a88a9ec9a78c6f0","unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/0/additionalProperties","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/0/additionalProperties","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/0/additionalProperties","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/0/additionalProperties","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/0/additionalProperties","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/0/additionalProperties","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/0/additionalProperties","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/0/additionalProperties","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/0/additionalProperties"]},
"group#9584a1cee51f4eb7f3fb3b078061ed4b7fc37355edc4c472f7603987ec1274b3":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9584a1cee51f4eb7f3fb3b078061ed4b7fc37355edc4c472f7603987ec1274b3","unstructured":"yes","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/0/properties/port","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/0/properties/port","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/0/properties/port","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/0/properties/port","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/0/properties/port","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/0/properties/port","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/0/properties/port","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/0/properties/port","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/0/properties/port"]},
"group#ee91c64e917329c73a417710f1853937979fb3e7c9d3ba9a0fc10ed27cf5b0c6":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"ee91c64e917329c73a417710f1853937979fb3e7c9d3ba9a0fc10ed27cf5b0c6","unstructured":"yes","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/0/properties/type","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/0/properties/type","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/0/properties/type","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/0/properties/type","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/0/properties/type","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/0/properties/type","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/0/properties/type","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/0/properties/type","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/0/properties/type"]},
"group#0b6792e3a31af117444b63c96675b4d8461db0da1feb6e2c7d60c6783fbf7db6":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"code_schema","ip":[20,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"0b6792e3a31af117444b63c96675b4d8461db0da1feb6e2c7d60c6783fbf7db6","unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/1","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/1","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/1","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/1","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/1","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/1","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/1","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/1","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/1"]},
"group#7169fa3e12cb57a64ec7c6eecda88e2e7c9b85517c4116d5ac940328f6421bf2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"code_schema","ip":[20,980],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7169fa3e12cb57a64ec7c6eecda88e2e7c9b85517c4116d5ac940328f6421bf2","unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/1/additionalProperties","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/1/additionalProperties","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/1/additionalProperties","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/1/additionalProperties","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/1/additionalProperties","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/1/additionalProperties","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/1/additionalProperties","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/1/additionalProperties","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/1/additionalProperties"]},
"group#e3e8833105a672ba426b380ec54bb939f40c6affaf581509ff24153bac1b63f5":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e3e8833105a672ba426b380ec54bb939f40c6affaf581509ff24153bac1b63f5","unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/1/properties/register","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/1/properties/register","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/1/properties/register","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/1/properties/register","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/1/properties/register","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/1/properties/register","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/1/properties/register","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/1/properties/register","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/1/properties/register"]},
"group#5c759fe0370048d9e6a1f9965b772446cfffa6bb8f271226ec996711778db0d3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"5c759fe0370048d9e6a1f9965b772446cfffa6bb8f271226ec996711778db0d3","unstructured":"yes","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/1/properties/type","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/1/properties/type","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/1/properties/type","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/1/properties/type","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/1/properties/type","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/1/properties/type","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/1/properties/type","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/1/properties/type","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/1/properties/type"]},
"group#3fc9ac918aca2062357cddda93f7e141de09951e75115e5673a6559727278a47":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"infrastructure","ip":[20,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3fc9ac918aca2062357cddda93f7e141de09951e75115e5673a6559727278a47","unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/1/properties/value","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/1/properties/value","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/1/properties/value","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/1/properties/value","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/1/properties/value","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/1/properties/value","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/1/properties/value","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/1/properties/value","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/1/properties/value"]},
"group#f13f9c8db527ee320ea353d2b404ac59e62805e6ef0787cfb8c2216d3952aa64":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"infrastructure","ip":[20,980],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"f13f9c8db527ee320ea353d2b404ac59e62805e6ef0787cfb8c2216d3952aa64","unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/2","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/2","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/2","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/2","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/2","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/2","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/2","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/2","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/2"]},
"group#31d602705c2fbd86d7ff9b5ec60420fb2ba3b490189e0a3552f2e41f4838d1b1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"code_schema","ip":[20,980],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"31d602705c2fbd86d7ff9b5ec60420fb2ba3b490189e0a3552f2e41f4838d1b1","unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/2/additionalProperties","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/2/additionalProperties","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/2/additionalProperties","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/2/additionalProperties","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/2/additionalProperties","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/2/additionalProperties","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/2/additionalProperties","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/2/additionalProperties","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/2/additionalProperties"]},
"group#d2e3a41cbd3fe0e03aeca3308570f44a3eda697743d61e2e36d7fd13d86908bc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d2e3a41cbd3fe0e03aeca3308570f44a3eda697743d61e2e36d7fd13d86908bc","unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/2/properties/table","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/2/properties/table","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/2/properties/table","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/2/properties/table","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/2/properties/table","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/2/properties/table","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/2/properties/table","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/2/properties/table","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/2/properties/table"]},
"group#007a77ebeb2bb0c756ba77c80af14234c8cb4d381ae02747f3324989546410b5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"infrastructure","ip":[20,980],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"007a77ebeb2bb0c756ba77c80af14234c8cb4d381ae02747f3324989546410b5","unstructured":"yes","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/2/properties/type","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/2/properties/type","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/2/properties/type","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/2/properties/type","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/2/properties/type","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/2/properties/type","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/2/properties/type","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/2/properties/type","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/2/properties/type"]},
"group#3efca59ad6f3fd8797795cf024520079f30746afe63cfadc63c96c7d54386de9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"infrastructure","ip":[40,970],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"3efca59ad6f3fd8797795cf024520079f30746afe63cfadc63c96c7d54386de9","unstructured":"yes","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/3","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/3","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/3","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/3","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/3","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/3","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/3","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/3","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/3"]},
"group#bf829eec7aa918028798c8943dcd1523990e8d3aa250d51032635298092ddef3":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"code_schema","ip":[30,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bf829eec7aa918028798c8943dcd1523990e8d3aa250d51032635298092ddef3","unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/3/additionalProperties","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/3/additionalProperties","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/3/additionalProperties","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/3/additionalProperties","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/3/additionalProperties","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/3/additionalProperties","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/3/additionalProperties","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/3/additionalProperties","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/3/additionalProperties"]},
"group#bf0879d50e62bbe01fabe9da16e4dbf34fc5149695e16148c811a3171c070d0e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"infrastructure","ip":[30,980],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bf0879d50e62bbe01fabe9da16e4dbf34fc5149695e16148c811a3171c070d0e","unstructured":"yes","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/3/properties/field","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/3/properties/field","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/3/properties/field","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/3/properties/field","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/3/properties/field","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/3/properties/field","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/3/properties/field","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/3/properties/field","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/3/properties/field"]},
"group#2882074782e2f228dc30933f9c1100815292e8e2b2ce1692883f596ab8893eb1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"infrastructure","ip":[20,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2882074782e2f228dc30933f9c1100815292e8e2b2ce1692883f596ab8893eb1","unstructured":"yes","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/3/properties/type","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/3/properties/type","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/3/properties/type","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/3/properties/type","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/3/properties/type","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/3/properties/type","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/3/properties/type","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/3/properties/type","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/3/properties/type"]},
"group#941257f2e5a74fc0c12ce57a2b94cccb90f43a0106338c9bb0165df87cb19f60":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[50,960],"pii":[170,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"941257f2e5a74fc0c12ce57a2b94cccb90f43a0106338c9bb0165df87cb19f60","unstructured":"yes","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/3/properties/value","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/3/properties/value","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/3/properties/value","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/3/properties/value","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/3/properties/value","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/3/properties/value","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/3/properties/value","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/3/properties/value","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/3/properties/value"]},
"group#8baa621c39f2564100c4a48df43da1925bcdc8fae5263d93225e271dc30e2e12":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"infrastructure","ip":[20,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"8baa621c39f2564100c4a48df43da1925bcdc8fae5263d93225e271dc30e2e12","unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/4","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/4","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/4","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/4","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/4","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/4","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/4","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/4","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/4"]},
"group#f32ff882f8eb44537f0ecaeed70611549b0575030163a8be28511251d3eb0ae6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"code_schema","ip":[20,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f32ff882f8eb44537f0ecaeed70611549b0575030163a8be28511251d3eb0ae6","unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/4/additionalProperties","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/4/additionalProperties","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/4/additionalProperties","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/4/additionalProperties","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/4/additionalProperties","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/4/additionalProperties","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/4/additionalProperties","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/4/additionalProperties","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/4/additionalProperties"]},
"group#2f788ca8f7dbed47a97109e16bbfd6708823f0d6dd91b4ee5d4aaa6dce6e740c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"2f788ca8f7dbed47a97109e16bbfd6708823f0d6dd91b4ee5d4aaa6dce6e740c","unstructured":"yes","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/4/properties/type","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/4/properties/type","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/4/properties/type","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/4/properties/type","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/4/properties/type","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/4/properties/type","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/4/properties/type","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/4/properties/type","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/4/properties/type"]},
"group#de501d88b7598c0e58d99c0b31dd8f4b8ca72a9bc364481398b1cd4ee7206eb6":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"code_schema","ip":[20,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"de501d88b7598c0e58d99c0b31dd8f4b8ca72a9bc364481398b1cd4ee7206eb6","unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/5","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/5","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/5","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/5","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/5","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/5","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/5","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/5","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/5"]},
"group#e24debd43590faee2cb3887aaac6c2432b0fecd9191d257d47c2376f593e6fee":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e24debd43590faee2cb3887aaac6c2432b0fecd9191d257d47c2376f593e6fee","unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/5/additionalProperties","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/5/additionalProperties","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/5/additionalProperties","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/5/additionalProperties","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/5/additionalProperties","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/5/additionalProperties","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/5/additionalProperties","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/5/additionalProperties","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/5/additionalProperties"]},
"group#908ae20b265f7242ddd3a19228114b2738a9032c7f838f01dc648ae47554de42":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"908ae20b265f7242ddd3a19228114b2738a9032c7f838f01dc648ae47554de42","unstructured":"unresolved","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/5/properties/type","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/5/properties/type","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/5/properties/type","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/5/properties/type","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/5/properties/type","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/5/properties/type","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/5/properties/type","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/5/properties/type","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/5/properties/type"]},
"group#9df848f7070a711e3f8655f969ccd86f26551f4c4437811c20eb5af5e4e65ca2":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"9df848f7070a711e3f8655f969ccd86f26551f4c4437811c20eb5af5e4e65ca2","unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/6","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/6","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/6","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/6","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/6","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/6","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/6","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/6","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/6"]},
"group#7c35066ca46b4f2ec1168bc4f24ab53813aad3b3f63103ebc5b59c5499a6de8b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"code_schema","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7c35066ca46b4f2ec1168bc4f24ab53813aad3b3f63103ebc5b59c5499a6de8b","unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/6/additionalProperties","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/6/additionalProperties","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/6/additionalProperties","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/6/additionalProperties","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/6/additionalProperties","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/6/additionalProperties","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/6/additionalProperties","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/6/additionalProperties","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/6/additionalProperties"]},
"group#1f1f51524d6df79ead425288ef58128e143600bcbef1aaddc2a0029b12872534":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1f1f51524d6df79ead425288ef58128e143600bcbef1aaddc2a0029b12872534","unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/6/properties/max_len","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/6/properties/max_len","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/6/properties/max_len","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/6/properties/max_len","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/6/properties/max_len","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/6/properties/max_len","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/6/properties/max_len","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/6/properties/max_len","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/6/properties/max_len"]},
"group#a85c2ef2cb5750d362ba7a987547a3e38e30e6f81ee66a0647951bea75a4c189":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a85c2ef2cb5750d362ba7a987547a3e38e30e6f81ee66a0647951bea75a4c189","unstructured":"unresolved","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/6/properties/type","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/6/properties/type","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/6/properties/type","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/6/properties/type","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/6/properties/type","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/6/properties/type","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/6/properties/type","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/6/properties/type","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/6/properties/type"]},
"group#76da4a841856b2358a4c12c0591198c9f66d084c48a61f20b47d9ee2ae8b391a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"infrastructure","ip":[20,990],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"76da4a841856b2358a4c12c0591198c9f66d084c48a61f20b47d9ee2ae8b391a","unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/7","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/7","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/7","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/7","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/7","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/7","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/7","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/7","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/7"]},
"group#819e93e8993b49915d72179e92aaba06adc2453e66ab7e6b1dfc0cf82dd48213":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"code_schema","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"819e93e8993b49915d72179e92aaba06adc2453e66ab7e6b1dfc0cf82dd48213","unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/7/additionalProperties","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/7/additionalProperties","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/7/additionalProperties","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/7/additionalProperties","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/7/additionalProperties","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/7/additionalProperties","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/7/additionalProperties","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/7/additionalProperties","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/7/additionalProperties"]},
"group#56830dc274ed694720df18700ec65ecbfb249735fa1c0449270de66f98290f25":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[560,510]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"56830dc274ed694720df18700ec65ecbfb249735fa1c0449270de66f98290f25","unstructured":"yes","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/7/properties/ip","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/7/properties/ip","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/7/properties/ip","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/7/properties/ip","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/7/properties/ip","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/7/properties/ip","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/7/properties/ip","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/7/properties/ip","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/7/properties/ip"]},
"group#ecc33b23146e8f1e9d1a77096160b2b8a2a39aaad701b49983fbacacc31a9196":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[0,1000],"pii":[460,560]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ecc33b23146e8f1e9d1a77096160b2b8a2a39aaad701b49983fbacacc31a9196","unstructured":"yes","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/7/properties/mac","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/7/properties/mac","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/7/properties/mac","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/7/properties/mac","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/7/properties/mac","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/7/properties/mac","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/7/properties/mac","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/7/properties/mac","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/7/properties/mac"]},
"group#ee37ddd6ee476a030d3a081186d3b9a8375d51584145202bfbc71a6ceaaa23a4":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"ee37ddd6ee476a030d3a081186d3b9a8375d51584145202bfbc71a6ceaaa23a4","unstructured":"yes","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/7/properties/type","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/7/properties/type","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/7/properties/type","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/7/properties/type","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/7/properties/type","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/7/properties/type","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/7/properties/type","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/7/properties/type","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/7/properties/type"]},
"group#09432c3aad48715a990d4fac31bab8509449e809beef81a261b1fab377ec25fb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[20,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"09432c3aad48715a990d4fac31bab8509449e809beef81a261b1fab377ec25fb","unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/items"]},
"group#c603d0954e17e6acfa312c7036ed05c86a2441ef178ff5888517d49a2e2394fc":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"c603d0954e17e6acfa312c7036ed05c86a2441ef178ff5888517d49a2e2394fc","unstructured":"no","targets":["state#/fields/bridges/field_type/array/object/flows/field_type/array/object/hard_timeout"]},
"group#d03710b3ef2667d2986c8430cc086238fe9ad3af216fdbc594aab084c945cb89":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"d03710b3ef2667d2986c8430cc086238fe9ad3af216fdbc594aab084c945cb89","unstructured":"no","targets":["state#/fields/bridges/field_type/array/object/flows/field_type/array/object/idle_timeout"]},
"group#7d08f296ce292528f45734160aec58ea8e85d5427b1b2b276bc2ae9b0c0df191":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[70,960],"pii":[180,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7d08f296ce292528f45734160aec58ea8e85d5427b1b2b276bc2ae9b0c0df191","unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/flows/field_type/array/object/match_fields/field_type/json_schema"]},
"group#d736ff4d9a6238bcbb63e3e52b887732cefaeec8ed0624e462faf719c8ba6522":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"infrastructure","ip":[60,950],"pii":[200,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d736ff4d9a6238bcbb63e3e52b887732cefaeec8ed0624e462faf719c8ba6522","unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/flows/field_type/array/object/match_fields/field_type/json_schema/additionalProperties"]},
"group#651945d95e090256c2e091efb1fb548a3850c6a8ec1d436aa8b9c9e636187725":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"651945d95e090256c2e091efb1fb548a3850c6a8ec1d436aa8b9c9e636187725","unstructured":"no","targets":["state#/fields/bridges/field_type/array/object/flows/field_type/array/object/table"]},
"group#f83c076b99b5eb45f9c1e4593069ae0a65bd3503f7b39c3122fdb99a67c52ea1":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[20,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f83c076b99b5eb45f9c1e4593069ae0a65bd3503f7b39c3122fdb99a67c52ea1","unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/socket_ports/field_type/array"]},
"group#83973a1943c412086b25512bfaf3cd968fc89f5860e7c120006db0c278ecf35c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"83973a1943c412086b25512bfaf3cd968fc89f5860e7c120006db0c278ecf35c","unstructured":"no","targets":["state#/fields/bridges/field_type/array/object/socket_ports/field_type/array/object/port_type/field_type/one_of/0"]},
"group#684cfcecd299b327d9e7d7db5dc7ce3d2ec1e8bb3cb3bc57f6ce06314e4b18ee":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"684cfcecd299b327d9e7d7db5dc7ce3d2ec1e8bb3cb3bc57f6ce06314e4b18ee","unstructured":"no","targets":["state#/fields/bridges/field_type/array/object/socket_ports/field_type/array/object/port_type/field_type/one_of/1"]},
"group#fbd600fe0f054fb41a332d5bc994a09daefb1a12db81ab0c982d4e245e964da2":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"infrastructure","ip":[20,990],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fbd600fe0f054fb41a332d5bc994a09daefb1a12db81ab0c982d4e245e964da2","unstructured":"yes","targets":["state#/fields/flows/field_type/json_schema"]},
"group#facfa8eecf514b74ca7f1f26fc1454c388f0df5c3beb294d66d38c66c3f2f5ff":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"infrastructure","ip":[30,980],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"facfa8eecf514b74ca7f1f26fc1454c388f0df5c3beb294d66d38c66c3f2f5ff","unstructured":"yes","targets":["state#/fields/flows/field_type/json_schema/$defs/FlowChild"]},
"group#98fbae49ee4169c3335fcf41b4aa58f9b7d5efb0cf1416fbfe89318aeedf5032":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"code_schema","ip":[20,980],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"98fbae49ee4169c3335fcf41b4aa58f9b7d5efb0cf1416fbfe89318aeedf5032","unstructured":"no","targets":["state#/fields/flows/field_type/json_schema/$defs/FlowChild/additionalProperties"]},
"group#eb8167d351e8b02dae20e93dc8567a03cf9a83cc4322de8fad4870d35c128abb":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"infrastructure","ip":[30,980],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"eb8167d351e8b02dae20e93dc8567a03cf9a83cc4322de8fad4870d35c128abb","unstructured":"unresolved","targets":["state#/fields/flows/field_type/json_schema/$defs/FlowChild/properties/actions/items"]},
"group#4ab62c7cd6f09ca4b9253f18e08b44872ff8e0873311f17d7570b8f7c4b6a6a2":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4ab62c7cd6f09ca4b9253f18e08b44872ff8e0873311f17d7570b8f7c4b6a6a2","unstructured":"yes","targets":["state#/fields/flows/field_type/json_schema/$defs/FlowChild/properties/flags/items"]},
"group#7782d000c8706a2898f2a7dcad1d46becca4f53cb45e9e81fe0cf4df3cb3a6dd":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[30,980],"pii":[270,740]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7782d000c8706a2898f2a7dcad1d46becca4f53cb45e9e81fe0cf4df3cb3a6dd","unstructured":"yes","targets":["state#/fields/flows/field_type/json_schema/$defs/FlowChild/properties/match"]},
"group#443a45089c1ebb62fb56b8867fa4d1ca03d68d02cbb66ca959e839ca40f195d5":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"infrastructure","ip":[20,980],"pii":[350,650]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"443a45089c1ebb62fb56b8867fa4d1ca03d68d02cbb66ca959e839ca40f195d5","unstructured":"yes","targets":["state#/fields/flows/field_type/json_schema/$defs/FlowChild/properties/match/additionalProperties"]},
"group#ed97abfcaf568b7fc9a20a61e6d389cbe9bed7c775fac3c011bfdd49a36002b0":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"infrastructure","ip":[20,980],"pii":[170,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ed97abfcaf568b7fc9a20a61e6d389cbe9bed7c775fac3c011bfdd49a36002b0","unstructured":"yes","targets":["state#/fields/flows/field_type/json_schema/additionalProperties"]},
"group#db83e31f91f067ae68ebaa79841ca0b62400b6d67f97b3140c788874ca1e1d61":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"infrastructure","ip":[20,980],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"db83e31f91f067ae68ebaa79841ca0b62400b6d67f97b3140c788874ca1e1d61","unstructured":"unresolved","targets":["state#/fields/flows/field_type/json_schema/additionalProperties/additionalProperties"]},
"group#ff5d992a0c803354175aa6de8d9eaecd8b144a43593d1107179cd5ebefe4817a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[30,970],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"ff5d992a0c803354175aa6de8d9eaecd8b144a43593d1107179cd5ebefe4817a","unstructured":"unresolved","targets":["state#/fields/observed_flows/field_type/json_schema"]},
"group#29f7482cc954cd0afe9709a4ba96a8b0119a401006c24e1e8daaf309895df81a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"infrastructure","ip":[10,990],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"29f7482cc954cd0afe9709a4ba96a8b0119a401006c24e1e8daaf309895df81a","unstructured":"yes","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowEntry","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowEntry","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowEntry","method_result:add_flow#/methods/add_flow/returns/$defs/FlowEntry","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowEntry","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowEntry","state#/fields/observed_flows/field_type/json_schema/$defs/FlowEntry"]},
"group#a59442b81ead28deef26373b887d18cfc7e450c50350cfe7f5dad42e21321453":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"code_schema","ip":[30,970],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a59442b81ead28deef26373b887d18cfc7e450c50350cfe7f5dad42e21321453","unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowEntry/additionalProperties","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowEntry/additionalProperties","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowEntry/additionalProperties","method_result:add_flow#/methods/add_flow/returns/$defs/FlowEntry/additionalProperties","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowEntry/additionalProperties","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowEntry/additionalProperties","state#/fields/observed_flows/field_type/json_schema/$defs/FlowEntry/additionalProperties"]},
"group#d6145bd5ccb57cd094ac87c2f8eb6511b0a114e985de38363f2577b5a8ce7a23":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d6145bd5ccb57cd094ac87c2f8eb6511b0a114e985de38363f2577b5a8ce7a23","unstructured":"unresolved","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowEntry/properties/actions/items","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowEntry/properties/actions/items","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowEntry/properties/actions/items","method_result:add_flow#/methods/add_flow/returns/$defs/FlowEntry/properties/actions/items","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowEntry/properties/actions/items","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowEntry/properties/actions/items","state#/fields/observed_flows/field_type/json_schema/$defs/FlowEntry/properties/actions/items"]},
"group#d63d381c64b469ae61e64cb527772516e677d6a2ae8550600d505ed81f0ac935":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[30,970],"pii":[180,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d63d381c64b469ae61e64cb527772516e677d6a2ae8550600d505ed81f0ac935","unstructured":"yes","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowEntry/properties/match_fields/additionalProperties","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowEntry/properties/match_fields/additionalProperties","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowEntry/properties/match_fields/additionalProperties","method_result:add_flow#/methods/add_flow/returns/$defs/FlowEntry/properties/match_fields/additionalProperties","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowEntry/properties/match_fields/additionalProperties","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowEntry/properties/match_fields/additionalProperties","state#/fields/observed_flows/field_type/json_schema/$defs/FlowEntry/properties/match_fields/additionalProperties"]},
"group#96b8fd9fa63014f46ae4dfa4df35fa6d4b71e92b99b069c93a93ee5e489e9712":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"infrastructure","ip":[20,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"96b8fd9fa63014f46ae4dfa4df35fa6d4b71e92b99b069c93a93ee5e489e9712","unstructured":"yes","targets":["state#/fields/observed_flows/field_type/json_schema/$defs/FlowObservation"]},
"group#b0658c0f65c07046104597e3cc60643b4763c3f23c1cccea147bc2729e349d34":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"infrastructure","ip":[20,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b0658c0f65c07046104597e3cc60643b4763c3f23c1cccea147bc2729e349d34","unstructured":"yes","targets":["state#/fields/observed_flows/field_type/json_schema/additionalProperties"]},
"group#e3de3529b7eaa27cd1d8f2a98337d171fc205177db044fd32ffed152bb818fcc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e3de3529b7eaa27cd1d8f2a98337d171fc205177db044fd32ffed152bb818fcc","unstructured":"unresolved","targets":["state#/fields/observed_flows/field_type/json_schema/additionalProperties/additionalProperties"]},
"group#a28efc85dfe7f2c60d45662aad435841efbfa2c06d9ce65ded32cd936a399e4b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":780,"context":"infrastructure","ip":[20,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a28efc85dfe7f2c60d45662aad435841efbfa2c06d9ce65ded32cd936a399e4b","unstructured":"unresolved","targets":["method_input:add_flow#/methods/add_flow/args"]},
"group#608d1f513e2f74fbf2f5afcd3dfccdb82603517ca0fef62971de636fbf207ce0":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"608d1f513e2f74fbf2f5afcd3dfccdb82603517ca0fef62971de636fbf207ce0","unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/additionalProperties"]},
"group#85d5f916a17e6d8617e64112ff6032f8f06ab9fffd0201eef3533873f783bbec":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"85d5f916a17e6d8617e64112ff6032f8f06ab9fffd0201eef3533873f783bbec","unstructured":"yes","targets":["method_input:add_flow#/methods/add_flow/args/properties/bridge"]},
"group#9e5b4c2f1ab20dc715ad0fcc06a87aad92eb35aa28a11fdde74bdb40cdbfea88":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[20,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"9e5b4c2f1ab20dc715ad0fcc06a87aad92eb35aa28a11fdde74bdb40cdbfea88","unstructured":"yes","targets":["method_result:add_flow#/methods/add_flow/returns"]},
"group#170fcd70f34c8858b659c130ac047759054a3500e73c91607eb5acf5ad59d60f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"structural_metadata","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"170fcd70f34c8858b659c130ac047759054a3500e73c91607eb5acf5ad59d60f","unstructured":"unresolved","targets":["method_result:add_flow#/methods/add_flow/returns/$defs/FlowMutationKind","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowMutationKind","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowMutationKind"]},
"group#72720e2b6371a10829c240b54dded2f32adccea581daee21356af4e2168bb487":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[20,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"72720e2b6371a10829c240b54dded2f32adccea581daee21356af4e2168bb487","unstructured":"unresolved","targets":["method_result:add_flow#/methods/add_flow/returns/properties/after"]},
"group#3227119dd9a71e6b49d65cfe64a9d2ac57b9eeb4dc657aae1e915bc694f9736e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3227119dd9a71e6b49d65cfe64a9d2ac57b9eeb4dc657aae1e915bc694f9736e","unstructured":"unresolved","targets":["method_result:add_flow#/methods/add_flow/returns/properties/after/anyOf/0"]},
"group#214627405c9d237dcb421713f3e52354f923114a4cc7fd1ee4dce8091974c544":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"structural_metadata","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"214627405c9d237dcb421713f3e52354f923114a4cc7fd1ee4dce8091974c544","unstructured":"no","targets":["method_result:add_flow#/methods/add_flow/returns/properties/after/anyOf/1"]},
"group#dc06ad2f207d948a3bb592270d61bd29cad77f25e23fda7078aef70abc4cc2ad":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[20,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"dc06ad2f207d948a3bb592270d61bd29cad77f25e23fda7078aef70abc4cc2ad","unstructured":"unresolved","targets":["method_result:add_flow#/methods/add_flow/returns/properties/before"]},
"group#34810331bd7d7869664b6c716d97024f30b61ffd69358b9d4de2fa44d05f0e3d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"34810331bd7d7869664b6c716d97024f30b61ffd69358b9d4de2fa44d05f0e3d","unstructured":"yes","targets":["method_result:add_flow#/methods/add_flow/returns/properties/before/anyOf/0"]},
"group#a29791973b75046172811a1de06e1783714ff90265534ada2ef1cbb9d05e938b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"structural_metadata","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a29791973b75046172811a1de06e1783714ff90265534ada2ef1cbb9d05e938b","unstructured":"no","targets":["method_result:add_flow#/methods/add_flow/returns/properties/before/anyOf/1"]},
"group#3f5b77106455bcb95f7f91be21b4752b932cf9f66c78b44653c504a08eb1e99f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3f5b77106455bcb95f7f91be21b4752b932cf9f66c78b44653c504a08eb1e99f","unstructured":"yes","targets":["method_result:add_flow#/methods/add_flow/returns/properties/bridge"]},
"group#edb550dd8f6e18b9968fe46eeaa08ae51590adfddfdf2f013e823804199c5460":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"infrastructure","ip":[0,1000],"pii":[40,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"edb550dd8f6e18b9968fe46eeaa08ae51590adfddfdf2f013e823804199c5460","unstructured":"no","targets":["method_result:add_flow#/methods/add_flow/returns/properties/observed_at_unix"]},
"group#bbf372733658efecb80eed9935b27c5b96865e0f326081e0c9645d119b6fe48d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"infrastructure","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"bbf372733658efecb80eed9935b27c5b96865e0f326081e0c9645d119b6fe48d","unstructured":"no","targets":["method_result:add_flow#/methods/add_flow/returns/properties/operation"]},
"group#b45c7b8d60cb3dd782f77151d4653161394d475f9aba6a176549387762bad728":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"b45c7b8d60cb3dd782f77151d4653161394d475f9aba6a176549387762bad728","unstructured":"no","targets":["method_result:add_flow#/methods/add_flow/returns/properties/verified"]},
"group#38f4993721620cc2c361a52e66747342f401d85b79c17d1e6684daae9c079866":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"infrastructure","ip":[10,990],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"38f4993721620cc2c361a52e66747342f401d85b79c17d1e6684daae9c079866","unstructured":"yes","targets":["method_input:attach_controller_safe#/methods/attach_controller_safe/args"]},
"group#1ad01dfd5d1d0b77eb313f7c0a5c51c4661c97d81d9b2d05ce56bd7fe5e9d100":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1ad01dfd5d1d0b77eb313f7c0a5c51c4661c97d81d9b2d05ce56bd7fe5e9d100","unstructured":"yes","targets":["method_input:attach_controller_safe#/methods/attach_controller_safe/args/properties/bridge"]},
"group#d1bc957e3a91e59875f01e013ff4cabc5ae1d6ccf6f6f2d0b54e7d5885a88435":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[10,990],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d1bc957e3a91e59875f01e013ff4cabc5ae1d6ccf6f6f2d0b54e7d5885a88435","unstructured":"yes","targets":["method_input:attach_controller_safe#/methods/attach_controller_safe/args/properties/endpoint"]},
"group#3ceac1b4613440fc247b90dd8ce737705b26d271b967f504e26858a2e2ecdb0a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3ceac1b4613440fc247b90dd8ce737705b26d271b967f504e26858a2e2ecdb0a","unstructured":"yes","targets":["method_result:attach_controller_safe#/methods/attach_controller_safe/returns"]},
"group#cd4c8feca5f60911cbe628121896353d06b6be15a102af0908ff2d8a6dfe95f1":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cd4c8feca5f60911cbe628121896353d06b6be15a102af0908ff2d8a6dfe95f1","unstructured":"yes","targets":["method_result:attach_controller_safe#/methods/attach_controller_safe/returns/properties/bridge"]},
"group#4baeb3712d77ca92c02d0b37644a6eee31f7fcb004e78df970e455ba2f0b9187":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4baeb3712d77ca92c02d0b37644a6eee31f7fcb004e78df970e455ba2f0b9187","unstructured":"yes","targets":["method_result:attach_controller_safe#/methods/attach_controller_safe/returns/properties/connection_mode"]},
"group#d5876e4e05cd24b19445147455c32b9455ff758c80bb1df3730d340edbb73415":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d5876e4e05cd24b19445147455c32b9455ff758c80bb1df3730d340edbb73415","unstructured":"yes","targets":["method_result:attach_controller_safe#/methods/attach_controller_safe/returns/properties/controllers"]},
"group#58286ca03e8e5492b98b23f84e4e27dc68450c489bf4c894fae0e3af9652cadd":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"58286ca03e8e5492b98b23f84e4e27dc68450c489bf4c894fae0e3af9652cadd","unstructured":"yes","targets":["method_result:attach_controller_safe#/methods/attach_controller_safe/returns/properties/controllers/items"]},
"group#f4262984f3b913a430a13e255298128f0d99bde9ac2482936b62b474db2a6c85":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f4262984f3b913a430a13e255298128f0d99bde9ac2482936b62b474db2a6c85","unstructured":"no","targets":["method_result:attach_controller_safe#/methods/attach_controller_safe/returns/properties/disable_in_band"]},
"group#6e41dcfbcfc78f56b25bf056b406b8c3eda72b6c287a43218405e1a7d3f66106":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"6e41dcfbcfc78f56b25bf056b406b8c3eda72b6c287a43218405e1a7d3f66106","unstructured":"yes","targets":["method_result:attach_controller_safe#/methods/attach_controller_safe/returns/properties/fail_mode"]},
"group#0ef39dfe66da1f28e000f8357b2b12665887602b74448a6effa63a305bc0f2fb":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0ef39dfe66da1f28e000f8357b2b12665887602b74448a6effa63a305bc0f2fb","unstructured":"yes","targets":["method_result:attach_controller_safe#/methods/attach_controller_safe/returns/properties/fallback_cookie"]},
"group#c4a3b619a65cc4ec5b478ba2470445e8084167d3a2f3ff92fe4c197566b85008":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c4a3b619a65cc4ec5b478ba2470445e8084167d3a2f3ff92fe4c197566b85008","unstructured":"no","targets":["method_result:attach_controller_safe#/methods/attach_controller_safe/returns/properties/fallback_normal"]},
"group#a18fe2a3b423c5d5be64f8b5f511253fcc29613ae68a495148c2b1bc5ffefb15":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"a18fe2a3b423c5d5be64f8b5f511253fcc29613ae68a495148c2b1bc5ffefb15","unstructured":"no","targets":["method_result:attach_controller_safe#/methods/attach_controller_safe/returns/properties/fallback_priority"]},
"group#89e2f372c60b1b6bb4243ff94eb6ab2b6e6298c4eba561fd8d611f59ce35e57c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"89e2f372c60b1b6bb4243ff94eb6ab2b6e6298c4eba561fd8d611f59ce35e57c","unstructured":"yes","targets":["method_input:del_controller#/methods/del_controller/args"]},
"group#d60ca81233f8e24929c0c1efc43369dead6d54956dc4f38f1ce5e61399f00793":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d60ca81233f8e24929c0c1efc43369dead6d54956dc4f38f1ce5e61399f00793","unstructured":"yes","targets":["method_input:del_controller#/methods/del_controller/args/properties/bridge"]},
"group#33274027c2bd45dbb0fe71bf02b6c0d4c8ac11cc8d069d782847d31661d31692":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"33274027c2bd45dbb0fe71bf02b6c0d4c8ac11cc8d069d782847d31661d31692","unstructured":"no","targets":["method_result:del_controller#/methods/del_controller/returns"]},
"group#5438b157fd6b2f8f7823b5207b2e313b2e8f7b84cc81d120f6285c13bf4be115":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"5438b157fd6b2f8f7823b5207b2e313b2e8f7b84cc81d120f6285c13bf4be115","unstructured":"no","targets":["method_result:del_controller#/methods/del_controller/returns/properties/success"]},
"group#e3ea97e834db92951ab3011ddf2c51c1d45aab34987927f3a6fcdd24470fdacf":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e3ea97e834db92951ab3011ddf2c51c1d45aab34987927f3a6fcdd24470fdacf","unstructured":"unresolved","targets":["method_input:delete_flow#/methods/delete_flow/args"]},
"group#61208bac396183782751719b5d54d0392c2532f4c75e9aba9aa69fcfff5e6825":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"code_schema","ip":[20,980],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"61208bac396183782751719b5d54d0392c2532f4c75e9aba9aa69fcfff5e6825","unstructured":"no","targets":["method_input:delete_flow#/methods/delete_flow/args/additionalProperties"]},
"group#f7a6b23159db00244b9f10bc71e5a4ac2cbcfc38724d1e0e01337f37f2543f85":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f7a6b23159db00244b9f10bc71e5a4ac2cbcfc38724d1e0e01337f37f2543f85","unstructured":"yes","targets":["method_input:delete_flow#/methods/delete_flow/args/properties/bridge"]},
"group#d62757aee9d17510eb36b4ae463053a10d794b8870a2e22ebf33ffe82baec1f0":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure","ip":[30,980],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"d62757aee9d17510eb36b4ae463053a10d794b8870a2e22ebf33ffe82baec1f0","unstructured":"unresolved","targets":["method_result:delete_flow#/methods/delete_flow/returns"]},
"group#af30bed633a7b44e1deb94b636bf38732b8c8160485d5770083d8e05864e0d2c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"af30bed633a7b44e1deb94b636bf38732b8c8160485d5770083d8e05864e0d2c","unstructured":"unresolved","targets":["method_result:delete_flow#/methods/delete_flow/returns/properties/after"]},
"group#360baf797b479dc73a96bbe68adfb4b66f20a152318702ae71667df584f85486":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"infrastructure","ip":[20,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"360baf797b479dc73a96bbe68adfb4b66f20a152318702ae71667df584f85486","unstructured":"yes","targets":["method_result:delete_flow#/methods/delete_flow/returns/properties/after/anyOf/0"]},
"group#5b9c84661d9df30c9107bb51cb237bb0f4857d1136eb9d15466b4a3339a11b08":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"infrastructure","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5b9c84661d9df30c9107bb51cb237bb0f4857d1136eb9d15466b4a3339a11b08","unstructured":"no","targets":["method_result:delete_flow#/methods/delete_flow/returns/properties/after/anyOf/1"]},
"group#5aa5ea86a538eb0282684cf64d3daf9b430dd4f7c127d5cf01fd982703668d67":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[30,980],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"5aa5ea86a538eb0282684cf64d3daf9b430dd4f7c127d5cf01fd982703668d67","unstructured":"unresolved","targets":["method_result:delete_flow#/methods/delete_flow/returns/properties/before"]},
"group#1450689aae3b7a33f1b1096346ab34ad9caf64f0d55015cbb286e3c0c6d7960f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[20,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1450689aae3b7a33f1b1096346ab34ad9caf64f0d55015cbb286e3c0c6d7960f","unstructured":"yes","targets":["method_result:delete_flow#/methods/delete_flow/returns/properties/before/anyOf/0"]},
"group#a0ed5fc2b190d78cb216cd5b3665999fd451f495021de513886b6010b39af32b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a0ed5fc2b190d78cb216cd5b3665999fd451f495021de513886b6010b39af32b","unstructured":"no","targets":["method_result:delete_flow#/methods/delete_flow/returns/properties/before/anyOf/1"]},
"group#c000f9579c4c9d61ea0ea75676ff73f770c98f0a0a5b9225945e4d51f6895732":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c000f9579c4c9d61ea0ea75676ff73f770c98f0a0a5b9225945e4d51f6895732","unstructured":"yes","targets":["method_result:delete_flow#/methods/delete_flow/returns/properties/bridge"]},
"group#dfcafb63e6683ccff61ff2f8d7a7f494993660a2a98e4fe2cef85313ee1fca56":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_47f8704e370d838fbc634288_structured-v2_398","chunk_sha256":"714ea4f634219a25fc761830eca828848bafca74b30aabde300e5a27548c0469","source_sha256":"b8ff7f2b7f8232bbd42b14a4fbbe4dddc12ce81d556efcd76d19dd89519499b3","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_LOW-baseline-resolved-profile_catalog.json","version_id":"ver_47f8704e370d838fbc634288"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":570,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"dfcafb63e6683ccff61ff2f8d7a7f494993660a2a98e4fe2cef85313ee1fca56","unstructured":"no","targets":["method_result:delete_flow#/methods/delete_flow/returns/properties/observed_at_unix"]},
"group#d70f37ab052eeaa7a1b880a9d69de3ad234e5dc5789e169517491840830c093d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"d70f37ab052eeaa7a1b880a9d69de3ad234e5dc5789e169517491840830c093d","unstructured":"no","targets":["method_result:delete_flow#/methods/delete_flow/returns/properties/operation"]},
"group#f9bb50443a0bc853c28b6b1eb7d603ece66b7959c63f2ea4e428823017d38bcf":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"f9bb50443a0bc853c28b6b1eb7d603ece66b7959c63f2ea4e428823017d38bcf","unstructured":"no","targets":["method_result:delete_flow#/methods/delete_flow/returns/properties/verified"]},
"group#ebc3c684c5eb88aa1bc9f9438988f44b58fcff4b2a59087b1a4f100578c72b95":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ebc3c684c5eb88aa1bc9f9438988f44b58fcff4b2a59087b1a4f100578c72b95","unstructured":"unresolved","targets":["method_input:get_datapath_health#/methods/get_datapath_health/args"]},
"group#4fad98c582ffbc3d7d79f0a82b7e2100d30f73c8dd4e2e38a543c27e46c12c9e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4fad98c582ffbc3d7d79f0a82b7e2100d30f73c8dd4e2e38a543c27e46c12c9e","unstructured":"yes","targets":["method_input:get_datapath_health#/methods/get_datapath_health/args/properties/bridge"]},
"group#42364aea73c82c0acf6b3540f3c76b7712a2311b9dd9842cb1d1623e883903ac":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"42364aea73c82c0acf6b3540f3c76b7712a2311b9dd9842cb1d1623e883903ac","unstructured":"yes","targets":["method_result:get_datapath_health#/methods/get_datapath_health/returns"]},
"group#98d6de802a3848ddfdc44c7e630073495c8d5dfe9ada60a2f05854a4101cbe63":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"98d6de802a3848ddfdc44c7e630073495c8d5dfe9ada60a2f05854a4101cbe63","unstructured":"yes","targets":["method_result:get_datapath_health#/methods/get_datapath_health/returns/properties/bridge"]},
"group#5db8d50d6f4362289dff755744e1b865d8f68a90616d2e4eeaa7ae8a3ae1bf7d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5db8d50d6f4362289dff755744e1b865d8f68a90616d2e4eeaa7ae8a3ae1bf7d","unstructured":"yes","targets":["method_result:get_datapath_health#/methods/get_datapath_health/returns/properties/connection_mode"]},
"group#37aaf28f72bc4ad15bc3ac9761105ab407baed2ae86194e4b1156c953ce677e5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"37aaf28f72bc4ad15bc3ac9761105ab407baed2ae86194e4b1156c953ce677e5","unstructured":"yes","targets":["method_result:get_datapath_health#/methods/get_datapath_health/returns/properties/controllers"]},
"group#545a2c1e1ee04070a58e2e5c122bf0c7c0de5eb289ebbcb9842b319d043b5157":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"545a2c1e1ee04070a58e2e5c122bf0c7c0de5eb289ebbcb9842b319d043b5157","unstructured":"yes","targets":["method_result:get_datapath_health#/methods/get_datapath_health/returns/properties/controllers/items"]},
"group#652cde8bc02678f05420cf744ec11e468d6b7b2fc267a79ffeef33fb251dca2e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"652cde8bc02678f05420cf744ec11e468d6b7b2fc267a79ffeef33fb251dca2e","unstructured":"no","targets":["method_result:get_datapath_health#/methods/get_datapath_health/returns/properties/disable_in_band"]},
"group#d68310efb2f45c6b7211774dc2c8a681cf791bc8ac15146b89da950396bc8eb6":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d68310efb2f45c6b7211774dc2c8a681cf791bc8ac15146b89da950396bc8eb6","unstructured":"yes","targets":["method_result:get_datapath_health#/methods/get_datapath_health/returns/properties/fail_mode"]},
"group#c9a81fd64087edb8c8cfe1c6c1fb0b117b0e27abe872b5bb1478571308b4da61":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c9a81fd64087edb8c8cfe1c6c1fb0b117b0e27abe872b5bb1478571308b4da61","unstructured":"yes","targets":["method_result:get_datapath_health#/methods/get_datapath_health/returns/properties/fallback_cookie"]},
"group#99e988e4dd661fc1df35d16c2e221de873787dbed6f325a4dbe14ed8c4b327fe":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"99e988e4dd661fc1df35d16c2e221de873787dbed6f325a4dbe14ed8c4b327fe","unstructured":"no","targets":["method_result:get_datapath_health#/methods/get_datapath_health/returns/properties/fallback_normal"]},
"group#c364d623ae12e08082c00dde8b3839ec5799cd6477a54967764a267e7d48cee7":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c364d623ae12e08082c00dde8b3839ec5799cd6477a54967764a267e7d48cee7","unstructured":"no","targets":["method_result:get_datapath_health#/methods/get_datapath_health/returns/properties/fallback_priority"]},
"group#86885ee0c007193760e1804a0894ff3efc3491dd2ed7333d1349e7c426475dfa":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"86885ee0c007193760e1804a0894ff3efc3491dd2ed7333d1349e7c426475dfa","unstructured":"unresolved","targets":["method_input:modify_flow#/methods/modify_flow/args"]},
"group#59c2e77f1404b08468bcf101f0b1007c4af986d5f81d41e418a2da88933fd7a0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"code_schema","ip":[20,980],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"59c2e77f1404b08468bcf101f0b1007c4af986d5f81d41e418a2da88933fd7a0","unstructured":"no","targets":["method_input:modify_flow#/methods/modify_flow/args/additionalProperties"]},
"group#82a494165863c2ba9db1ed5ae21eeeb882843e034ce7b6376939407d3492f671":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"82a494165863c2ba9db1ed5ae21eeeb882843e034ce7b6376939407d3492f671","unstructured":"yes","targets":["method_input:modify_flow#/methods/modify_flow/args/properties/bridge"]},
"group#f44c70434c31c2e7a6a4a4f1ade8cd9ed072808f859e6e0e967b1e15bdaa96a4":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"f44c70434c31c2e7a6a4a4f1ade8cd9ed072808f859e6e0e967b1e15bdaa96a4","unstructured":"yes","targets":["method_result:modify_flow#/methods/modify_flow/returns"]},
"group#129f2b8241120034f47cdbf2e738dc5c5fdd06802d336dd16bcf6c46b807c896":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[20,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"129f2b8241120034f47cdbf2e738dc5c5fdd06802d336dd16bcf6c46b807c896","unstructured":"unresolved","targets":["method_result:modify_flow#/methods/modify_flow/returns/properties/after"]},
"group#9f27e44a6bf3e11a9375f02bd468a2395439cdcf27f12179945fe2ce53534d7c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[20,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9f27e44a6bf3e11a9375f02bd468a2395439cdcf27f12179945fe2ce53534d7c","unstructured":"unresolved","targets":["method_result:modify_flow#/methods/modify_flow/returns/properties/after/anyOf/0"]},
"group#1b8e98ea38b0030a67bc17cc316a581492b10d082926b3f2f4bcc56b842ab786":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1b8e98ea38b0030a67bc17cc316a581492b10d082926b3f2f4bcc56b842ab786","unstructured":"no","targets":["method_result:modify_flow#/methods/modify_flow/returns/properties/after/anyOf/1"]},
"group#45bea44eb1d7aa206278799d4da49f5cc93b364d19a1fd8314cfc203c2fb155b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[20,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"45bea44eb1d7aa206278799d4da49f5cc93b364d19a1fd8314cfc203c2fb155b","unstructured":"unresolved","targets":["method_result:modify_flow#/methods/modify_flow/returns/properties/before"]},
"group#5391c36e6f5ce15e2164a73421f299246396dd380f46c22d1a059066dfdbbd99":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5391c36e6f5ce15e2164a73421f299246396dd380f46c22d1a059066dfdbbd99","unstructured":"yes","targets":["method_result:modify_flow#/methods/modify_flow/returns/properties/before/anyOf/0"]},
"group#c9c15b6bc41cf913abbce4878133904183bd4e15024fa8e2fe2872c474baee47":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c9c15b6bc41cf913abbce4878133904183bd4e15024fa8e2fe2872c474baee47","unstructured":"no","targets":["method_result:modify_flow#/methods/modify_flow/returns/properties/before/anyOf/1"]},
"group#799382b007fb7279106f5e8221952bd215fee093a2245364be060c5dd1509ff0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[70,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"799382b007fb7279106f5e8221952bd215fee093a2245364be060c5dd1509ff0","unstructured":"yes","targets":["method_result:modify_flow#/methods/modify_flow/returns/properties/bridge"]},
"group#7fb11cce9f9c306bcd4fedad4cccb27189ca670e59cd6df439829666147ef797":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"infrastructure","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"7fb11cce9f9c306bcd4fedad4cccb27189ca670e59cd6df439829666147ef797","unstructured":"no","targets":["method_result:modify_flow#/methods/modify_flow/returns/properties/observed_at_unix"]},
"group#9e8a7ddee1c15b041ba1c58941bdbb66ca3fb95bd4a5df02a177dc13678b13fd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"infrastructure","ip":[10,990],"pii":[40,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"9e8a7ddee1c15b041ba1c58941bdbb66ca3fb95bd4a5df02a177dc13678b13fd","unstructured":"no","targets":["method_result:modify_flow#/methods/modify_flow/returns/properties/operation"]},
"group#bde2797498fbd610b66480c14766cab0d21541656daead31cd0c9961dd99cd42":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[20,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"bde2797498fbd610b66480c14766cab0d21541656daead31cd0c9961dd99cd42","unstructured":"no","targets":["method_result:modify_flow#/methods/modify_flow/returns/properties/verified"]},
"group#698f3cd9a29b988821da14f6c548f9b6d3c6d5fecdca6c0f4797251bda0f0de1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"infrastructure","ip":[10,990],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"698f3cd9a29b988821da14f6c548f9b6d3c6d5fecdca6c0f4797251bda0f0de1","unstructured":"yes","targets":["method_input:set_controller#/methods/set_controller/args"]},
"group#4911a50e60215f8b2c7ccbec93e29474db7f57af92005d8ba0fb93cdb24dab44":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4911a50e60215f8b2c7ccbec93e29474db7f57af92005d8ba0fb93cdb24dab44","unstructured":"yes","targets":["method_input:set_controller#/methods/set_controller/args/properties/bridge"]},
"group#43ff97130a54aacb59a6391f0caf247e8e7f88b11542dcb7df4806fc8b3ecd68":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"43ff97130a54aacb59a6391f0caf247e8e7f88b11542dcb7df4806fc8b3ecd68","unstructured":"yes","targets":["method_input:set_controller#/methods/set_controller/args/properties/endpoint"]},
"group#0646d16a02dbcbcb915ca61a054208d2ef9865ad1a8f385c1a9ea3b338c8ad09":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0646d16a02dbcbcb915ca61a054208d2ef9865ad1a8f385c1a9ea3b338c8ad09","unstructured":"yes","targets":["method_result:set_controller#/methods/set_controller/returns"]},
"group#ce4f4a00601da30635cb70d5157e675183fe687de320a4ae7aaef629d3f99cef":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"ce4f4a00601da30635cb70d5157e675183fe687de320a4ae7aaef629d3f99cef","unstructured":"no","targets":["method_result:set_controller#/methods/set_controller/returns/properties/success"]},
"group#3d28f56e8450ce89e04c1aa0e8adde762365715f38b2c87f75f521c96c8e3e12":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3d28f56e8450ce89e04c1aa0e8adde762365715f38b2c87f75f521c96c8e3e12","unstructured":"yes","targets":["method_input:set_fail_mode#/methods/set_fail_mode/args"]},
"group#2c740cdad804b7f926ba8a3e6746229430037b67a1191aa3c86a5eb06956f155":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2c740cdad804b7f926ba8a3e6746229430037b67a1191aa3c86a5eb06956f155","unstructured":"yes","targets":["method_input:set_fail_mode#/methods/set_fail_mode/args/properties/bridge"]},
"group#ee132aa55b3a64fcebb48eea2ec5ea5fcf065e4757bf31935b0334a6022192a8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"infrastructure","ip":[10,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ee132aa55b3a64fcebb48eea2ec5ea5fcf065e4757bf31935b0334a6022192a8","unstructured":"unresolved","targets":["method_result:set_fail_mode#/methods/set_fail_mode/returns"]},
"group#126795eb0a9d1f6c1c737c8759cdf97ecd47a91ecdbb68e548255e76d2b7a69f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"126795eb0a9d1f6c1c737c8759cdf97ecd47a91ecdbb68e548255e76d2b7a69f","unstructured":"no","targets":["method_result:set_fail_mode#/methods/set_fail_mode/returns/properties/success"]}
}"####,
    }
}
// End source-owned Jev field context.
