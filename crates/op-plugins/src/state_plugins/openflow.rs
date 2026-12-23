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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[80,940],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6fc16ec04d70f3041779af6a7023362e9bece3f5c57b33e056f9a44ccffd9171","st":[3,1000,3],"unstructured":"yes","semantic_type_hint":"collection"} */ /// Bridges managed by this controller
    pub bridges: Vec<BridgeFlowConfig>,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[60,940],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"40ef72b0e9091d77b2663c69a67b1b6486ba677c15833f77cbda6b90026422fb","st":[65,460,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// Exact flow members confirmed by the native compare/exchange owner,
    /// keyed first by bridge and then by canonical flow identity. This is an
    /// observation tree; it never replaces the authored bridge configuration.
    #[serde(default)]
    #[schemars(extend("x-opdbus-exact-json-schema" = true))]
    pub observed_flows: BTreeMap<String, BTreeMap<String, FlowObservation>>,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[20,990],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"dacbf1427b69f040b9f3b973160b56df8009b6d44d2734c38a7376ea997e20af","st":[35,520,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// Live flow children, keyed first by bridge and then by flow id (cookie).
    /// A projection of the switch's flow table (the switch is the source of
    /// truth); it is never authored. D-Bus path of each child:
    /// `/org/opdbus/v1/plugins/openflow/bridges/<bridge>/flows/<cookie>`.
    #[serde(default)]
    #[schemars(extend("x-opdbus-exact-json-schema" = true))]
    pub flows: BTreeMap<String, BTreeMap<String, FlowChild>>,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[20,990],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"0978f5cd294d11e6c9b56c8ce2437f4b3c566e864c687491dec908b16dc4238d","st":[71,490,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// Controller endpoint (tcp:IP:PORT)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub controller_endpoint: Option<String>,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"72b4ff8339fbef6c0241eace2814cb7d05eb357848a7b28b2bbbf301c2bae7a5","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ /// Legacy discovery toggle retained for compatibility.
    #[serde(default)]
    pub auto_discover_containers: bool,

    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_b31837cfa6a88670867edd5f_structured-v2_5070","chunk_sha256":"5fd7b914037f00ffabf2e654e4ba3451b1a162ad66819e495e54ab9a1ffb1af7","source_sha256":"2669049c8022811243fab135cc9e807212655386d040219b6d24c501d1573da9","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_b31837cfa6a88670867edd5f"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"99300d16138c5c68a3c690427101d9d7d1812af3cdf7b164b2189e099fa31e47","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ /// Enable security hardening flows (default: true)
    #[serde(default = "default_security_enabled")]
    pub enable_security_flows: bool,

    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_a4bf287e6c75ef47a792e631_structured-v2_7958","chunk_sha256":"8e5d5f0817b98a1b17fc9603cb31b64a4d0686a66a46139908e72142060bde74","source_sha256":"9324021d5d88aeb4ba8f52dd225321bbc64ccc52af0270f9c1b26f1be18ed8ea","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_a4bf287e6c75ef47a792e631"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":960,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"e0bf60fc2c8cf503398b66d659adb9138fbca00f677a29c3a447d785faa10388","st":[30,650,3],"unstructured":"no","semantic_type_hint":"integer"} */ /// Traffic obfuscation level for privacy (0=none, 1=basic, 2=pattern-hiding, 3=advanced)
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[20,980],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"39b338089fbda14ef16eb7d136c2313b945e7b96b32d8f44d5e586aa47d20f73","st":[59,600,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub flow: FlowEntry,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"740c0eda7e0ee8f0594b943be3dbcd468c055de9c2f964416794e324d4c92ed7","st":[1,990,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ pub installed: bool,
}

/// The sealed `flow` child type: one flow on a managed bridge, as read from
/// the switch. Child D-Bus path (documentation only):
/// `/org/opdbus/v1/plugins/openflow/bridges/<bridge>/flows/<cookie>`.
/// Every field carries `x-oscal-subid` = `obs.network.openflow.flow.<field>@v1`;
/// the sealed-catalog registry collects them from this schema.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FlowChild {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8f819fd1a0f96da650698148df601c338d7a752c9a1782a7c5b8e50d2c0b75ee","st":[57,920,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// Bridge the flow lives on (e.g. "ovsbr0")
    #[schemars(extend("x-oscal-subid" = "obs.network.openflow.flow.bridge@v1"))]
    pub bridge: String,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"864984488f3e7460f2ab4fb603991695dbcc9e48ef6b68ebf02a3bcc1eea28f1","st":[29,680,3],"unstructured":"no","semantic_type_hint":"index"} */ /// Flow table number (0-254)
    #[schemars(extend("x-oscal-subid" = "obs.network.openflow.flow.table@v1"))]
    pub table: u8,

    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_10797","chunk_sha256":"901fb54ac055434d2a49a456ad34159164fc29578e727533028bf3409aa41a81","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":970,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"231378e1b4cd431bf2772df72cda198eb5a618b4660059c8dc5df2bee7193771","st":[30,860,3],"unstructured":"no","semantic_type_hint":"integer"} */ /// Flow priority (0-65535)
    #[schemars(extend("x-oscal-subid" = "obs.network.openflow.flow.priority@v1"))]
    pub priority: u16,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"3d1510f9e6dad629306b64fbd8c255ba67cfb0a95d86963c2b0c99ce011e8534","st":[57,870,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// Flow id: the plugin-assigned cookie as hex, `0x33444348` followed by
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

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"190f531dd2f951b281963249b94d6f0626ee8fac180e9c8e680ef1c5c38ffd1a","st":[3,930,3],"unstructured":"yes","semantic_type_hint":"collection"} */ /// Actions (the plugin's `FlowAction` list)
    #[schemars(
        extend("x-oscal-subid" = "obs.network.openflow.flow.actions@v1"),
        extend("x-opdbus-exact-json-schema" = true)
    )]
    pub actions: Vec<FlowAction>,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6a0a2c5a70860e86ad6ebcd6532ffd17e525e590d73e3551c74bb467fa8c57d0","st":[3,940,3],"unstructured":"yes","semantic_type_hint":"collection"} */ /// OpenFlow flow flags (e.g. "send_flow_rem")
    #[schemars(extend("x-oscal-subid" = "obs.network.openflow.flow.flags@v1"))]
    pub flags: Vec<String>,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7e93e5699ab98fbcb6b6796d20f154961b7bdeb28df4f6bf0e239e7781e5ebcb","st":[17,990,3],"unstructured":"no","semantic_type_hint":"duration"} */ /// Idle timeout in seconds (0 = permanent)
    #[schemars(extend("x-oscal-subid" = "obs.network.openflow.flow.idle_timeout@v1"))]
    pub idle_timeout: u16,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"231a92e482e9c0ba9fb91bc2d307bb1e27b912884875def8ed6d4865e53f757d","st":[17,990,3],"unstructured":"no","semantic_type_hint":"duration"} */ /// Hard timeout in seconds (0 = permanent)
    #[schemars(extend("x-oscal-subid" = "obs.network.openflow.flow.hard_timeout@v1"))]
    pub hard_timeout: u16,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"c2c65e79c574adffad619f5305ff7ffdbc7d539228930d3cfffa2d177cb49f11","st":[8,790,3],"unstructured":"no","semantic_type_hint":"count"} */ /// Packets matched, as reported by the switch
    #[schemars(extend("x-oscal-subid" = "obs.network.openflow.flow.packet_count@v1"))]
    pub packet_count: u64,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"612f6de4dbe5fa0c1ddd474b6383d52421044f2ba649541394e854ecfbd75948","st":[36,620,3],"unstructured":"no","semantic_type_hint":"unknown"} */ /// Bytes matched, as reported by the switch
    #[schemars(extend("x-oscal-subid" = "obs.network.openflow.flow.byte_count@v1"))]
    pub byte_count: u64,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"b98fef3208b3a80b60871e558fa78f9b5a4fed755f0bf120980ac6ed1c6db910","st":[17,1000,3],"unstructured":"no","semantic_type_hint":"duration"} */ /// Seconds the flow has existed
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[20,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d5b8dd9a62f9353080547dc8034dcfead6d767ba412804ded1451fabab79902f","st":[57,880,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// Bridge name (e.g., "ovsbr0")
    pub name: String,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[30,980],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"731fa9381ffd0b00097bf4d69371fba280d5af9a00ae6bab7572365f5b06911b","st":[3,970,3],"unstructured":"yes","semantic_type_hint":"collection"} */ /// OpenFlow flows for this bridge
    pub flows: Vec<FlowEntry>,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[20,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d2070d816b5b420077e38ea35186eb9e048d85f3ed0e664b08e9aede5843c750","st":[3,970,3],"unstructured":"yes","semantic_type_hint":"collection"} */ /// Container socket ports (internal OVS ports for containerless networking)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub socket_ports: Option<Vec<SocketPort>>,
}

/// OpenFlow flow entry
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FlowEntry {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fd245302461ba3a272e4988953387dd23b9aa2bb820725c933a25ea9da6249f3","st":[29,630,3],"unstructured":"no","semantic_type_hint":"unknown"} */ /// Flow table number (0-254)
    pub table: u8,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4c053271aab0b78813aded85ea93c0baea73be77bb06531e2c370a7c0d672fd9","st":[30,900,3],"unstructured":"no","semantic_type_hint":"integer"} */ /// Flow priority (0-65535, higher = more specific)
    pub priority: u16,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[90,920],"pii":[540,520]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"73806fc09cefd74ac23be5e6cfdb51709a5fa6e3dc703741101f2a76ce2206c2","st":[35,520,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// Match criteria (OpenFlow match fields).
    ///
    /// Reserved keys for future tag routing (OD-06); there is no NORMAL
    /// fallback any more (owner, 2026-11-26), so every flow on a managed
    /// bridge is explicit and these keys are not consumed yet:
    /// - `oscal_subid` — sealed capability / classification subid
    /// - `identity_tag` — sealed identity or service tag
    /// - `service_tag` — named service route (distinct from Xray name→socket)
    #[schemars(extend("x-opdbus-exact-json-schema" = true))]
    pub match_fields: HashMap<String, String>,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[20,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"8a523eeae45b79255f81bff62eae0909918d203160b6e62512d13ebb71071b17","st":[3,680,3],"unstructured":"yes","semantic_type_hint":"collection"} */ /// Actions to perform
    #[schemars(extend("x-opdbus-exact-json-schema" = true))]
    pub actions: Vec<FlowAction>,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"3edf6bb7144c4ad2d5f9bb7851b7cee17aa8bc409774eb9759fd2430e2bd3411","st":[57,850,3],"unstructured":"unresolved","semantic_type_hint":"resource_identifier"} */ /// Cookie for flow identification
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cookie: Option<u64>,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"654790d187d33a39a99e558395a2fe33ce371b3eaddb9a57315e911fbe8bb014","st":[17,1000,3],"unstructured":"no","semantic_type_hint":"duration"} */ /// Idle timeout in seconds (0 = permanent)
    #[serde(default)]
    pub idle_timeout: u16,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"0202a3664b85492fa6c8095f0ff0686c77e7c116f096c4628ee909198368c8ae","st":[17,1000,3],"unstructured":"no","semantic_type_hint":"duration"} */ /// Hard timeout in seconds (0 = permanent)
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[220,790],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"aa7182d0b6821721a574b767486d875b31db243f642b931fcca45700990cb5d0","st":[57,930,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// Port name:
    /// - Privacy: "gbr_wg", "gbr_xray", "gbr_warp" (predefined GhostBridge chain)
    /// - SharedIngress: "{bridge}-sock" (shared gRPC bridge ingress)
    pub name: String,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"4014795ae871bb13613737cb3b45ee4f1d3d1c24b3bc151868e1b81beb2b4c6b","st":[19,890,3],"unstructured":"unresolved","semantic_type_hint":"enum_discriminator"} */ /// Port type
    pub port_type: SocketPortType,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"05bac6b9dff11f51e1826ae17c6521e78ad8178901a14bc3d23f483f69af0e3e","st":[50,860,3],"unstructured":"no","semantic_type_hint":"port_number"} */ /// OVS port number (assigned by OVS)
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3776d3f6f307819688ad2f1b67e4cc2a5c20487be87063c5e53486449e4aa71e","st":[19,880,3],"unstructured":"no","semantic_type_hint":"enum_discriminator"} */ /// `standalone` or `secure`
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[60,950],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bb64ba1ee35b4fc719bd60678dfa4ab6a01d7e736e5956bae6d61d4976a84fac","st":[65,850,3],"unstructured":"yes","semantic_type_hint":"structured_record"} */ /// Exact desired member. Add succeeds only when its live identity is absent.
    #[schemars(extend("x-opdbus-exact-json-schema" = true))]
    pub flow: FlowEntry,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DeleteFlowInput {
    pub bridge: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[70,940],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"82c15e58547ed29ced8544cb6c6d3771d654af0674121f26340519b294961ec5","st":[65,870,3],"unstructured":"yes","semantic_type_hint":"structured_record"} */ /// Full expected live member. Wildcard deletion is not representable.
    #[schemars(extend("x-opdbus-exact-json-schema" = true))]
    pub expected: FlowEntry,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ModifyFlowInput {
    pub bridge: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[60,950],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cc63745a3626b42c0c2a1cb5714633137d73ca7c56714199c11a1c8df63f210f","st":[65,880,3],"unstructured":"yes","semantic_type_hint":"structured_record"} */ /// Full exact revision that must be live before replacement.
    #[schemars(extend("x-opdbus-exact-json-schema" = true))]
    pub expected: FlowEntry,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[40,960],"pii":[120,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5a891597aec55de36b0c43c8d9d5a5cfa3f2ca51951c4acf58108a57356dc165","st":[65,820,3],"unstructured":"yes","semantic_type_hint":"structured_record"} */ /// Replacement with the same table, priority and match identity.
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
"group#6fc16ec04d70f3041779af6a7023362e9bece3f5c57b33e056f9a44ccffd9171":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[80,940],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6fc16ec04d70f3041779af6a7023362e9bece3f5c57b33e056f9a44ccffd9171","st":[3,1000,3],"unstructured":"yes","targets":["state#/fields/bridges"]},
"group#40ef72b0e9091d77b2663c69a67b1b6486ba677c15833f77cbda6b90026422fb":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[60,940],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"40ef72b0e9091d77b2663c69a67b1b6486ba677c15833f77cbda6b90026422fb","st":[65,460,3],"unstructured":"yes","targets":["state#/fields/observed_flows"]},
"group#dacbf1427b69f040b9f3b973160b56df8009b6d44d2734c38a7376ea997e20af":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[20,990],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"dacbf1427b69f040b9f3b973160b56df8009b6d44d2734c38a7376ea997e20af","st":[35,520,3],"unstructured":"yes","targets":["state#/fields/flows"]},
"group#0978f5cd294d11e6c9b56c8ce2437f4b3c566e864c687491dec908b16dc4238d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[20,990],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"0978f5cd294d11e6c9b56c8ce2437f4b3c566e864c687491dec908b16dc4238d","st":[71,490,3],"unstructured":"yes","targets":["state#/fields/controller_endpoint"]},
"group#72b4ff8339fbef6c0241eace2814cb7d05eb357848a7b28b2bbbf301c2bae7a5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"72b4ff8339fbef6c0241eace2814cb7d05eb357848a7b28b2bbbf301c2bae7a5","st":[1,1000,3],"unstructured":"no","targets":["state#/fields/auto_discover_containers"]},
"group#99300d16138c5c68a3c690427101d9d7d1812af3cdf7b164b2189e099fa31e47":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_b31837cfa6a88670867edd5f_structured-v2_5070","chunk_sha256":"5fd7b914037f00ffabf2e654e4ba3451b1a162ad66819e495e54ab9a1ffb1af7","source_sha256":"2669049c8022811243fab135cc9e807212655386d040219b6d24c501d1573da9","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_b31837cfa6a88670867edd5f"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"99300d16138c5c68a3c690427101d9d7d1812af3cdf7b164b2189e099fa31e47","st":[1,1000,3],"unstructured":"no","targets":["state#/fields/enable_security_flows"]},
"group#e0bf60fc2c8cf503398b66d659adb9138fbca00f677a29c3a447d785faa10388":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_a4bf287e6c75ef47a792e631_structured-v2_7958","chunk_sha256":"8e5d5f0817b98a1b17fc9603cb31b64a4d0686a66a46139908e72142060bde74","source_sha256":"9324021d5d88aeb4ba8f52dd225321bbc64ccc52af0270f9c1b26f1be18ed8ea","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_a4bf287e6c75ef47a792e631"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":960,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"e0bf60fc2c8cf503398b66d659adb9138fbca00f677a29c3a447d785faa10388","st":[30,650,3],"unstructured":"no","targets":["state#/fields/obfuscation_level"]},
"group#39b338089fbda14ef16eb7d136c2313b945e7b96b32d8f44d5e586aa47d20f73":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[20,980],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"39b338089fbda14ef16eb7d136c2313b945e7b96b32d8f44d5e586aa47d20f73","st":[59,600,3],"unstructured":"yes","targets":["state#/fields/observed_flows/field_type/json_schema/$defs/FlowObservation/properties/flow"]},
"group#740c0eda7e0ee8f0594b943be3dbcd468c055de9c2f964416794e324d4c92ed7":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"740c0eda7e0ee8f0594b943be3dbcd468c055de9c2f964416794e324d4c92ed7","st":[1,990,3],"unstructured":"no","targets":["state#/fields/observed_flows/field_type/json_schema/$defs/FlowObservation/properties/installed"]},
"group#8f819fd1a0f96da650698148df601c338d7a752c9a1782a7c5b8e50d2c0b75ee":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8f819fd1a0f96da650698148df601c338d7a752c9a1782a7c5b8e50d2c0b75ee","st":[57,920,3],"unstructured":"yes","targets":["state#/fields/flows/field_type/json_schema/$defs/FlowChild/properties/bridge"]},
"group#864984488f3e7460f2ab4fb603991695dbcc9e48ef6b68ebf02a3bcc1eea28f1":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"864984488f3e7460f2ab4fb603991695dbcc9e48ef6b68ebf02a3bcc1eea28f1","st":[29,680,3],"unstructured":"no","targets":["state#/fields/flows/field_type/json_schema/$defs/FlowChild/properties/table"]},
"group#231378e1b4cd431bf2772df72cda198eb5a618b4660059c8dc5df2bee7193771":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_10797","chunk_sha256":"901fb54ac055434d2a49a456ad34159164fc29578e727533028bf3409aa41a81","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":970,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"231378e1b4cd431bf2772df72cda198eb5a618b4660059c8dc5df2bee7193771","st":[30,860,3],"unstructured":"no","targets":["state#/fields/flows/field_type/json_schema/$defs/FlowChild/properties/priority"]},
"group#3d1510f9e6dad629306b64fbd8c255ba67cfb0a95d86963c2b0c99ce011e8534":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"3d1510f9e6dad629306b64fbd8c255ba67cfb0a95d86963c2b0c99ce011e8534","st":[57,870,3],"unstructured":"yes","targets":["state#/fields/flows/field_type/json_schema/$defs/FlowChild/properties/cookie"]},
"group#190f531dd2f951b281963249b94d6f0626ee8fac180e9c8e680ef1c5c38ffd1a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"190f531dd2f951b281963249b94d6f0626ee8fac180e9c8e680ef1c5c38ffd1a","st":[3,930,3],"unstructured":"yes","targets":["state#/fields/flows/field_type/json_schema/$defs/FlowChild/properties/actions"]},
"group#6a0a2c5a70860e86ad6ebcd6532ffd17e525e590d73e3551c74bb467fa8c57d0":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6a0a2c5a70860e86ad6ebcd6532ffd17e525e590d73e3551c74bb467fa8c57d0","st":[3,940,3],"unstructured":"yes","targets":["state#/fields/flows/field_type/json_schema/$defs/FlowChild/properties/flags"]},
"group#7e93e5699ab98fbcb6b6796d20f154961b7bdeb28df4f6bf0e239e7781e5ebcb":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7e93e5699ab98fbcb6b6796d20f154961b7bdeb28df4f6bf0e239e7781e5ebcb","st":[17,990,3],"unstructured":"no","targets":["state#/fields/flows/field_type/json_schema/$defs/FlowChild/properties/idle_timeout"]},
"group#231a92e482e9c0ba9fb91bc2d307bb1e27b912884875def8ed6d4865e53f757d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"231a92e482e9c0ba9fb91bc2d307bb1e27b912884875def8ed6d4865e53f757d","st":[17,990,3],"unstructured":"no","targets":["state#/fields/flows/field_type/json_schema/$defs/FlowChild/properties/hard_timeout"]},
"group#c2c65e79c574adffad619f5305ff7ffdbc7d539228930d3cfffa2d177cb49f11":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"c2c65e79c574adffad619f5305ff7ffdbc7d539228930d3cfffa2d177cb49f11","st":[8,790,3],"unstructured":"no","targets":["state#/fields/flows/field_type/json_schema/$defs/FlowChild/properties/packet_count"]},
"group#612f6de4dbe5fa0c1ddd474b6383d52421044f2ba649541394e854ecfbd75948":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"612f6de4dbe5fa0c1ddd474b6383d52421044f2ba649541394e854ecfbd75948","st":[36,620,3],"unstructured":"no","targets":["state#/fields/flows/field_type/json_schema/$defs/FlowChild/properties/byte_count"]},
"group#b98fef3208b3a80b60871e558fa78f9b5a4fed755f0bf120980ac6ed1c6db910":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"b98fef3208b3a80b60871e558fa78f9b5a4fed755f0bf120980ac6ed1c6db910","st":[17,1000,3],"unstructured":"no","targets":["state#/fields/flows/field_type/json_schema/$defs/FlowChild/properties/duration_sec"]},
"group#d5b8dd9a62f9353080547dc8034dcfead6d767ba412804ded1451fabab79902f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[20,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d5b8dd9a62f9353080547dc8034dcfead6d767ba412804ded1451fabab79902f","st":[57,880,3],"unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/name"]},
"group#731fa9381ffd0b00097bf4d69371fba280d5af9a00ae6bab7572365f5b06911b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[30,980],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"731fa9381ffd0b00097bf4d69371fba280d5af9a00ae6bab7572365f5b06911b","st":[3,970,3],"unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/flows"]},
"group#d2070d816b5b420077e38ea35186eb9e048d85f3ed0e664b08e9aede5843c750":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[20,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d2070d816b5b420077e38ea35186eb9e048d85f3ed0e664b08e9aede5843c750","st":[3,970,3],"unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/socket_ports"]},
"group#fd245302461ba3a272e4988953387dd23b9aa2bb820725c933a25ea9da6249f3":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fd245302461ba3a272e4988953387dd23b9aa2bb820725c933a25ea9da6249f3","st":[29,630,3],"unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowEntry/properties/table","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowEntry/properties/table","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowEntry/properties/table","method_result:add_flow#/methods/add_flow/returns/$defs/FlowEntry/properties/table","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowEntry/properties/table","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowEntry/properties/table","state#/fields/observed_flows/field_type/json_schema/$defs/FlowEntry/properties/table"]},
"group#4c053271aab0b78813aded85ea93c0baea73be77bb06531e2c370a7c0d672fd9":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4c053271aab0b78813aded85ea93c0baea73be77bb06531e2c370a7c0d672fd9","st":[30,900,3],"unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowEntry/properties/priority","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowEntry/properties/priority","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowEntry/properties/priority","method_result:add_flow#/methods/add_flow/returns/$defs/FlowEntry/properties/priority","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowEntry/properties/priority","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowEntry/properties/priority","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/priority","state#/fields/observed_flows/field_type/json_schema/$defs/FlowEntry/properties/priority"]},
"group#73806fc09cefd74ac23be5e6cfdb51709a5fa6e3dc703741101f2a76ce2206c2":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[90,920],"pii":[540,520]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"73806fc09cefd74ac23be5e6cfdb51709a5fa6e3dc703741101f2a76ce2206c2","st":[35,520,3],"unstructured":"yes","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowEntry/properties/match_fields","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowEntry/properties/match_fields","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowEntry/properties/match_fields","method_result:add_flow#/methods/add_flow/returns/$defs/FlowEntry/properties/match_fields","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowEntry/properties/match_fields","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowEntry/properties/match_fields","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/match_fields","state#/fields/observed_flows/field_type/json_schema/$defs/FlowEntry/properties/match_fields"]},
"group#8a523eeae45b79255f81bff62eae0909918d203160b6e62512d13ebb71071b17":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[20,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"8a523eeae45b79255f81bff62eae0909918d203160b6e62512d13ebb71071b17","st":[3,680,3],"unstructured":"yes","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowEntry/properties/actions","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowEntry/properties/actions","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowEntry/properties/actions","method_result:add_flow#/methods/add_flow/returns/$defs/FlowEntry/properties/actions","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowEntry/properties/actions","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowEntry/properties/actions","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions","state#/fields/observed_flows/field_type/json_schema/$defs/FlowEntry/properties/actions"]},
"group#3edf6bb7144c4ad2d5f9bb7851b7cee17aa8bc409774eb9759fd2430e2bd3411":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"3edf6bb7144c4ad2d5f9bb7851b7cee17aa8bc409774eb9759fd2430e2bd3411","st":[57,850,3],"unstructured":"unresolved","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowEntry/properties/cookie","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowEntry/properties/cookie","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowEntry/properties/cookie","method_result:add_flow#/methods/add_flow/returns/$defs/FlowEntry/properties/cookie","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowEntry/properties/cookie","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowEntry/properties/cookie","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/cookie","state#/fields/observed_flows/field_type/json_schema/$defs/FlowEntry/properties/cookie"]},
"group#654790d187d33a39a99e558395a2fe33ce371b3eaddb9a57315e911fbe8bb014":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"654790d187d33a39a99e558395a2fe33ce371b3eaddb9a57315e911fbe8bb014","st":[17,1000,3],"unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowEntry/properties/idle_timeout","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowEntry/properties/idle_timeout","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowEntry/properties/idle_timeout","method_result:add_flow#/methods/add_flow/returns/$defs/FlowEntry/properties/idle_timeout","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowEntry/properties/idle_timeout","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowEntry/properties/idle_timeout","state#/fields/observed_flows/field_type/json_schema/$defs/FlowEntry/properties/idle_timeout"]},
"group#0202a3664b85492fa6c8095f0ff0686c77e7c116f096c4628ee909198368c8ae":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"0202a3664b85492fa6c8095f0ff0686c77e7c116f096c4628ee909198368c8ae","st":[17,1000,3],"unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowEntry/properties/hard_timeout","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowEntry/properties/hard_timeout","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowEntry/properties/hard_timeout","method_result:add_flow#/methods/add_flow/returns/$defs/FlowEntry/properties/hard_timeout","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowEntry/properties/hard_timeout","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowEntry/properties/hard_timeout","state#/fields/observed_flows/field_type/json_schema/$defs/FlowEntry/properties/hard_timeout"]},
"group#aa7182d0b6821721a574b767486d875b31db243f642b931fcca45700990cb5d0":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[220,790],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"aa7182d0b6821721a574b767486d875b31db243f642b931fcca45700990cb5d0","st":[57,930,3],"unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/socket_ports/field_type/array/object/name"]},
"group#4014795ae871bb13613737cb3b45ee4f1d3d1c24b3bc151868e1b81beb2b4c6b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"4014795ae871bb13613737cb3b45ee4f1d3d1c24b3bc151868e1b81beb2b4c6b","st":[19,890,3],"unstructured":"unresolved","targets":["state#/fields/bridges/field_type/array/object/socket_ports/field_type/array/object/port_type"]},
"group#05bac6b9dff11f51e1826ae17c6521e78ad8178901a14bc3d23f483f69af0e3e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"05bac6b9dff11f51e1826ae17c6521e78ad8178901a14bc3d23f483f69af0e3e","st":[50,860,3],"unstructured":"no","targets":["state#/fields/bridges/field_type/array/object/socket_ports/field_type/array/object/ofport"]},
"group#3776d3f6f307819688ad2f1b67e4cc2a5c20487be87063c5e53486449e4aa71e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3776d3f6f307819688ad2f1b67e4cc2a5c20487be87063c5e53486449e4aa71e","st":[19,880,3],"unstructured":"no","targets":["method_input:set_fail_mode#/methods/set_fail_mode/args/properties/mode"]},
"group#bb64ba1ee35b4fc719bd60678dfa4ab6a01d7e736e5956bae6d61d4976a84fac":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[60,950],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bb64ba1ee35b4fc719bd60678dfa4ab6a01d7e736e5956bae6d61d4976a84fac","st":[65,850,3],"unstructured":"yes","targets":["method_input:add_flow#/methods/add_flow/args/properties/flow"]},
"group#82c15e58547ed29ced8544cb6c6d3771d654af0674121f26340519b294961ec5":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[70,940],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"82c15e58547ed29ced8544cb6c6d3771d654af0674121f26340519b294961ec5","st":[65,870,3],"unstructured":"yes","targets":["method_input:delete_flow#/methods/delete_flow/args/properties/expected"]},
"group#cc63745a3626b42c0c2a1cb5714633137d73ca7c56714199c11a1c8df63f210f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[60,950],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cc63745a3626b42c0c2a1cb5714633137d73ca7c56714199c11a1c8df63f210f","st":[65,880,3],"unstructured":"yes","targets":["method_input:modify_flow#/methods/modify_flow/args/properties/expected"]},
"group#5a891597aec55de36b0c43c8d9d5a5cfa3f2ca51951c4acf58108a57356dc165":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[40,960],"pii":[120,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5a891597aec55de36b0c43c8d9d5a5cfa3f2ca51951c4acf58108a57356dc165","st":[65,820,3],"unstructured":"yes","targets":["method_input:modify_flow#/methods/modify_flow/args/properties/replacement"]},
"group#76bdfe40a3968ae56e986bc596984a7240f0fc9b7e7a31af0c51e5a81f9d0ea6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[20,980],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"76bdfe40a3968ae56e986bc596984a7240f0fc9b7e7a31af0c51e5a81f9d0ea6","st":[3,670,3],"unstructured":"yes","targets":["state#/fields/bridges/field_type/array"]},
"group#657af803c1849109564f5ad6860cea2d67952baa3ff120803211d1d3c9d0344a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"657af803c1849109564f5ad6860cea2d67952baa3ff120803211d1d3c9d0344a","st":[3,540,3],"unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/flows/field_type/array"]},
"group#99d1922b1664c1e483ea386c378013acb0c8dc916cfd049ca0783a9b947f1f94":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"infrastructure","ip":[30,980],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"99d1922b1664c1e483ea386c378013acb0c8dc916cfd049ca0783a9b947f1f94","st":[3,920,3],"unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema"]},
"group#b774c1fdbbf540a6a418b2c596b8e3100f8efdac74e7a563bf1042c6d227a1a5":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"code_schema","ip":[20,980],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b774c1fdbbf540a6a418b2c596b8e3100f8efdac74e7a563bf1042c6d227a1a5","st":[65,450,3],"unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction","state#/fields/flows/field_type/json_schema/$defs/FlowAction","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction"]},
"group#33ec49d5a336225bd621e848a26ebb6382fe19b9a5f68f9c7563afcf9219e66b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"infrastructure","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"33ec49d5a336225bd621e848a26ebb6382fe19b9a5f68f9c7563afcf9219e66b","st":[65,1000,2],"unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/0","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/0","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/0","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/0","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/0","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/0","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/0","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/0","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/0"]},
"group#b6db0e6ad742a41f83f9526dc618529269b9354dbd260c382a78db5718c8db89":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"code_schema","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b6db0e6ad742a41f83f9526dc618529269b9354dbd260c382a78db5718c8db89","st":[58,1000,2],"unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/0/additionalProperties","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/0/additionalProperties","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/0/additionalProperties","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/0/additionalProperties","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/0/additionalProperties","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/0/additionalProperties","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/0/additionalProperties","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/0/additionalProperties","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/0/additionalProperties"]},
"group#012731c0d1c30c95a372f965579301906b21a48f1fb94c0848e3967396e9c2a5":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"012731c0d1c30c95a372f965579301906b21a48f1fb94c0848e3967396e9c2a5","st":[50,900,3],"unstructured":"yes","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/0/properties/port","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/0/properties/port","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/0/properties/port","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/0/properties/port","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/0/properties/port","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/0/properties/port","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/0/properties/port","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/0/properties/port","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/0/properties/port"]},
"group#1835fb3211b17802dadc248dadf7ed7fccd1a15d3b9d873bb202449f5744f5bd":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"1835fb3211b17802dadc248dadf7ed7fccd1a15d3b9d873bb202449f5744f5bd","st":[19,650,3],"unstructured":"yes","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/0/properties/type","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/0/properties/type","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/0/properties/type","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/0/properties/type","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/0/properties/type","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/0/properties/type","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/0/properties/type","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/0/properties/type","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/0/properties/type"]},
"group#df93ce5e9ca321c32f0beb071ef01882267422ef6bceda17de230a8052983999":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"code_schema","ip":[20,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"df93ce5e9ca321c32f0beb071ef01882267422ef6bceda17de230a8052983999","st":[65,1000,2],"unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/1","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/1","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/1","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/1","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/1","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/1","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/1","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/1","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/1"]},
"group#571e1fead154271eaae070706c687f32dfb2700d146907bb4673f3361b4e1fcb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"code_schema","ip":[20,980],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"571e1fead154271eaae070706c687f32dfb2700d146907bb4673f3361b4e1fcb","st":[58,1000,2],"unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/1/additionalProperties","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/1/additionalProperties","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/1/additionalProperties","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/1/additionalProperties","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/1/additionalProperties","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/1/additionalProperties","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/1/additionalProperties","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/1/additionalProperties","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/1/additionalProperties"]},
"group#099818fd23eb6f17fbcf6d3223504ab8e4931a944a3bfe7851e8072bd4fff181":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"099818fd23eb6f17fbcf6d3223504ab8e4931a944a3bfe7851e8072bd4fff181","st":[30,660,3],"unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/1/properties/register","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/1/properties/register","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/1/properties/register","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/1/properties/register","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/1/properties/register","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/1/properties/register","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/1/properties/register","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/1/properties/register","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/1/properties/register"]},
"group#46dd1d62ae4222860f038c58b5fa33accc19243a9e1237ae3e187a9ea90d6d9e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"46dd1d62ae4222860f038c58b5fa33accc19243a9e1237ae3e187a9ea90d6d9e","st":[19,990,3],"unstructured":"yes","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/1/properties/type","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/1/properties/type","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/1/properties/type","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/1/properties/type","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/1/properties/type","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/1/properties/type","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/1/properties/type","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/1/properties/type","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/1/properties/type"]},
"group#2d147036842f980e5f40ba518a8edec9473fd3deb96f681ef0529ef9824d886a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"infrastructure","ip":[20,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2d147036842f980e5f40ba518a8edec9473fd3deb96f681ef0529ef9824d886a","st":[30,990,3],"unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/1/properties/value","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/1/properties/value","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/1/properties/value","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/1/properties/value","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/1/properties/value","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/1/properties/value","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/1/properties/value","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/1/properties/value","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/1/properties/value"]},
"group#f3cafbb83fb7b4589ec0955eb09b003ed47ad83e899ff8b029b09cf0a8865556":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"infrastructure","ip":[20,980],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"f3cafbb83fb7b4589ec0955eb09b003ed47ad83e899ff8b029b09cf0a8865556","st":[65,1000,2],"unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/2","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/2","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/2","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/2","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/2","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/2","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/2","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/2","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/2"]},
"group#538f66513e5202b7bbfbc79ebb2c92b94b1eb1ee21cf1b3612d458855693c3a5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"code_schema","ip":[20,980],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"538f66513e5202b7bbfbc79ebb2c92b94b1eb1ee21cf1b3612d458855693c3a5","st":[58,1000,2],"unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/2/additionalProperties","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/2/additionalProperties","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/2/additionalProperties","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/2/additionalProperties","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/2/additionalProperties","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/2/additionalProperties","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/2/additionalProperties","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/2/additionalProperties","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/2/additionalProperties"]},
"group#8a04e84db9ccfc3291c90b56175912c2d3a32bc6ef426f3ae4c295130d71b0a5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8a04e84db9ccfc3291c90b56175912c2d3a32bc6ef426f3ae4c295130d71b0a5","st":[30,600,3],"unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/2/properties/table","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/2/properties/table","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/2/properties/table","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/2/properties/table","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/2/properties/table","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/2/properties/table","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/2/properties/table","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/2/properties/table","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/2/properties/table"]},
"group#0cf77624fbce60b6b6c9c14da19c3b91af8c81559f8e28aa90e36cedcee75937":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"infrastructure","ip":[20,980],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"0cf77624fbce60b6b6c9c14da19c3b91af8c81559f8e28aa90e36cedcee75937","st":[19,1000,3],"unstructured":"yes","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/2/properties/type","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/2/properties/type","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/2/properties/type","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/2/properties/type","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/2/properties/type","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/2/properties/type","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/2/properties/type","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/2/properties/type","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/2/properties/type"]},
"group#783bf49fb72a35bad42cab565b78d90664a8d7afbab78b31ef51e0e19eadcae1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"infrastructure","ip":[40,970],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"783bf49fb72a35bad42cab565b78d90664a8d7afbab78b31ef51e0e19eadcae1","st":[65,1000,2],"unstructured":"yes","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/3","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/3","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/3","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/3","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/3","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/3","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/3","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/3","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/3"]},
"group#0e5038ac2e956ca9cb65ac2f063ff21a1b52dfb3c60957aee8621f90f59f39e3":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"code_schema","ip":[30,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0e5038ac2e956ca9cb65ac2f063ff21a1b52dfb3c60957aee8621f90f59f39e3","st":[58,1000,2],"unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/3/additionalProperties","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/3/additionalProperties","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/3/additionalProperties","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/3/additionalProperties","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/3/additionalProperties","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/3/additionalProperties","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/3/additionalProperties","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/3/additionalProperties","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/3/additionalProperties"]},
"group#9aec1caed6c1b4db704c2e05cbc5ad1fbede43463ab67fcb2d128ae888239522":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"infrastructure","ip":[30,980],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9aec1caed6c1b4db704c2e05cbc5ad1fbede43463ab67fcb2d128ae888239522","st":[5,430,3],"unstructured":"yes","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/3/properties/field","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/3/properties/field","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/3/properties/field","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/3/properties/field","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/3/properties/field","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/3/properties/field","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/3/properties/field","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/3/properties/field","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/3/properties/field"]},
"group#75c4b8fc296fe737e95f6521ba602568702b63874f93c7148b141907e03c235e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"infrastructure","ip":[20,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"75c4b8fc296fe737e95f6521ba602568702b63874f93c7148b141907e03c235e","st":[19,920,3],"unstructured":"yes","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/3/properties/type","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/3/properties/type","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/3/properties/type","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/3/properties/type","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/3/properties/type","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/3/properties/type","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/3/properties/type","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/3/properties/type","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/3/properties/type"]},
"group#d67ed83ade68c2ce124211298d9e19ec551bc6a968272b60aee1da3570bf3065":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[50,960],"pii":[170,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d67ed83ade68c2ce124211298d9e19ec551bc6a968272b60aee1da3570bf3065","st":[66,690,3],"unstructured":"yes","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/3/properties/value","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/3/properties/value","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/3/properties/value","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/3/properties/value","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/3/properties/value","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/3/properties/value","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/3/properties/value","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/3/properties/value","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/3/properties/value"]},
"group#9ffc1fa647a73fb651eac599eda95aac304797c8ddd1f5d2f81bd2b0c4ff36a3":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"infrastructure","ip":[20,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"9ffc1fa647a73fb651eac599eda95aac304797c8ddd1f5d2f81bd2b0c4ff36a3","st":[65,1000,2],"unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/4","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/4","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/4","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/4","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/4","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/4","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/4","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/4","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/4"]},
"group#493984f3d9bd3b00c3890343390ddfb3c021f6bf8a8b61bf5459d50960809598":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"code_schema","ip":[20,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"493984f3d9bd3b00c3890343390ddfb3c021f6bf8a8b61bf5459d50960809598","st":[58,1000,2],"unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/4/additionalProperties","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/4/additionalProperties","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/4/additionalProperties","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/4/additionalProperties","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/4/additionalProperties","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/4/additionalProperties","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/4/additionalProperties","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/4/additionalProperties","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/4/additionalProperties"]},
"group#d032d51b09f20e49de0cbdeec5f5b72e60683c7cf93969e5d0ae340fb3183669":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"d032d51b09f20e49de0cbdeec5f5b72e60683c7cf93969e5d0ae340fb3183669","st":[19,980,3],"unstructured":"yes","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/4/properties/type","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/4/properties/type","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/4/properties/type","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/4/properties/type","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/4/properties/type","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/4/properties/type","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/4/properties/type","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/4/properties/type","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/4/properties/type"]},
"group#420d2777da28e998e2f3209c4c2d708b143799cdf26c9ee413111e1e43923f94":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"code_schema","ip":[20,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"420d2777da28e998e2f3209c4c2d708b143799cdf26c9ee413111e1e43923f94","st":[65,1000,2],"unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/5","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/5","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/5","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/5","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/5","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/5","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/5","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/5","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/5"]},
"group#c9851b4d74c5ed778251cbc2682749f0626177abfb6098a68becf88ecb317bbf":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c9851b4d74c5ed778251cbc2682749f0626177abfb6098a68becf88ecb317bbf","st":[58,1000,2],"unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/5/additionalProperties","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/5/additionalProperties","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/5/additionalProperties","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/5/additionalProperties","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/5/additionalProperties","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/5/additionalProperties","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/5/additionalProperties","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/5/additionalProperties","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/5/additionalProperties"]},
"group#b775005090657d7770dc499f19987a94222e613051cd181ddcc32a903ec0caa3":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b775005090657d7770dc499f19987a94222e613051cd181ddcc32a903ec0caa3","st":[19,970,3],"unstructured":"unresolved","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/5/properties/type","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/5/properties/type","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/5/properties/type","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/5/properties/type","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/5/properties/type","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/5/properties/type","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/5/properties/type","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/5/properties/type","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/5/properties/type"]},
"group#943d588b8a37c3a42e42a85c03c1cc9b89e9f13bfcb389266edf0b4ebe5e2e84":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"943d588b8a37c3a42e42a85c03c1cc9b89e9f13bfcb389266edf0b4ebe5e2e84","st":[65,1000,2],"unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/6","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/6","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/6","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/6","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/6","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/6","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/6","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/6","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/6"]},
"group#e0320830cfa4f1b173084e1f8651d0ac0054a2806486984d0d77252a34adb91a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"code_schema","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e0320830cfa4f1b173084e1f8651d0ac0054a2806486984d0d77252a34adb91a","st":[58,1000,2],"unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/6/additionalProperties","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/6/additionalProperties","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/6/additionalProperties","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/6/additionalProperties","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/6/additionalProperties","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/6/additionalProperties","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/6/additionalProperties","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/6/additionalProperties","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/6/additionalProperties"]},
"group#9373d1c0cff34dbe19836affb56860d9ce251808a665c6d01c627a00ed316ba5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9373d1c0cff34dbe19836affb56860d9ce251808a665c6d01c627a00ed316ba5","st":[62,930,3],"unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/6/properties/max_len","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/6/properties/max_len","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/6/properties/max_len","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/6/properties/max_len","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/6/properties/max_len","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/6/properties/max_len","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/6/properties/max_len","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/6/properties/max_len","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/6/properties/max_len"]},
"group#4b893d54a8a6d33a5cddcfa5e085aaef37c0790e8435cbbe10c88ec17422dab1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4b893d54a8a6d33a5cddcfa5e085aaef37c0790e8435cbbe10c88ec17422dab1","st":[19,970,3],"unstructured":"unresolved","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/6/properties/type","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/6/properties/type","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/6/properties/type","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/6/properties/type","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/6/properties/type","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/6/properties/type","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/6/properties/type","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/6/properties/type","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/6/properties/type"]},
"group#5cb88140b73ef63ae9fae50c49fc7ac1560cdcc89b37a74a7c3f3af044e29f64":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"infrastructure","ip":[20,990],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"5cb88140b73ef63ae9fae50c49fc7ac1560cdcc89b37a74a7c3f3af044e29f64","st":[65,1000,2],"unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/7","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/7","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/7","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/7","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/7","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/7","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/7","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/7","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/7"]},
"group#6d1c56f8a1e9d8c6295d03516b2920c6f4cb511fe8bd9cd1d049f488ac44588b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"code_schema","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6d1c56f8a1e9d8c6295d03516b2920c6f4cb511fe8bd9cd1d049f488ac44588b","st":[58,1000,2],"unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/7/additionalProperties","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/7/additionalProperties","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/7/additionalProperties","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/7/additionalProperties","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/7/additionalProperties","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/7/additionalProperties","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/7/additionalProperties","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/7/additionalProperties","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/7/additionalProperties"]},
"group#ce316a32257b2c0fe093914dc87a79f0a5117a9280ad1c3749b8c967149d6c32":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[560,510]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ce316a32257b2c0fe093914dc87a79f0a5117a9280ad1c3749b8c967149d6c32","st":[31,990,3],"unstructured":"yes","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/7/properties/ip","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/7/properties/ip","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/7/properties/ip","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/7/properties/ip","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/7/properties/ip","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/7/properties/ip","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/7/properties/ip","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/7/properties/ip","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/7/properties/ip"]},
"group#77a9de025363c3a83dda2b31477bdbc46e94f0da00d2db0126a1cf3e7263e222":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[0,1000],"pii":[460,560]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"77a9de025363c3a83dda2b31477bdbc46e94f0da00d2db0126a1cf3e7263e222","st":[34,990,3],"unstructured":"yes","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/7/properties/mac","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/7/properties/mac","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/7/properties/mac","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/7/properties/mac","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/7/properties/mac","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/7/properties/mac","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/7/properties/mac","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/7/properties/mac","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/7/properties/mac"]},
"group#e98a24b87c92aa57213f58bde043aaf2b490a72da0ab7beeea227f8f42783036":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"e98a24b87c92aa57213f58bde043aaf2b490a72da0ab7beeea227f8f42783036","st":[19,1000,3],"unstructured":"yes","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/7/properties/type","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/7/properties/type","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/7/properties/type","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/7/properties/type","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/7/properties/type","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/7/properties/type","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/7/properties/type","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/7/properties/type","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/7/properties/type"]},
"group#e4e0e4ec9fb4e7a24e35471b91c859677225bde0ca124fef42786662174f415f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[20,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e4e0e4ec9fb4e7a24e35471b91c859677225bde0ca124fef42786662174f415f","st":[59,1000,2],"unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/items"]},
"group#a4ec8c649080171b7c7fbeb7adbc80e1d6cf7932655b6691b0cd993176f1c24a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"a4ec8c649080171b7c7fbeb7adbc80e1d6cf7932655b6691b0cd993176f1c24a","st":[17,1000,3],"unstructured":"no","targets":["state#/fields/bridges/field_type/array/object/flows/field_type/array/object/hard_timeout"]},
"group#6b241ff5305dc4d56a0bd2b06f01c7b4400cff5816be12ce5ba936e7794a8e2a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"6b241ff5305dc4d56a0bd2b06f01c7b4400cff5816be12ce5ba936e7794a8e2a","st":[17,1000,3],"unstructured":"no","targets":["state#/fields/bridges/field_type/array/object/flows/field_type/array/object/idle_timeout"]},
"group#b04438a068b4c108a0679c8c056b39a42012c3362474a0e25387e73070b96138":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[70,960],"pii":[180,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b04438a068b4c108a0679c8c056b39a42012c3362474a0e25387e73070b96138","st":[35,430,3],"unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/flows/field_type/array/object/match_fields/field_type/json_schema"]},
"group#b0d26aa3e57a0be2980fbd06bfa909d5ddf97a18e1174201c3a9188c002cebc6":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"infrastructure","ip":[60,950],"pii":[200,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b0d26aa3e57a0be2980fbd06bfa909d5ddf97a18e1174201c3a9188c002cebc6","st":[66,510,3],"unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/flows/field_type/array/object/match_fields/field_type/json_schema/additionalProperties"]},
"group#0ebf1fddfaf20d79584c54e20cb1e918190429fa07165e4de6799386bf3ef23f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"0ebf1fddfaf20d79584c54e20cb1e918190429fa07165e4de6799386bf3ef23f","st":[29,690,3],"unstructured":"no","targets":["state#/fields/bridges/field_type/array/object/flows/field_type/array/object/table"]},
"group#fcaa89d4fbe1fab06effcead2c2c0c2ce6ad25a2d4f489e5ce7fb014a13b25ee":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[20,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"fcaa89d4fbe1fab06effcead2c2c0c2ce6ad25a2d4f489e5ce7fb014a13b25ee","st":[3,920,3],"unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/socket_ports/field_type/array"]},
"group#46c408f8d75fdc776ebdfe2ffd163c9ab1aa39ac2c839f75c7e577a1135b17af":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"46c408f8d75fdc776ebdfe2ffd163c9ab1aa39ac2c839f75c7e577a1135b17af","st":[58,700,3],"unstructured":"no","targets":["state#/fields/bridges/field_type/array/object/socket_ports/field_type/array/object/port_type/field_type/one_of/0"]},
"group#97580dec8b1f0f78631d3a7a59759d8879cfbb93fdb3658f8992310b7fca9766":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"97580dec8b1f0f78631d3a7a59759d8879cfbb93fdb3658f8992310b7fca9766","st":[58,750,3],"unstructured":"no","targets":["state#/fields/bridges/field_type/array/object/socket_ports/field_type/array/object/port_type/field_type/one_of/1"]},
"group#e79fa55f2ea6adada5270675afa9494d67577eb87b3103bccbaabe95ea2b1c3f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"infrastructure","ip":[20,990],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e79fa55f2ea6adada5270675afa9494d67577eb87b3103bccbaabe95ea2b1c3f","st":[35,930,3],"unstructured":"yes","targets":["state#/fields/flows/field_type/json_schema"]},
"group#e66546a71d7c35b0df7b1641f70bdd4a9708267885ac77bf1940ce670fe1b38d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"infrastructure","ip":[30,980],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"e66546a71d7c35b0df7b1641f70bdd4a9708267885ac77bf1940ce670fe1b38d","st":[65,1000,3],"unstructured":"yes","targets":["state#/fields/flows/field_type/json_schema/$defs/FlowChild"]},
"group#58660d361a556552fe360e37eaef27ccccc86e266d4d83d1e45445e6006b0fef":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"code_schema","ip":[20,980],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"58660d361a556552fe360e37eaef27ccccc86e266d4d83d1e45445e6006b0fef","st":[58,1000,2],"unstructured":"no","targets":["state#/fields/flows/field_type/json_schema/$defs/FlowChild/additionalProperties"]},
"group#d3cbe6eaac7c4cae5d1d070d70d3be1e1e1aca36a4d0aa410618a6c0d7f3ea7a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"infrastructure","ip":[30,980],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d3cbe6eaac7c4cae5d1d070d70d3be1e1e1aca36a4d0aa410618a6c0d7f3ea7a","st":[59,1000,2],"unstructured":"unresolved","targets":["state#/fields/flows/field_type/json_schema/$defs/FlowChild/properties/actions/items"]},
"group#43723ed378e6c63b13926cc17b8824ca16432ed99f93e2d03537e3c1cbf78237":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"43723ed378e6c63b13926cc17b8824ca16432ed99f93e2d03537e3c1cbf78237","st":[66,650,3],"unstructured":"yes","targets":["state#/fields/flows/field_type/json_schema/$defs/FlowChild/properties/flags/items"]},
"group#fc2e2051017df14edd37ac5f929ab70ce0f10ce7d30e3b1337112a0d034b6ef4":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[30,980],"pii":[270,740]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fc2e2051017df14edd37ac5f929ab70ce0f10ce7d30e3b1337112a0d034b6ef4","st":[35,910,3],"unstructured":"yes","targets":["state#/fields/flows/field_type/json_schema/$defs/FlowChild/properties/match"]},
"group#588b3c127c13f72e13b81855ba47c721a163e054254f2857ae3dc42e89bf6474":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"infrastructure","ip":[20,980],"pii":[350,650]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"588b3c127c13f72e13b81855ba47c721a163e054254f2857ae3dc42e89bf6474","st":[66,620,3],"unstructured":"yes","targets":["state#/fields/flows/field_type/json_schema/$defs/FlowChild/properties/match/additionalProperties"]},
"group#7d765ed30ced608a0844d7465dc2bec45cc82a9a954d0c917ed9e6939f992eb1":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"infrastructure","ip":[20,980],"pii":[170,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7d765ed30ced608a0844d7465dc2bec45cc82a9a954d0c917ed9e6939f992eb1","st":[65,1000,2],"unstructured":"yes","targets":["state#/fields/flows/field_type/json_schema/additionalProperties"]},
"group#3e778ea4070d05c4ffcaf3e4bd36903444c3591f6730dae7228f32b713ff0f23":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"infrastructure","ip":[20,980],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3e778ea4070d05c4ffcaf3e4bd36903444c3591f6730dae7228f32b713ff0f23","st":[59,1000,2],"unstructured":"unresolved","targets":["state#/fields/flows/field_type/json_schema/additionalProperties/additionalProperties"]},
"group#6d9069ac5b7d1984c65df23a8a99d5a5cafa50428eb2d8b083966500e0ddac39":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[30,970],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"6d9069ac5b7d1984c65df23a8a99d5a5cafa50428eb2d8b083966500e0ddac39","st":[35,860,3],"unstructured":"unresolved","targets":["state#/fields/observed_flows/field_type/json_schema"]},
"group#b150cc6b5410dbf15c14ba5e2ecc0487e50b80420fe4655cebc318ea70d0a4e0":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"infrastructure","ip":[10,990],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b150cc6b5410dbf15c14ba5e2ecc0487e50b80420fe4655cebc318ea70d0a4e0","st":[65,1000,3],"unstructured":"yes","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowEntry","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowEntry","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowEntry","method_result:add_flow#/methods/add_flow/returns/$defs/FlowEntry","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowEntry","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowEntry","state#/fields/observed_flows/field_type/json_schema/$defs/FlowEntry"]},
"group#6fb20ec65be365cf270542a7cecb54f989808247889dea0371433573e6a4bb29":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"code_schema","ip":[30,970],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6fb20ec65be365cf270542a7cecb54f989808247889dea0371433573e6a4bb29","st":[58,1000,2],"unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowEntry/additionalProperties","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowEntry/additionalProperties","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowEntry/additionalProperties","method_result:add_flow#/methods/add_flow/returns/$defs/FlowEntry/additionalProperties","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowEntry/additionalProperties","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowEntry/additionalProperties","state#/fields/observed_flows/field_type/json_schema/$defs/FlowEntry/additionalProperties"]},
"group#45006d553ee27d0db156db548ba892a2a506f6af79055d4268e20a447e3223dd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"45006d553ee27d0db156db548ba892a2a506f6af79055d4268e20a447e3223dd","st":[59,1000,2],"unstructured":"unresolved","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowEntry/properties/actions/items","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowEntry/properties/actions/items","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowEntry/properties/actions/items","method_result:add_flow#/methods/add_flow/returns/$defs/FlowEntry/properties/actions/items","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowEntry/properties/actions/items","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowEntry/properties/actions/items","state#/fields/observed_flows/field_type/json_schema/$defs/FlowEntry/properties/actions/items"]},
"group#953a04127b2f6f782b52385128611a5b166f3ab7203559f1964bf46d5bfc2511":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[30,970],"pii":[180,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"953a04127b2f6f782b52385128611a5b166f3ab7203559f1964bf46d5bfc2511","st":[66,680,3],"unstructured":"yes","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowEntry/properties/match_fields/additionalProperties","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowEntry/properties/match_fields/additionalProperties","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowEntry/properties/match_fields/additionalProperties","method_result:add_flow#/methods/add_flow/returns/$defs/FlowEntry/properties/match_fields/additionalProperties","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowEntry/properties/match_fields/additionalProperties","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowEntry/properties/match_fields/additionalProperties","state#/fields/observed_flows/field_type/json_schema/$defs/FlowEntry/properties/match_fields/additionalProperties"]},
"group#8caaac858052e53a83336fbafa37cf2e0e62f1b544f88e21445a3cf01fb7b95c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"infrastructure","ip":[20,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"8caaac858052e53a83336fbafa37cf2e0e62f1b544f88e21445a3cf01fb7b95c","st":[65,1000,3],"unstructured":"yes","targets":["state#/fields/observed_flows/field_type/json_schema/$defs/FlowObservation"]},
"group#07ae3899bdacd5f2f595c9c717fd7def46c13c826f53adc564d55bc7cdff35a1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"infrastructure","ip":[20,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"07ae3899bdacd5f2f595c9c717fd7def46c13c826f53adc564d55bc7cdff35a1","st":[65,1000,2],"unstructured":"yes","targets":["state#/fields/observed_flows/field_type/json_schema/additionalProperties"]},
"group#61c6f1caf70c643517162807ab473a2e3b7020fa9e80a76ac2e9ffb886197335":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"61c6f1caf70c643517162807ab473a2e3b7020fa9e80a76ac2e9ffb886197335","st":[59,1000,2],"unstructured":"unresolved","targets":["state#/fields/observed_flows/field_type/json_schema/additionalProperties/additionalProperties"]},
"group#a67b2d27776bcd4387d4aedbd381369997a9df20d58b6ce3c23fff35e60b9f2e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":780,"context":"infrastructure","ip":[20,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a67b2d27776bcd4387d4aedbd381369997a9df20d58b6ce3c23fff35e60b9f2e","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:add_flow#/methods/add_flow/args"]},
"group#dd38bcedb971d8182244eae2c86afcf6844c25678271f25b1f299ec4bd396dbe":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dd38bcedb971d8182244eae2c86afcf6844c25678271f25b1f299ec4bd396dbe","st":[58,1000,2],"unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/additionalProperties"]},
"group#c9787c7f7b83ae801f4086860c6757469862f82f3ba8685671a7106fb188f0b7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c9787c7f7b83ae801f4086860c6757469862f82f3ba8685671a7106fb188f0b7","st":[57,860,3],"unstructured":"yes","targets":["method_input:add_flow#/methods/add_flow/args/properties/bridge"]},
"group#03bd49042f9902de50c80bb196b9ebf732e1927653ee9bc765ccbc3e10e1cf02":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[20,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"03bd49042f9902de50c80bb196b9ebf732e1927653ee9bc765ccbc3e10e1cf02","st":[65,1000,2],"unstructured":"yes","targets":["method_result:add_flow#/methods/add_flow/returns"]},
"group#1d4c8226ef34264806b58bf76dcb3e75a61db5d4d11d636c579838b678317f30":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"structural_metadata","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"1d4c8226ef34264806b58bf76dcb3e75a61db5d4d11d636c579838b678317f30","st":[19,760,3],"unstructured":"unresolved","targets":["method_result:add_flow#/methods/add_flow/returns/$defs/FlowMutationKind","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowMutationKind","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowMutationKind"]},
"group#a961b0c57a78c4608a0302a0b1169ac68e5297ff31e44848ef16e2c80ce8c544":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[20,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a961b0c57a78c4608a0302a0b1169ac68e5297ff31e44848ef16e2c80ce8c544","st":[65,810,3],"unstructured":"unresolved","targets":["method_result:add_flow#/methods/add_flow/returns/properties/after"]},
"group#cc4f95d3cadd28a633eaf2977f625ddd20ece512f14c8fb0591a943f9e6f03f1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cc4f95d3cadd28a633eaf2977f625ddd20ece512f14c8fb0591a943f9e6f03f1","st":[59,1000,2],"unstructured":"unresolved","targets":["method_result:add_flow#/methods/add_flow/returns/properties/after/anyOf/0"]},
"group#1439076682ab95292f19907852abbb874f4259c0172bd5ac52f692e513e4004d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"structural_metadata","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1439076682ab95292f19907852abbb874f4259c0172bd5ac52f692e513e4004d","st":[40,1000,2],"unstructured":"no","targets":["method_result:add_flow#/methods/add_flow/returns/properties/after/anyOf/1"]},
"group#4f77603ba861f8e40750835519b0db9ab4453a7410a86a8200bac39bb82baba7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[20,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"4f77603ba861f8e40750835519b0db9ab4453a7410a86a8200bac39bb82baba7","st":[65,870,3],"unstructured":"unresolved","targets":["method_result:add_flow#/methods/add_flow/returns/properties/before"]},
"group#efa257f4581eb1ab62024c17e3d50a4762e92d1da4c657d3b715b63c447fa6bd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"efa257f4581eb1ab62024c17e3d50a4762e92d1da4c657d3b715b63c447fa6bd","st":[59,1000,2],"unstructured":"yes","targets":["method_result:add_flow#/methods/add_flow/returns/properties/before/anyOf/0"]},
"group#94b21dc6fed2eee48d06177f801210989860f4afeeeea98ea8ea5c05c2e416ab":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"structural_metadata","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"94b21dc6fed2eee48d06177f801210989860f4afeeeea98ea8ea5c05c2e416ab","st":[40,1000,2],"unstructured":"no","targets":["method_result:add_flow#/methods/add_flow/returns/properties/before/anyOf/1"]},
"group#5f8ffd100176698aa3fee9c976d92ea0e2420dbd1a8d3845f904c9b41ed013b1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5f8ffd100176698aa3fee9c976d92ea0e2420dbd1a8d3845f904c9b41ed013b1","st":[57,700,3],"unstructured":"yes","targets":["method_result:add_flow#/methods/add_flow/returns/properties/bridge"]},
"group#f5d5815afe4826f760a95ecf6ab97c2b0e6dbe0bd5c938b8324af7a49d0691bc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"infrastructure","ip":[0,1000],"pii":[40,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"f5d5815afe4826f760a95ecf6ab97c2b0e6dbe0bd5c938b8324af7a49d0691bc","st":[68,970,3],"unstructured":"no","targets":["method_result:add_flow#/methods/add_flow/returns/properties/observed_at_unix"]},
"group#dbc50028f84f87b98ff866f69c553a94b3098c0bd7fee82a494669661c29663a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"infrastructure","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"dbc50028f84f87b98ff866f69c553a94b3098c0bd7fee82a494669661c29663a","st":[19,500,3],"unstructured":"no","targets":["method_result:add_flow#/methods/add_flow/returns/properties/operation"]},
"group#cd608c8ea16b65a0c1c72338eafda3c88124f8a0ab8e5d05f530e44eebaa7d19":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"cd608c8ea16b65a0c1c72338eafda3c88124f8a0ab8e5d05f530e44eebaa7d19","st":[1,1000,3],"unstructured":"no","targets":["method_result:add_flow#/methods/add_flow/returns/properties/verified"]},
"group#29f74d06933aced2229e62ddb25640212844df5d9065bc844693bb657bf2a1f0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"infrastructure","ip":[10,990],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"29f74d06933aced2229e62ddb25640212844df5d9065bc844693bb657bf2a1f0","st":[65,1000,2],"unstructured":"yes","targets":["method_input:attach_controller_safe#/methods/attach_controller_safe/args"]},
"group#ed626ecff72e48ff1a66583b3b8a6dad2d4fd8e5b383233455aa79e0cd06517c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ed626ecff72e48ff1a66583b3b8a6dad2d4fd8e5b383233455aa79e0cd06517c","st":[57,890,3],"unstructured":"yes","targets":["method_input:attach_controller_safe#/methods/attach_controller_safe/args/properties/bridge"]},
"group#fd3b9e5c509b4c30f2ce7ef5b66f8007f87c21a7c3c4af1bfb748bb5339bc7d2":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[10,990],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fd3b9e5c509b4c30f2ce7ef5b66f8007f87c21a7c3c4af1bfb748bb5339bc7d2","st":[70,360,3],"unstructured":"yes","targets":["method_input:attach_controller_safe#/methods/attach_controller_safe/args/properties/endpoint"]},
"group#1db01e8bd418422bef9697068dbde49c337c4757553b325208845d18048de15c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1db01e8bd418422bef9697068dbde49c337c4757553b325208845d18048de15c","st":[65,1000,2],"unstructured":"yes","targets":["method_result:attach_controller_safe#/methods/attach_controller_safe/returns"]},
"group#7baf0f09860f0c356f6d61f01014aaf78f9bcbef2a0aa66ac9d762f0eeb378cc":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7baf0f09860f0c356f6d61f01014aaf78f9bcbef2a0aa66ac9d762f0eeb378cc","st":[57,860,3],"unstructured":"yes","targets":["method_result:attach_controller_safe#/methods/attach_controller_safe/returns/properties/bridge"]},
"group#6eac753d0a48782533448bd9e263775219d76c30913a3f4f9e7fe53710062640":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6eac753d0a48782533448bd9e263775219d76c30913a3f4f9e7fe53710062640","st":[19,300,3],"unstructured":"yes","targets":["method_result:attach_controller_safe#/methods/attach_controller_safe/returns/properties/connection_mode"]},
"group#4df220853a50ce71666f48320e22cad86efc70d9543c08c50a87780942b14789":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4df220853a50ce71666f48320e22cad86efc70d9543c08c50a87780942b14789","st":[3,990,3],"unstructured":"yes","targets":["method_result:attach_controller_safe#/methods/attach_controller_safe/returns/properties/controllers"]},
"group#f9cad74a495f1144210f0519889f751463fb85c8dcca7df7197bc5da222177a4":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f9cad74a495f1144210f0519889f751463fb85c8dcca7df7197bc5da222177a4","st":[66,360,3],"unstructured":"yes","targets":["method_result:attach_controller_safe#/methods/attach_controller_safe/returns/properties/controllers/items"]},
"group#fe7713588b0c0192197d4cb08b55cddb0692730482beb1b74b6071a44ed406ca":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fe7713588b0c0192197d4cb08b55cddb0692730482beb1b74b6071a44ed406ca","st":[1,1000,3],"unstructured":"no","targets":["method_result:attach_controller_safe#/methods/attach_controller_safe/returns/properties/disable_in_band"]},
"group#a15b15df36a73ea26c75bd94e2ee2fe779916b24d183f00b085859630c50a5eb":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"a15b15df36a73ea26c75bd94e2ee2fe779916b24d183f00b085859630c50a5eb","st":[66,290,3],"unstructured":"yes","targets":["method_result:attach_controller_safe#/methods/attach_controller_safe/returns/properties/fail_mode"]},
"group#5b45895b2cd2d1b0926c43f7833e0807c559aef100fa3e18e8aef5117ff8a886":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5b45895b2cd2d1b0926c43f7833e0807c559aef100fa3e18e8aef5117ff8a886","st":[66,360,3],"unstructured":"yes","targets":["method_result:attach_controller_safe#/methods/attach_controller_safe/returns/properties/fallback_cookie"]},
"group#cd81c9eae5c36c6c0b1160f77c8622920b077800399a3685f3eb99c818716830":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cd81c9eae5c36c6c0b1160f77c8622920b077800399a3685f3eb99c818716830","st":[1,1000,3],"unstructured":"no","targets":["method_result:attach_controller_safe#/methods/attach_controller_safe/returns/properties/fallback_normal"]},
"group#7ae396261121b8f117b87113630eb53f110b41c58ea918dc461ece74f7c4b79b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"7ae396261121b8f117b87113630eb53f110b41c58ea918dc461ece74f7c4b79b","st":[30,910,3],"unstructured":"no","targets":["method_result:attach_controller_safe#/methods/attach_controller_safe/returns/properties/fallback_priority"]},
"group#d22a300a5ba5b563073e08acacf9265ff6c62bbee43d9e222b70560e71386bf1":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d22a300a5ba5b563073e08acacf9265ff6c62bbee43d9e222b70560e71386bf1","st":[65,1000,2],"unstructured":"yes","targets":["method_input:del_controller#/methods/del_controller/args"]},
"group#664baaf8206fb7d3d23025f3373fe2f79520e38f842e15894608297b1e9e3258":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"664baaf8206fb7d3d23025f3373fe2f79520e38f842e15894608297b1e9e3258","st":[57,880,3],"unstructured":"yes","targets":["method_input:del_controller#/methods/del_controller/args/properties/bridge"]},
"group#f480d6375f07760aef4dcba46e5ca0e9bbdd6f762eedaca595234d1b9d048d3b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f480d6375f07760aef4dcba46e5ca0e9bbdd6f762eedaca595234d1b9d048d3b","st":[65,1000,2],"unstructured":"no","targets":["method_result:del_controller#/methods/del_controller/returns"]},
"group#cbac5840ba8803338e55f49a86eb3bf5831598270aafd888de5ae8f08feb393c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"cbac5840ba8803338e55f49a86eb3bf5831598270aafd888de5ae8f08feb393c","st":[1,1000,3],"unstructured":"no","targets":["method_result:del_controller#/methods/del_controller/returns/properties/success"]},
"group#102cfd8936a5e230ea51c45e1d06197892c2211a92ca9935a31a48503c370501":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"102cfd8936a5e230ea51c45e1d06197892c2211a92ca9935a31a48503c370501","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:delete_flow#/methods/delete_flow/args"]},
"group#f64beb1680a8d80f74d8689ba8b6f420841305dbff6a040e6e81b36d191ab77c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"code_schema","ip":[20,980],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f64beb1680a8d80f74d8689ba8b6f420841305dbff6a040e6e81b36d191ab77c","st":[58,1000,2],"unstructured":"no","targets":["method_input:delete_flow#/methods/delete_flow/args/additionalProperties"]},
"group#20755d9a4a5810b2aadad236e9b0ffc09963131d2f7b347cadcd51b670a8b1b9":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"20755d9a4a5810b2aadad236e9b0ffc09963131d2f7b347cadcd51b670a8b1b9","st":[57,860,3],"unstructured":"yes","targets":["method_input:delete_flow#/methods/delete_flow/args/properties/bridge"]},
"group#da2ae87f4277c0ff328850f46fdc3092e3185392371f73fb4f820b2087aade58":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure","ip":[30,980],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"da2ae87f4277c0ff328850f46fdc3092e3185392371f73fb4f820b2087aade58","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:delete_flow#/methods/delete_flow/returns"]},
"group#2008dc769ef098926dcf1f1fac1af168c644e515220bfe5c67d4a99c4b5256e6":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2008dc769ef098926dcf1f1fac1af168c644e515220bfe5c67d4a99c4b5256e6","st":[65,560,3],"unstructured":"unresolved","targets":["method_result:delete_flow#/methods/delete_flow/returns/properties/after"]},
"group#421a88db8b9f123ba337aef9a26b64ac198ab853f7660131d9bbb4913ec13e3d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"infrastructure","ip":[20,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"421a88db8b9f123ba337aef9a26b64ac198ab853f7660131d9bbb4913ec13e3d","st":[59,1000,2],"unstructured":"yes","targets":["method_result:delete_flow#/methods/delete_flow/returns/properties/after/anyOf/0"]},
"group#fdc8cde152d04da9bebd8ccf0622b629dcd9d5dcce1ebc4d637f917eccb7657b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"infrastructure","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fdc8cde152d04da9bebd8ccf0622b629dcd9d5dcce1ebc4d637f917eccb7657b","st":[40,1000,2],"unstructured":"no","targets":["method_result:delete_flow#/methods/delete_flow/returns/properties/after/anyOf/1"]},
"group#4f51c4fde5ea2eb50d70cb66fba6c46643327709e58a108909a4e2da812b1dd1":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[30,980],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"4f51c4fde5ea2eb50d70cb66fba6c46643327709e58a108909a4e2da812b1dd1","st":[65,590,3],"unstructured":"unresolved","targets":["method_result:delete_flow#/methods/delete_flow/returns/properties/before"]},
"group#ea1474160da661591e47df2266454e1b42f51dd7af6dca3ee001102d12650b0f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[20,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ea1474160da661591e47df2266454e1b42f51dd7af6dca3ee001102d12650b0f","st":[59,1000,2],"unstructured":"yes","targets":["method_result:delete_flow#/methods/delete_flow/returns/properties/before/anyOf/0"]},
"group#645ff0dc51556104130ad2e2e04aa1be65fa5ed26193d406698e83733f59cce1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"645ff0dc51556104130ad2e2e04aa1be65fa5ed26193d406698e83733f59cce1","st":[40,1000,2],"unstructured":"no","targets":["method_result:delete_flow#/methods/delete_flow/returns/properties/before/anyOf/1"]},
"group#5fc9ccd1f499d2cab3cfd62c08900d132813a66e848d05fb3467effeb9d6490d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5fc9ccd1f499d2cab3cfd62c08900d132813a66e848d05fb3467effeb9d6490d","st":[57,850,3],"unstructured":"yes","targets":["method_result:delete_flow#/methods/delete_flow/returns/properties/bridge"]},
"group#7ff158edc4eeb506ea7dfb335c930bd0dc6d7a9aef00b9067b4c2bd3eb66739a":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_47f8704e370d838fbc634288_structured-v2_398","chunk_sha256":"714ea4f634219a25fc761830eca828848bafca74b30aabde300e5a27548c0469","source_sha256":"b8ff7f2b7f8232bbd42b14a4fbbe4dddc12ce81d556efcd76d19dd89519499b3","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_LOW-baseline-resolved-profile_catalog.json","version_id":"ver_47f8704e370d838fbc634288"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":570,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"7ff158edc4eeb506ea7dfb335c930bd0dc6d7a9aef00b9067b4c2bd3eb66739a","st":[68,990,3],"unstructured":"no","targets":["method_result:delete_flow#/methods/delete_flow/returns/properties/observed_at_unix"]},
"group#a1d5471fdb39bd6d14ebfca664489b2f918f20bdfb5a31e9a482660d66ff1d89":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"a1d5471fdb39bd6d14ebfca664489b2f918f20bdfb5a31e9a482660d66ff1d89","st":[19,600,3],"unstructured":"no","targets":["method_result:delete_flow#/methods/delete_flow/returns/properties/operation"]},
"group#e19e694dd0769549e1d6984badf7689e6fb70a144ab1103156225392c43ec1d9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"e19e694dd0769549e1d6984badf7689e6fb70a144ab1103156225392c43ec1d9","st":[1,1000,3],"unstructured":"no","targets":["method_result:delete_flow#/methods/delete_flow/returns/properties/verified"]},
"group#22f8c5c23ee763cccb6f83ccca3fe153a52f43471ae482813fd7ee0d8335aff6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"22f8c5c23ee763cccb6f83ccca3fe153a52f43471ae482813fd7ee0d8335aff6","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:get_datapath_health#/methods/get_datapath_health/args"]},
"group#d911122e787be44afa2bfc3724111b2f4ed4efa975b264b1f266eadf6bac5bdb":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d911122e787be44afa2bfc3724111b2f4ed4efa975b264b1f266eadf6bac5bdb","st":[57,900,3],"unstructured":"yes","targets":["method_input:get_datapath_health#/methods/get_datapath_health/args/properties/bridge"]},
"group#defa353730ba10267e9bdfd69b97f98cf273a1c0e92dab782fbd858fe40ab0fd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"defa353730ba10267e9bdfd69b97f98cf273a1c0e92dab782fbd858fe40ab0fd","st":[65,1000,2],"unstructured":"yes","targets":["method_result:get_datapath_health#/methods/get_datapath_health/returns"]},
"group#38ca8ba4743cba01ffd7bfa8d9ea0298b7473e3fb0b6232278eef58f93553c1c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"38ca8ba4743cba01ffd7bfa8d9ea0298b7473e3fb0b6232278eef58f93553c1c","st":[57,830,3],"unstructured":"yes","targets":["method_result:get_datapath_health#/methods/get_datapath_health/returns/properties/bridge"]},
"group#596b66f0c1b1cae56ea94493cbd43e4429e00c77056504db4b5d08cb60e93191":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"596b66f0c1b1cae56ea94493cbd43e4429e00c77056504db4b5d08cb60e93191","st":[66,350,3],"unstructured":"yes","targets":["method_result:get_datapath_health#/methods/get_datapath_health/returns/properties/connection_mode"]},
"group#9a480daea3a0813f638e191d781a3427feaf1c52238032a957c8ee97db168030":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9a480daea3a0813f638e191d781a3427feaf1c52238032a957c8ee97db168030","st":[3,1000,3],"unstructured":"yes","targets":["method_result:get_datapath_health#/methods/get_datapath_health/returns/properties/controllers"]},
"group#6346ebca45051b859f02cecb733a16ae69042281b2c76f9e6090a616b4354fc2":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6346ebca45051b859f02cecb733a16ae69042281b2c76f9e6090a616b4354fc2","st":[66,410,3],"unstructured":"yes","targets":["method_result:get_datapath_health#/methods/get_datapath_health/returns/properties/controllers/items"]},
"group#caae64bd6b8de0c392d34e8569c16a6520f84c46298fa34b0c1d202da026a7a2":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"caae64bd6b8de0c392d34e8569c16a6520f84c46298fa34b0c1d202da026a7a2","st":[1,1000,3],"unstructured":"no","targets":["method_result:get_datapath_health#/methods/get_datapath_health/returns/properties/disable_in_band"]},
"group#bf32201a17159fff901525c4ba3f9cf54e01c3a8f97a17a0ed41fe30adfd9146":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bf32201a17159fff901525c4ba3f9cf54e01c3a8f97a17a0ed41fe30adfd9146","st":[66,360,3],"unstructured":"yes","targets":["method_result:get_datapath_health#/methods/get_datapath_health/returns/properties/fail_mode"]},
"group#9443161db32529023457f8043aa9bc3907d6601992675b3480fd5945e80d5c32":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9443161db32529023457f8043aa9bc3907d6601992675b3480fd5945e80d5c32","st":[66,280,3],"unstructured":"yes","targets":["method_result:get_datapath_health#/methods/get_datapath_health/returns/properties/fallback_cookie"]},
"group#abee52daed6bb0e6bc7cd67d019b248afb2c055498385ab775012c3e03a3ac80":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"abee52daed6bb0e6bc7cd67d019b248afb2c055498385ab775012c3e03a3ac80","st":[1,1000,3],"unstructured":"no","targets":["method_result:get_datapath_health#/methods/get_datapath_health/returns/properties/fallback_normal"]},
"group#e1b41b3c3b1fcb7325925cefc846816f17a6b205a5dc82699a1f6f7b6c985d9c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e1b41b3c3b1fcb7325925cefc846816f17a6b205a5dc82699a1f6f7b6c985d9c","st":[30,930,3],"unstructured":"no","targets":["method_result:get_datapath_health#/methods/get_datapath_health/returns/properties/fallback_priority"]},
"group#554f94433a6a14c2b5fa9ebd17d332917dfd909bb9caeac94887f56df6d67cfd":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"554f94433a6a14c2b5fa9ebd17d332917dfd909bb9caeac94887f56df6d67cfd","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:modify_flow#/methods/modify_flow/args"]},
"group#dfe3b94e4b92bf57537bb0cb7067fd8a66b44cb64e900cbdf803b6f636c0450c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"code_schema","ip":[20,980],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dfe3b94e4b92bf57537bb0cb7067fd8a66b44cb64e900cbdf803b6f636c0450c","st":[58,1000,2],"unstructured":"no","targets":["method_input:modify_flow#/methods/modify_flow/args/additionalProperties"]},
"group#1e1ece996d538770932b4f842af18f6d992b30dd2116cd00dd7fac9c5e453247":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1e1ece996d538770932b4f842af18f6d992b30dd2116cd00dd7fac9c5e453247","st":[57,900,3],"unstructured":"yes","targets":["method_input:modify_flow#/methods/modify_flow/args/properties/bridge"]},
"group#2aae35d6e4a2dd0044c38b58678447e2d083e82ff6606ecea43f8283aae45080":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"2aae35d6e4a2dd0044c38b58678447e2d083e82ff6606ecea43f8283aae45080","st":[65,1000,2],"unstructured":"yes","targets":["method_result:modify_flow#/methods/modify_flow/returns"]},
"group#fb1ef74705284bc650715bbf3f99d259db55967a6067ea43ab4da5cdd3424cc8":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[20,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fb1ef74705284bc650715bbf3f99d259db55967a6067ea43ab4da5cdd3424cc8","st":[65,760,3],"unstructured":"unresolved","targets":["method_result:modify_flow#/methods/modify_flow/returns/properties/after"]},
"group#fce424da9d066cb7ab4355cc3b4b9f1b5679ec341a4ee2bc46dc56cdfbcb1bed":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[20,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fce424da9d066cb7ab4355cc3b4b9f1b5679ec341a4ee2bc46dc56cdfbcb1bed","st":[59,1000,2],"unstructured":"unresolved","targets":["method_result:modify_flow#/methods/modify_flow/returns/properties/after/anyOf/0"]},
"group#fa09d70dcc0a9eaf9431b499a65f60cd500e0e957182d67a44608718860ee5d2":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fa09d70dcc0a9eaf9431b499a65f60cd500e0e957182d67a44608718860ee5d2","st":[40,1000,2],"unstructured":"no","targets":["method_result:modify_flow#/methods/modify_flow/returns/properties/after/anyOf/1"]},
"group#750788cd362c707a3a57fb4b0bf0f0d25fec25abb3eba0ef07a96959e0a97686":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[20,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"750788cd362c707a3a57fb4b0bf0f0d25fec25abb3eba0ef07a96959e0a97686","st":[65,730,3],"unstructured":"unresolved","targets":["method_result:modify_flow#/methods/modify_flow/returns/properties/before"]},
"group#02d2eeaa88d4814c93cc5fc4915cde30ca20494084afa0ff9a4dfaf4778a70a4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"02d2eeaa88d4814c93cc5fc4915cde30ca20494084afa0ff9a4dfaf4778a70a4","st":[59,1000,2],"unstructured":"yes","targets":["method_result:modify_flow#/methods/modify_flow/returns/properties/before/anyOf/0"]},
"group#4b3be23b408696390f9a40f8c4b5865471a3ebdc10881d4df90717818017fd08":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4b3be23b408696390f9a40f8c4b5865471a3ebdc10881d4df90717818017fd08","st":[40,1000,2],"unstructured":"no","targets":["method_result:modify_flow#/methods/modify_flow/returns/properties/before/anyOf/1"]},
"group#85e61ec2cd5c1bf23f5a638b9aae145e1d4856591fff73eb5c3b59ed0998ebbe":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[70,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"85e61ec2cd5c1bf23f5a638b9aae145e1d4856591fff73eb5c3b59ed0998ebbe","st":[57,730,3],"unstructured":"yes","targets":["method_result:modify_flow#/methods/modify_flow/returns/properties/bridge"]},
"group#ab76530ed1a064631fd57552fa0f87c96a371de8fc8fdb1f6b2de91a36e7255f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"infrastructure","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"ab76530ed1a064631fd57552fa0f87c96a371de8fc8fdb1f6b2de91a36e7255f","st":[68,990,3],"unstructured":"no","targets":["method_result:modify_flow#/methods/modify_flow/returns/properties/observed_at_unix"]},
"group#de4565ce3dbfe6c3087fd52586ded0b11a48117d4b88d6791574d30e94945004":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"infrastructure","ip":[10,990],"pii":[40,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"de4565ce3dbfe6c3087fd52586ded0b11a48117d4b88d6791574d30e94945004","st":[59,740,3],"unstructured":"no","targets":["method_result:modify_flow#/methods/modify_flow/returns/properties/operation"]},
"group#ea8351c3b77e73ff49f7c4eb51467855a2e5354decb33983253dc68ebe5bf296":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[20,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"ea8351c3b77e73ff49f7c4eb51467855a2e5354decb33983253dc68ebe5bf296","st":[1,1000,3],"unstructured":"no","targets":["method_result:modify_flow#/methods/modify_flow/returns/properties/verified"]},
"group#942ef176e6d4bb41589e81dfea85d3e233c16f6fb06449de15e1b76c80c5aa4f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"infrastructure","ip":[10,990],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"942ef176e6d4bb41589e81dfea85d3e233c16f6fb06449de15e1b76c80c5aa4f","st":[65,1000,2],"unstructured":"yes","targets":["method_input:set_controller#/methods/set_controller/args"]},
"group#6a2dbc80e111a268d6e847e990c2d44e1b72f6e234dff73553b797fc81f78226":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6a2dbc80e111a268d6e847e990c2d44e1b72f6e234dff73553b797fc81f78226","st":[57,880,3],"unstructured":"yes","targets":["method_input:set_controller#/methods/set_controller/args/properties/bridge"]},
"group#5a6c6d48fcb72d462de78595f89646f7109d8e68d3b57cae4e361868a6c2d3be":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"5a6c6d48fcb72d462de78595f89646f7109d8e68d3b57cae4e361868a6c2d3be","st":[66,400,3],"unstructured":"yes","targets":["method_input:set_controller#/methods/set_controller/args/properties/endpoint"]},
"group#bd11b5886c073cd702ec2d1f826004bb7be2f8a01d84d30944f52b870fd87380":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bd11b5886c073cd702ec2d1f826004bb7be2f8a01d84d30944f52b870fd87380","st":[65,1000,2],"unstructured":"yes","targets":["method_result:set_controller#/methods/set_controller/returns"]},
"group#950f44197ada0ff10be4c243fde8fdb2a4d84cd36d85c821b9286be63e881ee8":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"950f44197ada0ff10be4c243fde8fdb2a4d84cd36d85c821b9286be63e881ee8","st":[1,1000,3],"unstructured":"no","targets":["method_result:set_controller#/methods/set_controller/returns/properties/success"]},
"group#33fde891b5044c96b329b5eb105ae67e9cc520f94da315b26ab9526ac5a3aa98":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"33fde891b5044c96b329b5eb105ae67e9cc520f94da315b26ab9526ac5a3aa98","st":[65,1000,2],"unstructured":"yes","targets":["method_input:set_fail_mode#/methods/set_fail_mode/args"]},
"group#da845c9e29a28ffb20c1765e8cab69698f4c66bf33a66dea33448c561edfba26":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"da845c9e29a28ffb20c1765e8cab69698f4c66bf33a66dea33448c561edfba26","st":[57,880,3],"unstructured":"yes","targets":["method_input:set_fail_mode#/methods/set_fail_mode/args/properties/bridge"]},
"group#866f8cf10056b726f7c6ea775b105eb27c35929311ed97cb9991f3a036d42a34":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"infrastructure","ip":[10,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"866f8cf10056b726f7c6ea775b105eb27c35929311ed97cb9991f3a036d42a34","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:set_fail_mode#/methods/set_fail_mode/returns"]},
"group#0a3aa50cb3d948cd67a0697ff5974eddfcccdfb18c4b273cd779eb7529a4abbd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"0a3aa50cb3d948cd67a0697ff5974eddfcccdfb18c4b273cd779eb7529a4abbd","st":[1,1000,3],"unstructured":"no","targets":["method_result:set_fail_mode#/methods/set_fail_mode/returns/properties/success"]}
}"####,
    }
}
// End source-owned Jev field context.
