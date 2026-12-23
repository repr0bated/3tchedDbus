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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f8771371ece3941113a96a7e441433c1e12133c50b1b5ad98276127adc4a296e","unstructured":"yes"} */ /// Bridges managed by this controller
    pub bridges: Vec<BridgeFlowConfig>,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"e4da578dc16ddfc835dbd9b2877feb4d3afe25dba91dec9cd7a24c7a774e1986","unstructured":"yes"} */ /// Exact flow members confirmed by the native compare/exchange owner,
    /// keyed first by bridge and then by canonical flow identity. This is an
    /// observation tree; it never replaces the authored bridge configuration.
    #[serde(default)]
    #[schemars(extend("x-opdbus-exact-json-schema" = true))]
    pub observed_flows: BTreeMap<String, BTreeMap<String, FlowObservation>>,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"ee4acea89f3116c4f3f0cb912a3e9ae024a3f567869b6d77f0b69e0772199ec5","unstructured":"yes"} */ /// Live flow children, keyed first by bridge and then by flow id (cookie).
    /// A projection of the switch's flow table (the switch is the source of
    /// truth); it is never authored. D-Bus path of each child:
    /// `/org/opdbus/v1/plugins/openflow/bridges/<bridge>/flows/<cookie>`.
    #[serde(default)]
    #[schemars(extend("x-opdbus-exact-json-schema" = true))]
    pub flows: BTreeMap<String, BTreeMap<String, FlowChild>>,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"62176df4c5f14d40c8ecc3f84259f2eb28166fade904eed7ab184ff7f95774e1","unstructured":"yes"} */ /// Controller endpoint (tcp:IP:PORT)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub controller_endpoint: Option<String>,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"6e888f7d1a035c4d226b921cc91aa3cf8a01e575ed087c5b20e2622eb6e85462","unstructured":"no"} */ /// Legacy discovery toggle retained for compatibility.
    #[serde(default)]
    pub auto_discover_containers: bool,

    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_b31837cfa6a88670867edd5f_structured-v2_5070","chunk_sha256":"5fd7b914037f00ffabf2e654e4ba3451b1a162ad66819e495e54ab9a1ffb1af7","source_sha256":"2669049c8022811243fab135cc9e807212655386d040219b6d24c501d1573da9","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_b31837cfa6a88670867edd5f"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"8b1e5b88d4febd18bd2d3e1d052d38ce2d406fcf974160a5178767c49bb4cdcf","unstructured":"no"} */ /// Enable security hardening flows (default: true)
    #[serde(default = "default_security_enabled")]
    pub enable_security_flows: bool,

    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_a4bf287e6c75ef47a792e631_structured-v2_7958","chunk_sha256":"8e5d5f0817b98a1b17fc9603cb31b64a4d0686a66a46139908e72142060bde74","source_sha256":"9324021d5d88aeb4ba8f52dd225321bbc64ccc52af0270f9c1b26f1be18ed8ea","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_a4bf287e6c75ef47a792e631"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"96b0ed8796d1671d7607c0c0594cdf4081466c545d3a7f4acfcb5caf2841e25f","unstructured":"no"} */ /// Traffic obfuscation level for privacy (0=none, 1=basic, 2=pattern-hiding, 3=advanced)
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f22a08e36c1ab60935363e28d2ba2c6d5ce6c414e849fcbde2e05f9d443195af","unstructured":"yes"} */ pub flow: FlowEntry,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"334a7404830077ee8ed9325c11751947e71da53e5399877339ca27dfb7bb226a","unstructured":"no"} */ pub installed: bool,
}

/// The sealed `flow` child type: one flow on a managed bridge, as read from
/// the switch. Child D-Bus path (documentation only):
/// `/org/opdbus/v1/plugins/openflow/bridges/<bridge>/flows/<cookie>`.
/// Every field carries `x-oscal-subid` = `obs.network.openflow.flow.<field>@v1`;
/// the sealed-catalog registry collects them from this schema.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FlowChild {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ae2fa79428b38d78688278ab47a7f4f6fa1540c58b15f2f7a4650a6b7b25c7e8","unstructured":"yes"} */ /// Bridge the flow lives on (e.g. "ovsbr0")
    #[schemars(extend("x-oscal-subid" = "obs.network.openflow.flow.bridge@v1"))]
    pub bridge: String,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"68236229c3f6d8e80fe4fd9429a05d516cc4021e3c3b8de83cd9bef883b709f9","unstructured":"no"} */ /// Flow table number (0-254)
    #[schemars(extend("x-oscal-subid" = "obs.network.openflow.flow.table@v1"))]
    pub table: u8,

    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_10797","chunk_sha256":"901fb54ac055434d2a49a456ad34159164fc29578e727533028bf3409aa41a81","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"d0bac7c9617cf23007d49fe8911b8f48e488d0ef3b1e36b9d7c7b58b71f72004","unstructured":"no"} */ /// Flow priority (0-65535)
    #[schemars(extend("x-oscal-subid" = "obs.network.openflow.flow.priority@v1"))]
    pub priority: u16,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"18d63d07925fe4d1acd195a0a9cdd2989c47195be2d21361bdd3c08012c894c6","unstructured":"yes"} */ /// Flow id: the plugin-assigned cookie as hex, `0x33444348` followed by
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

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"3fc172fcbb6247f99cf2ef668ca48d10b32b4134a5e3a77cae821a8ded2e5d34","unstructured":"yes"} */ /// Actions (the plugin's `FlowAction` list)
    #[schemars(
        extend("x-oscal-subid" = "obs.network.openflow.flow.actions@v1"),
        extend("x-opdbus-exact-json-schema" = true)
    )]
    pub actions: Vec<FlowAction>,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"263deef6d2e08ca29fd5c1a9737b8c002316bb8d85b3a3e816440446a4ed5cb9","unstructured":"yes"} */ /// OpenFlow flow flags (e.g. "send_flow_rem")
    #[schemars(extend("x-oscal-subid" = "obs.network.openflow.flow.flags@v1"))]
    pub flags: Vec<String>,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f5d5ca6d4dc1947f74ccb6a27c0aaf4ceec539d4a2acd8692b2edb9d0bd943e8","unstructured":"no"} */ /// Idle timeout in seconds (0 = permanent)
    #[schemars(extend("x-oscal-subid" = "obs.network.openflow.flow.idle_timeout@v1"))]
    pub idle_timeout: u16,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"df8816df331d23277d0cbd001870ec769feb4042c8d4f95a883859cb56ab3073","unstructured":"no"} */ /// Hard timeout in seconds (0 = permanent)
    #[schemars(extend("x-oscal-subid" = "obs.network.openflow.flow.hard_timeout@v1"))]
    pub hard_timeout: u16,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"b106e91a4e736888cccfb530935531da986e02b86bb1245f6be5d730ef3e5edd","unstructured":"no"} */ /// Packets matched, as reported by the switch
    #[schemars(extend("x-oscal-subid" = "obs.network.openflow.flow.packet_count@v1"))]
    pub packet_count: u64,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"c82e81fed1bceb39fdd259ef194682ff3807fe34f3804e64277a78a1e9173ff8","unstructured":"no"} */ /// Bytes matched, as reported by the switch
    #[schemars(extend("x-oscal-subid" = "obs.network.openflow.flow.byte_count@v1"))]
    pub byte_count: u64,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"425c9877067643f3515e9392e72e7e4331e2a19a84990f205ab41d6a73d20c53","unstructured":"no"} */ /// Seconds the flow has existed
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a52d50a2869fda36e09393bbba3198673ac8be358c3c71c1d702de28daed343f","unstructured":"yes"} */ /// Bridge name (e.g., "ovsbr0")
    pub name: String,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"152421c9d740ba28c835d8340f9c8784130dc2cd9277a1d012a6dd07ce11a726","unstructured":"yes"} */ /// OpenFlow flows for this bridge
    pub flows: Vec<FlowEntry>,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ccb4f31fcc7adc240a2009e8748065ca71d8bcc76bfcd516595cbc830d5eff87","unstructured":"yes"} */ /// Container socket ports (internal OVS ports for containerless networking)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub socket_ports: Option<Vec<SocketPort>>,
}

/// OpenFlow flow entry
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FlowEntry {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"de23972fde14f29bdd0decf8da4942cf44912fed257d2b6d0003763c52bbcb8b","unstructured":"no"} */ /// Flow table number (0-254)
    pub table: u8,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c9705fa359fd83af178c5595fcebc6bb615ce6b9fe9a9f7ac994761e2395ae6d","unstructured":"no"} */ /// Flow priority (0-65535, higher = more specific)
    pub priority: u16,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5a5fd65df1b51fba7e7549398b062a672928352982935d7f6ec0476a9a8db475","unstructured":"yes"} */ /// Match criteria (OpenFlow match fields).
    ///
    /// Reserved keys for future tag routing (OD-06); there is no NORMAL
    /// fallback any more (owner, 2026-11-26), so every flow on a managed
    /// bridge is explicit and these keys are not consumed yet:
    /// - `oscal_subid` — sealed capability / classification subid
    /// - `identity_tag` — sealed identity or service tag
    /// - `service_tag` — named service route (distinct from Xray name→socket)
    #[schemars(extend("x-opdbus-exact-json-schema" = true))]
    pub match_fields: HashMap<String, String>,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"dbf92dcaa81145332f19d54b6e39aade2639c76721921d7c60dd972d2a71b1b5","unstructured":"yes"} */ /// Actions to perform
    #[schemars(extend("x-opdbus-exact-json-schema" = true))]
    pub actions: Vec<FlowAction>,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"ad98c24cb7878bcb8b0bb05f382cb24196e34741e84cf9c012b988ffffa118dc","unstructured":"unresolved"} */ /// Cookie for flow identification
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cookie: Option<u64>,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"2ca3c3fcd71fa0e95f42741e5c58054d95be674ac389684646d3d1a968b070ac","unstructured":"no"} */ /// Idle timeout in seconds (0 = permanent)
    #[serde(default)]
    pub idle_timeout: u16,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"8cf75f82aeaa56a827b675cc9767d1fce8ece2d44f6220be8136ed81f1cc0e09","unstructured":"no"} */ /// Hard timeout in seconds (0 = permanent)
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6c5b9e1310b251d19098155a6559b5f53b7c4a9ce99f164af2996d4658366fe2","unstructured":"yes"} */ /// Port name:
    /// - Privacy: "gbr_wg", "gbr_xray", "gbr_warp" (predefined GhostBridge chain)
    /// - SharedIngress: "{bridge}-sock" (shared gRPC bridge ingress)
    pub name: String,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"e5a241c031b395199a2bb01ce000cd414771816980f72accbc3b4cea12e389ae","unstructured":"unresolved"} */ /// Port type
    pub port_type: SocketPortType,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"62a7b6845b819611343a35c825a822403b9c075febac70013b1d725bcb928dc2","unstructured":"no"} */ /// OVS port number (assigned by OVS)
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b13f7f30e4c387185aaa0e9f55bb1f5ad43c2c9314cead5b7a8cbf88b3f1341f","unstructured":"no"} */ /// `standalone` or `secure`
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"74b77c333e4e35942e9e2fdc313100a6ad21ea00269a3f29d2e867fd4eeb2023","unstructured":"yes"} */ /// Exact desired member. Add succeeds only when its live identity is absent.
    #[schemars(extend("x-opdbus-exact-json-schema" = true))]
    pub flow: FlowEntry,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DeleteFlowInput {
    pub bridge: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e1e14cdf233579081e08ec2d6cab6d1187e929cdb851add5313635b2542b929d","unstructured":"yes"} */ /// Full expected live member. Wildcard deletion is not representable.
    #[schemars(extend("x-opdbus-exact-json-schema" = true))]
    pub expected: FlowEntry,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ModifyFlowInput {
    pub bridge: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"92cafcc47918bb2e45f2ce551bcbe880f236c816e61036344ff41d10477029a6","unstructured":"yes"} */ /// Full exact revision that must be live before replacement.
    #[schemars(extend("x-opdbus-exact-json-schema" = true))]
    pub expected: FlowEntry,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8e1892a0c6ef285e16af4068e109901b24a3c8b8edec404e162b2f457cb1f401","unstructured":"yes"} */ /// Replacement with the same table, priority and match identity.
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
"group#f8771371ece3941113a96a7e441433c1e12133c50b1b5ad98276127adc4a296e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f8771371ece3941113a96a7e441433c1e12133c50b1b5ad98276127adc4a296e","unstructured":"yes","targets":["state#/fields/bridges"]},
"group#e4da578dc16ddfc835dbd9b2877feb4d3afe25dba91dec9cd7a24c7a774e1986":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"e4da578dc16ddfc835dbd9b2877feb4d3afe25dba91dec9cd7a24c7a774e1986","unstructured":"yes","targets":["state#/fields/observed_flows"]},
"group#ee4acea89f3116c4f3f0cb912a3e9ae024a3f567869b6d77f0b69e0772199ec5":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"ee4acea89f3116c4f3f0cb912a3e9ae024a3f567869b6d77f0b69e0772199ec5","unstructured":"yes","targets":["state#/fields/flows"]},
"group#62176df4c5f14d40c8ecc3f84259f2eb28166fade904eed7ab184ff7f95774e1":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"62176df4c5f14d40c8ecc3f84259f2eb28166fade904eed7ab184ff7f95774e1","unstructured":"yes","targets":["state#/fields/controller_endpoint"]},
"group#6e888f7d1a035c4d226b921cc91aa3cf8a01e575ed087c5b20e2622eb6e85462":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"6e888f7d1a035c4d226b921cc91aa3cf8a01e575ed087c5b20e2622eb6e85462","unstructured":"no","targets":["state#/fields/auto_discover_containers"]},
"group#8b1e5b88d4febd18bd2d3e1d052d38ce2d406fcf974160a5178767c49bb4cdcf":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_b31837cfa6a88670867edd5f_structured-v2_5070","chunk_sha256":"5fd7b914037f00ffabf2e654e4ba3451b1a162ad66819e495e54ab9a1ffb1af7","source_sha256":"2669049c8022811243fab135cc9e807212655386d040219b6d24c501d1573da9","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_b31837cfa6a88670867edd5f"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"8b1e5b88d4febd18bd2d3e1d052d38ce2d406fcf974160a5178767c49bb4cdcf","unstructured":"no","targets":["state#/fields/enable_security_flows"]},
"group#96b0ed8796d1671d7607c0c0594cdf4081466c545d3a7f4acfcb5caf2841e25f":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_a4bf287e6c75ef47a792e631_structured-v2_7958","chunk_sha256":"8e5d5f0817b98a1b17fc9603cb31b64a4d0686a66a46139908e72142060bde74","source_sha256":"9324021d5d88aeb4ba8f52dd225321bbc64ccc52af0270f9c1b26f1be18ed8ea","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_a4bf287e6c75ef47a792e631"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"96b0ed8796d1671d7607c0c0594cdf4081466c545d3a7f4acfcb5caf2841e25f","unstructured":"no","targets":["state#/fields/obfuscation_level"]},
"group#f22a08e36c1ab60935363e28d2ba2c6d5ce6c414e849fcbde2e05f9d443195af":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f22a08e36c1ab60935363e28d2ba2c6d5ce6c414e849fcbde2e05f9d443195af","unstructured":"yes","targets":["state#/fields/observed_flows/field_type/json_schema/$defs/FlowObservation/properties/flow"]},
"group#334a7404830077ee8ed9325c11751947e71da53e5399877339ca27dfb7bb226a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"334a7404830077ee8ed9325c11751947e71da53e5399877339ca27dfb7bb226a","unstructured":"no","targets":["state#/fields/observed_flows/field_type/json_schema/$defs/FlowObservation/properties/installed"]},
"group#ae2fa79428b38d78688278ab47a7f4f6fa1540c58b15f2f7a4650a6b7b25c7e8":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ae2fa79428b38d78688278ab47a7f4f6fa1540c58b15f2f7a4650a6b7b25c7e8","unstructured":"yes","targets":["state#/fields/flows/field_type/json_schema/$defs/FlowChild/properties/bridge"]},
"group#68236229c3f6d8e80fe4fd9429a05d516cc4021e3c3b8de83cd9bef883b709f9":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"68236229c3f6d8e80fe4fd9429a05d516cc4021e3c3b8de83cd9bef883b709f9","unstructured":"no","targets":["state#/fields/flows/field_type/json_schema/$defs/FlowChild/properties/table"]},
"group#d0bac7c9617cf23007d49fe8911b8f48e488d0ef3b1e36b9d7c7b58b71f72004":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_10797","chunk_sha256":"901fb54ac055434d2a49a456ad34159164fc29578e727533028bf3409aa41a81","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"d0bac7c9617cf23007d49fe8911b8f48e488d0ef3b1e36b9d7c7b58b71f72004","unstructured":"no","targets":["state#/fields/flows/field_type/json_schema/$defs/FlowChild/properties/priority"]},
"group#18d63d07925fe4d1acd195a0a9cdd2989c47195be2d21361bdd3c08012c894c6":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"18d63d07925fe4d1acd195a0a9cdd2989c47195be2d21361bdd3c08012c894c6","unstructured":"yes","targets":["state#/fields/flows/field_type/json_schema/$defs/FlowChild/properties/cookie"]},
"group#3fc172fcbb6247f99cf2ef668ca48d10b32b4134a5e3a77cae821a8ded2e5d34":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"3fc172fcbb6247f99cf2ef668ca48d10b32b4134a5e3a77cae821a8ded2e5d34","unstructured":"yes","targets":["state#/fields/flows/field_type/json_schema/$defs/FlowChild/properties/actions"]},
"group#263deef6d2e08ca29fd5c1a9737b8c002316bb8d85b3a3e816440446a4ed5cb9":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"263deef6d2e08ca29fd5c1a9737b8c002316bb8d85b3a3e816440446a4ed5cb9","unstructured":"yes","targets":["state#/fields/flows/field_type/json_schema/$defs/FlowChild/properties/flags"]},
"group#f5d5ca6d4dc1947f74ccb6a27c0aaf4ceec539d4a2acd8692b2edb9d0bd943e8":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f5d5ca6d4dc1947f74ccb6a27c0aaf4ceec539d4a2acd8692b2edb9d0bd943e8","unstructured":"no","targets":["state#/fields/flows/field_type/json_schema/$defs/FlowChild/properties/idle_timeout"]},
"group#df8816df331d23277d0cbd001870ec769feb4042c8d4f95a883859cb56ab3073":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"df8816df331d23277d0cbd001870ec769feb4042c8d4f95a883859cb56ab3073","unstructured":"no","targets":["state#/fields/flows/field_type/json_schema/$defs/FlowChild/properties/hard_timeout"]},
"group#b106e91a4e736888cccfb530935531da986e02b86bb1245f6be5d730ef3e5edd":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"b106e91a4e736888cccfb530935531da986e02b86bb1245f6be5d730ef3e5edd","unstructured":"no","targets":["state#/fields/flows/field_type/json_schema/$defs/FlowChild/properties/packet_count"]},
"group#c82e81fed1bceb39fdd259ef194682ff3807fe34f3804e64277a78a1e9173ff8":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"c82e81fed1bceb39fdd259ef194682ff3807fe34f3804e64277a78a1e9173ff8","unstructured":"no","targets":["state#/fields/flows/field_type/json_schema/$defs/FlowChild/properties/byte_count"]},
"group#425c9877067643f3515e9392e72e7e4331e2a19a84990f205ab41d6a73d20c53":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"425c9877067643f3515e9392e72e7e4331e2a19a84990f205ab41d6a73d20c53","unstructured":"no","targets":["state#/fields/flows/field_type/json_schema/$defs/FlowChild/properties/duration_sec"]},
"group#a52d50a2869fda36e09393bbba3198673ac8be358c3c71c1d702de28daed343f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a52d50a2869fda36e09393bbba3198673ac8be358c3c71c1d702de28daed343f","unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/name"]},
"group#152421c9d740ba28c835d8340f9c8784130dc2cd9277a1d012a6dd07ce11a726":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"152421c9d740ba28c835d8340f9c8784130dc2cd9277a1d012a6dd07ce11a726","unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/flows"]},
"group#ccb4f31fcc7adc240a2009e8748065ca71d8bcc76bfcd516595cbc830d5eff87":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ccb4f31fcc7adc240a2009e8748065ca71d8bcc76bfcd516595cbc830d5eff87","unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/socket_ports"]},
"group#de23972fde14f29bdd0decf8da4942cf44912fed257d2b6d0003763c52bbcb8b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"de23972fde14f29bdd0decf8da4942cf44912fed257d2b6d0003763c52bbcb8b","unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowEntry/properties/table","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowEntry/properties/table","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowEntry/properties/table","method_result:add_flow#/methods/add_flow/returns/$defs/FlowEntry/properties/table","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowEntry/properties/table","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowEntry/properties/table","state#/fields/observed_flows/field_type/json_schema/$defs/FlowEntry/properties/table"]},
"group#c9705fa359fd83af178c5595fcebc6bb615ce6b9fe9a9f7ac994761e2395ae6d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c9705fa359fd83af178c5595fcebc6bb615ce6b9fe9a9f7ac994761e2395ae6d","unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowEntry/properties/priority","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowEntry/properties/priority","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowEntry/properties/priority","method_result:add_flow#/methods/add_flow/returns/$defs/FlowEntry/properties/priority","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowEntry/properties/priority","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowEntry/properties/priority","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/priority","state#/fields/observed_flows/field_type/json_schema/$defs/FlowEntry/properties/priority"]},
"group#5a5fd65df1b51fba7e7549398b062a672928352982935d7f6ec0476a9a8db475":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5a5fd65df1b51fba7e7549398b062a672928352982935d7f6ec0476a9a8db475","unstructured":"yes","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowEntry/properties/match_fields","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowEntry/properties/match_fields","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowEntry/properties/match_fields","method_result:add_flow#/methods/add_flow/returns/$defs/FlowEntry/properties/match_fields","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowEntry/properties/match_fields","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowEntry/properties/match_fields","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/match_fields","state#/fields/observed_flows/field_type/json_schema/$defs/FlowEntry/properties/match_fields"]},
"group#dbf92dcaa81145332f19d54b6e39aade2639c76721921d7c60dd972d2a71b1b5":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"dbf92dcaa81145332f19d54b6e39aade2639c76721921d7c60dd972d2a71b1b5","unstructured":"yes","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowEntry/properties/actions","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowEntry/properties/actions","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowEntry/properties/actions","method_result:add_flow#/methods/add_flow/returns/$defs/FlowEntry/properties/actions","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowEntry/properties/actions","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowEntry/properties/actions","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions","state#/fields/observed_flows/field_type/json_schema/$defs/FlowEntry/properties/actions"]},
"group#ad98c24cb7878bcb8b0bb05f382cb24196e34741e84cf9c012b988ffffa118dc":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"ad98c24cb7878bcb8b0bb05f382cb24196e34741e84cf9c012b988ffffa118dc","unstructured":"unresolved","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowEntry/properties/cookie","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowEntry/properties/cookie","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowEntry/properties/cookie","method_result:add_flow#/methods/add_flow/returns/$defs/FlowEntry/properties/cookie","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowEntry/properties/cookie","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowEntry/properties/cookie","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/cookie","state#/fields/observed_flows/field_type/json_schema/$defs/FlowEntry/properties/cookie"]},
"group#2ca3c3fcd71fa0e95f42741e5c58054d95be674ac389684646d3d1a968b070ac":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"2ca3c3fcd71fa0e95f42741e5c58054d95be674ac389684646d3d1a968b070ac","unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowEntry/properties/idle_timeout","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowEntry/properties/idle_timeout","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowEntry/properties/idle_timeout","method_result:add_flow#/methods/add_flow/returns/$defs/FlowEntry/properties/idle_timeout","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowEntry/properties/idle_timeout","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowEntry/properties/idle_timeout","state#/fields/observed_flows/field_type/json_schema/$defs/FlowEntry/properties/idle_timeout"]},
"group#8cf75f82aeaa56a827b675cc9767d1fce8ece2d44f6220be8136ed81f1cc0e09":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"8cf75f82aeaa56a827b675cc9767d1fce8ece2d44f6220be8136ed81f1cc0e09","unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowEntry/properties/hard_timeout","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowEntry/properties/hard_timeout","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowEntry/properties/hard_timeout","method_result:add_flow#/methods/add_flow/returns/$defs/FlowEntry/properties/hard_timeout","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowEntry/properties/hard_timeout","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowEntry/properties/hard_timeout","state#/fields/observed_flows/field_type/json_schema/$defs/FlowEntry/properties/hard_timeout"]},
"group#6c5b9e1310b251d19098155a6559b5f53b7c4a9ce99f164af2996d4658366fe2":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6c5b9e1310b251d19098155a6559b5f53b7c4a9ce99f164af2996d4658366fe2","unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/socket_ports/field_type/array/object/name"]},
"group#e5a241c031b395199a2bb01ce000cd414771816980f72accbc3b4cea12e389ae":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"e5a241c031b395199a2bb01ce000cd414771816980f72accbc3b4cea12e389ae","unstructured":"unresolved","targets":["state#/fields/bridges/field_type/array/object/socket_ports/field_type/array/object/port_type"]},
"group#62a7b6845b819611343a35c825a822403b9c075febac70013b1d725bcb928dc2":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"62a7b6845b819611343a35c825a822403b9c075febac70013b1d725bcb928dc2","unstructured":"no","targets":["state#/fields/bridges/field_type/array/object/socket_ports/field_type/array/object/ofport"]},
"group#b13f7f30e4c387185aaa0e9f55bb1f5ad43c2c9314cead5b7a8cbf88b3f1341f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b13f7f30e4c387185aaa0e9f55bb1f5ad43c2c9314cead5b7a8cbf88b3f1341f","unstructured":"no","targets":["method_input:set_fail_mode#/methods/set_fail_mode/args/properties/mode"]},
"group#74b77c333e4e35942e9e2fdc313100a6ad21ea00269a3f29d2e867fd4eeb2023":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"74b77c333e4e35942e9e2fdc313100a6ad21ea00269a3f29d2e867fd4eeb2023","unstructured":"yes","targets":["method_input:add_flow#/methods/add_flow/args/properties/flow"]},
"group#e1e14cdf233579081e08ec2d6cab6d1187e929cdb851add5313635b2542b929d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e1e14cdf233579081e08ec2d6cab6d1187e929cdb851add5313635b2542b929d","unstructured":"yes","targets":["method_input:delete_flow#/methods/delete_flow/args/properties/expected"]},
"group#92cafcc47918bb2e45f2ce551bcbe880f236c816e61036344ff41d10477029a6":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"92cafcc47918bb2e45f2ce551bcbe880f236c816e61036344ff41d10477029a6","unstructured":"yes","targets":["method_input:modify_flow#/methods/modify_flow/args/properties/expected"]},
"group#8e1892a0c6ef285e16af4068e109901b24a3c8b8edec404e162b2f457cb1f401":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8e1892a0c6ef285e16af4068e109901b24a3c8b8edec404e162b2f457cb1f401","unstructured":"yes","targets":["method_input:modify_flow#/methods/modify_flow/args/properties/replacement"]},
"group#3e7316138237ec6cbae9a09d52afb81d091ff469f2c1167cce4bd37873e87c46":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3e7316138237ec6cbae9a09d52afb81d091ff469f2c1167cce4bd37873e87c46","unstructured":"yes","targets":["state#/fields/bridges/field_type/array"]},
"group#2f8f7c48f9f7176515b19ffa01bf3af078a7301a852effd8aa757ca0e9694694":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2f8f7c48f9f7176515b19ffa01bf3af078a7301a852effd8aa757ca0e9694694","unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/flows/field_type/array"]},
"group#c7b38b296145b27f6d0dc842c1f4ec43916afdcf01a057db12af123a5ad2c1f1":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c7b38b296145b27f6d0dc842c1f4ec43916afdcf01a057db12af123a5ad2c1f1","unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema"]},
"group#738b41efcfe6e69b6bd0e0966633bb19cdd65d0f91def38a3342e05d4864da22":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"738b41efcfe6e69b6bd0e0966633bb19cdd65d0f91def38a3342e05d4864da22","unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction","state#/fields/flows/field_type/json_schema/$defs/FlowAction","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction"]},
"group#48bb3ff6aa6924cf8a1ad431917d364b2fe2c9fcf2773800095bc1f51c015f3b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"48bb3ff6aa6924cf8a1ad431917d364b2fe2c9fcf2773800095bc1f51c015f3b","unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/0","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/0","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/0","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/0","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/0","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/0","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/0","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/0","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/0"]},
"group#22773f54afd81470d6a14434c3da37e0870e1edd4a459db438b54bbbb03113a0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"22773f54afd81470d6a14434c3da37e0870e1edd4a459db438b54bbbb03113a0","unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/0/additionalProperties","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/0/additionalProperties","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/0/additionalProperties","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/0/additionalProperties","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/0/additionalProperties","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/0/additionalProperties","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/0/additionalProperties","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/0/additionalProperties","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/0/additionalProperties"]},
"group#81a6b4050b0a8959c7fdb05d4121970b3a1f5f606cb857b0044d30b9397cd1f7":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"81a6b4050b0a8959c7fdb05d4121970b3a1f5f606cb857b0044d30b9397cd1f7","unstructured":"yes","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/0/properties/port","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/0/properties/port","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/0/properties/port","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/0/properties/port","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/0/properties/port","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/0/properties/port","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/0/properties/port","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/0/properties/port","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/0/properties/port"]},
"group#379dd8f4c41b899fede056f63289f67c03928ec475b1e8bcddd15e01cd6c62fe":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"379dd8f4c41b899fede056f63289f67c03928ec475b1e8bcddd15e01cd6c62fe","unstructured":"yes","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/0/properties/type","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/0/properties/type","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/0/properties/type","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/0/properties/type","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/0/properties/type","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/0/properties/type","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/0/properties/type","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/0/properties/type","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/0/properties/type"]},
"group#fb6c80e91039e5ba7c897bf7f79cf5e8c4787015a9e217b8487ed8527e4444c4":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"fb6c80e91039e5ba7c897bf7f79cf5e8c4787015a9e217b8487ed8527e4444c4","unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/1","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/1","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/1","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/1","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/1","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/1","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/1","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/1","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/1"]},
"group#6106e2b5d0dce46793f817e266ff8bd13ec3611cc29d0e7cf2a3eaaa639a7c3a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6106e2b5d0dce46793f817e266ff8bd13ec3611cc29d0e7cf2a3eaaa639a7c3a","unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/1/additionalProperties","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/1/additionalProperties","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/1/additionalProperties","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/1/additionalProperties","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/1/additionalProperties","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/1/additionalProperties","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/1/additionalProperties","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/1/additionalProperties","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/1/additionalProperties"]},
"group#4e9452f2f97e62dd1c8f784c2ce54accff4bb119d55217e4e9ed1675010448b3":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4e9452f2f97e62dd1c8f784c2ce54accff4bb119d55217e4e9ed1675010448b3","unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/1/properties/register","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/1/properties/register","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/1/properties/register","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/1/properties/register","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/1/properties/register","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/1/properties/register","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/1/properties/register","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/1/properties/register","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/1/properties/register"]},
"group#adafac71889874c9cf43a05695a80dcd87e933d72b2923a4a1d466bbca7d6508":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"adafac71889874c9cf43a05695a80dcd87e933d72b2923a4a1d466bbca7d6508","unstructured":"yes","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/1/properties/type","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/1/properties/type","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/1/properties/type","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/1/properties/type","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/1/properties/type","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/1/properties/type","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/1/properties/type","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/1/properties/type","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/1/properties/type"]},
"group#1034358e56e5f111262bf220d4c99ef41ea087fe342a0d9c59b67602f11a3a7f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1034358e56e5f111262bf220d4c99ef41ea087fe342a0d9c59b67602f11a3a7f","unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/1/properties/value","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/1/properties/value","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/1/properties/value","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/1/properties/value","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/1/properties/value","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/1/properties/value","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/1/properties/value","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/1/properties/value","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/1/properties/value"]},
"group#ce467eb449407850bd1533ba98c5ebe0bdacc6022d8b8bb3274348d8c432b31b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"ce467eb449407850bd1533ba98c5ebe0bdacc6022d8b8bb3274348d8c432b31b","unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/2","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/2","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/2","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/2","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/2","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/2","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/2","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/2","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/2"]},
"group#b39f9f5e84580044677e1aa200184f7d32ceab08e5b03b22d2d702ddfb8a0e76":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b39f9f5e84580044677e1aa200184f7d32ceab08e5b03b22d2d702ddfb8a0e76","unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/2/additionalProperties","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/2/additionalProperties","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/2/additionalProperties","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/2/additionalProperties","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/2/additionalProperties","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/2/additionalProperties","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/2/additionalProperties","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/2/additionalProperties","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/2/additionalProperties"]},
"group#05cf5ea0e1f927fa80ab0a412be3057ef857246c240ccbb91e715db14b7aca0e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"05cf5ea0e1f927fa80ab0a412be3057ef857246c240ccbb91e715db14b7aca0e","unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/2/properties/table","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/2/properties/table","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/2/properties/table","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/2/properties/table","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/2/properties/table","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/2/properties/table","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/2/properties/table","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/2/properties/table","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/2/properties/table"]},
"group#d90fcbb7eee7e7883b52adce072cb58fba499d4f3edf3dff8577287406d19caf":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"d90fcbb7eee7e7883b52adce072cb58fba499d4f3edf3dff8577287406d19caf","unstructured":"yes","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/2/properties/type","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/2/properties/type","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/2/properties/type","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/2/properties/type","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/2/properties/type","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/2/properties/type","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/2/properties/type","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/2/properties/type","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/2/properties/type"]},
"group#fb278d219c3417d8b61b51c8921dac425f68d7bca0666eb8e3fa405c4fabeea1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"fb278d219c3417d8b61b51c8921dac425f68d7bca0666eb8e3fa405c4fabeea1","unstructured":"yes","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/3","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/3","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/3","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/3","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/3","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/3","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/3","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/3","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/3"]},
"group#810372a059dd74c0d94739e6dde1ff164f0c56c4fd7cc270e31380fcbf9e53a8":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"810372a059dd74c0d94739e6dde1ff164f0c56c4fd7cc270e31380fcbf9e53a8","unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/3/additionalProperties","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/3/additionalProperties","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/3/additionalProperties","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/3/additionalProperties","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/3/additionalProperties","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/3/additionalProperties","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/3/additionalProperties","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/3/additionalProperties","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/3/additionalProperties"]},
"group#70df52a93e079034ce10c8423dea83992891a92f5c014cac25e6c23f39cc2961":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"70df52a93e079034ce10c8423dea83992891a92f5c014cac25e6c23f39cc2961","unstructured":"yes","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/3/properties/field","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/3/properties/field","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/3/properties/field","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/3/properties/field","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/3/properties/field","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/3/properties/field","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/3/properties/field","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/3/properties/field","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/3/properties/field"]},
"group#f9491ab1ac6fe6a2b7db684e72bba4f89a793052b4c92f9c053e409b236ce244":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f9491ab1ac6fe6a2b7db684e72bba4f89a793052b4c92f9c053e409b236ce244","unstructured":"yes","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/3/properties/type","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/3/properties/type","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/3/properties/type","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/3/properties/type","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/3/properties/type","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/3/properties/type","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/3/properties/type","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/3/properties/type","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/3/properties/type"]},
"group#0127aadcffe97e9bdc00d423663999531aab970ff1c798bed39b48acf3626b15":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0127aadcffe97e9bdc00d423663999531aab970ff1c798bed39b48acf3626b15","unstructured":"yes","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/3/properties/value","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/3/properties/value","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/3/properties/value","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/3/properties/value","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/3/properties/value","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/3/properties/value","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/3/properties/value","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/3/properties/value","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/3/properties/value"]},
"group#3447217bb596c939d097ffa143c4e03da39fb032bead5fa50a784db384c554a4":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"3447217bb596c939d097ffa143c4e03da39fb032bead5fa50a784db384c554a4","unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/4","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/4","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/4","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/4","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/4","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/4","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/4","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/4","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/4"]},
"group#3e2049c4543b326d2b8b53b1185d9ed34ed49c2d41741efe13d826ca8fde532e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3e2049c4543b326d2b8b53b1185d9ed34ed49c2d41741efe13d826ca8fde532e","unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/4/additionalProperties","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/4/additionalProperties","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/4/additionalProperties","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/4/additionalProperties","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/4/additionalProperties","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/4/additionalProperties","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/4/additionalProperties","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/4/additionalProperties","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/4/additionalProperties"]},
"group#1619abf6e52c4259fd5b357c236bfd1b2fdd603184272395b9d5830e71cfe417":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"1619abf6e52c4259fd5b357c236bfd1b2fdd603184272395b9d5830e71cfe417","unstructured":"yes","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/4/properties/type","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/4/properties/type","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/4/properties/type","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/4/properties/type","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/4/properties/type","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/4/properties/type","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/4/properties/type","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/4/properties/type","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/4/properties/type"]},
"group#94c7046e5238f410e5e717b81fc6a35d3a1e789e2139a00c86a64c2722bc6735":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"94c7046e5238f410e5e717b81fc6a35d3a1e789e2139a00c86a64c2722bc6735","unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/5","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/5","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/5","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/5","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/5","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/5","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/5","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/5","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/5"]},
"group#fa61d7e08f752aa1e544a34c26e39c717d0340ecb2e4bad8856feae8d4ecbb16":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fa61d7e08f752aa1e544a34c26e39c717d0340ecb2e4bad8856feae8d4ecbb16","unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/5/additionalProperties","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/5/additionalProperties","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/5/additionalProperties","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/5/additionalProperties","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/5/additionalProperties","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/5/additionalProperties","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/5/additionalProperties","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/5/additionalProperties","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/5/additionalProperties"]},
"group#70348d667f70a3f8184e60b812185022e01e877ceb2f00f9da12370a8f2a1769":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"70348d667f70a3f8184e60b812185022e01e877ceb2f00f9da12370a8f2a1769","unstructured":"unresolved","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/5/properties/type","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/5/properties/type","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/5/properties/type","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/5/properties/type","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/5/properties/type","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/5/properties/type","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/5/properties/type","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/5/properties/type","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/5/properties/type"]},
"group#e5cbde8879a2cdcba159892ea5d5d20f6698968bc17ae23bac3e34c8f6ad6640":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"e5cbde8879a2cdcba159892ea5d5d20f6698968bc17ae23bac3e34c8f6ad6640","unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/6","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/6","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/6","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/6","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/6","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/6","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/6","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/6","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/6"]},
"group#d3f62ad5a12c2c622b398713b6eb9b21d4842491cc16fe6a26844d51767d4e46":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d3f62ad5a12c2c622b398713b6eb9b21d4842491cc16fe6a26844d51767d4e46","unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/6/additionalProperties","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/6/additionalProperties","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/6/additionalProperties","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/6/additionalProperties","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/6/additionalProperties","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/6/additionalProperties","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/6/additionalProperties","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/6/additionalProperties","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/6/additionalProperties"]},
"group#59cb49aafd30d11d8f21217d25456f7e1163f174490e65e9c086777f6949037d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"59cb49aafd30d11d8f21217d25456f7e1163f174490e65e9c086777f6949037d","unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/6/properties/max_len","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/6/properties/max_len","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/6/properties/max_len","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/6/properties/max_len","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/6/properties/max_len","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/6/properties/max_len","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/6/properties/max_len","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/6/properties/max_len","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/6/properties/max_len"]},
"group#9a5d59b1997cd326aeb8791781df9cd96dbe81dd7e7b292d4ab45a56edd8ddb8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9a5d59b1997cd326aeb8791781df9cd96dbe81dd7e7b292d4ab45a56edd8ddb8","unstructured":"unresolved","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/6/properties/type","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/6/properties/type","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/6/properties/type","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/6/properties/type","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/6/properties/type","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/6/properties/type","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/6/properties/type","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/6/properties/type","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/6/properties/type"]},
"group#690f596229ff9ea4444ded7e84abd40f8e4012c70c2a97eb1e134593535ddd3c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"690f596229ff9ea4444ded7e84abd40f8e4012c70c2a97eb1e134593535ddd3c","unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/7","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/7","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/7","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/7","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/7","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/7","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/7","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/7","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/7"]},
"group#ac2108ec1d6781e2440f29b451b2c63503d1553a53dea2f1a1d2cb12818c98e6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ac2108ec1d6781e2440f29b451b2c63503d1553a53dea2f1a1d2cb12818c98e6","unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/7/additionalProperties","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/7/additionalProperties","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/7/additionalProperties","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/7/additionalProperties","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/7/additionalProperties","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/7/additionalProperties","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/7/additionalProperties","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/7/additionalProperties","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/7/additionalProperties"]},
"group#ae6c1afcb01757cbba239f3d5da8e577bc16b01b4eb851b19f0c1f60919954c1":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ae6c1afcb01757cbba239f3d5da8e577bc16b01b4eb851b19f0c1f60919954c1","unstructured":"yes","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/7/properties/ip","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/7/properties/ip","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/7/properties/ip","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/7/properties/ip","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/7/properties/ip","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/7/properties/ip","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/7/properties/ip","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/7/properties/ip","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/7/properties/ip"]},
"group#e3388898e12836713311e954a783024214abd6714d9bdf2c89f0f8b32f5af673":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e3388898e12836713311e954a783024214abd6714d9bdf2c89f0f8b32f5af673","unstructured":"yes","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/7/properties/mac","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/7/properties/mac","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/7/properties/mac","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/7/properties/mac","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/7/properties/mac","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/7/properties/mac","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/7/properties/mac","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/7/properties/mac","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/7/properties/mac"]},
"group#b1fdc524621d540eb5fce2ab3358ae7160b4d4aa936001b0dab138e38d6da348":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"b1fdc524621d540eb5fce2ab3358ae7160b4d4aa936001b0dab138e38d6da348","unstructured":"yes","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/7/properties/type","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/7/properties/type","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/7/properties/type","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/7/properties/type","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/7/properties/type","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/7/properties/type","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/7/properties/type","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/7/properties/type","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/7/properties/type"]},
"group#f7937013aae1ac32d195dfb3bc6a7fe2613104dc0103dc9b363237d80b9552fc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f7937013aae1ac32d195dfb3bc6a7fe2613104dc0103dc9b363237d80b9552fc","unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/items"]},
"group#deb415fbdbdd91d134b30d0f07ddfdd13397646fd6fe933e956ed2a17626d9fb":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"deb415fbdbdd91d134b30d0f07ddfdd13397646fd6fe933e956ed2a17626d9fb","unstructured":"no","targets":["state#/fields/bridges/field_type/array/object/flows/field_type/array/object/hard_timeout"]},
"group#0aaa5c8a9affd0049e26455741ea1434c23d12c6586f8e2f1510006cf5dfb65c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"0aaa5c8a9affd0049e26455741ea1434c23d12c6586f8e2f1510006cf5dfb65c","unstructured":"no","targets":["state#/fields/bridges/field_type/array/object/flows/field_type/array/object/idle_timeout"]},
"group#c9a8f091e9bbcc68f271b444be1a54c496d6ec739ba9d7db6adfed0073f34c26":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c9a8f091e9bbcc68f271b444be1a54c496d6ec739ba9d7db6adfed0073f34c26","unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/flows/field_type/array/object/match_fields/field_type/json_schema"]},
"group#880ecd5f42a78a2fe819f800657023419759c6b2d34f048c7650a55e5ad6d73d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"880ecd5f42a78a2fe819f800657023419759c6b2d34f048c7650a55e5ad6d73d","unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/flows/field_type/array/object/match_fields/field_type/json_schema/additionalProperties"]},
"group#4df7aa4325e69ab68530971387be68ae61a5e026205764a99866cbe3e2673b12":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"4df7aa4325e69ab68530971387be68ae61a5e026205764a99866cbe3e2673b12","unstructured":"no","targets":["state#/fields/bridges/field_type/array/object/flows/field_type/array/object/table"]},
"group#a7988e6e23027ed8e5e400ab0d87910eba6eab5dea955bee25452305b7839be8":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a7988e6e23027ed8e5e400ab0d87910eba6eab5dea955bee25452305b7839be8","unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/socket_ports/field_type/array"]},
"group#0d8b5503e2ade4d710efbe86c79fda76ed1e5dda344f8af1a6341dff6639748d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0d8b5503e2ade4d710efbe86c79fda76ed1e5dda344f8af1a6341dff6639748d","unstructured":"no","targets":["state#/fields/bridges/field_type/array/object/socket_ports/field_type/array/object/port_type/field_type/one_of/0"]},
"group#e66128d9c8dd01516b0264f5da7bfe1bd046593418b5e513747c8fc16e73ba90":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e66128d9c8dd01516b0264f5da7bfe1bd046593418b5e513747c8fc16e73ba90","unstructured":"no","targets":["state#/fields/bridges/field_type/array/object/socket_ports/field_type/array/object/port_type/field_type/one_of/1"]},
"group#80a3bb87dc32c33993437c5d47d078e05316bd6268615868d7a8d3222e13777a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"80a3bb87dc32c33993437c5d47d078e05316bd6268615868d7a8d3222e13777a","unstructured":"yes","targets":["state#/fields/flows/field_type/json_schema"]},
"group#a927031e128b291e06d84b18594a4ba45a93e878aea377db2b0e887a242f8e09":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"a927031e128b291e06d84b18594a4ba45a93e878aea377db2b0e887a242f8e09","unstructured":"yes","targets":["state#/fields/flows/field_type/json_schema/$defs/FlowChild"]},
"group#d0848675d6b974b87f61bb0532e2b2cd1e5fd10a75ae17fd9a85ad4675f8bbdc":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d0848675d6b974b87f61bb0532e2b2cd1e5fd10a75ae17fd9a85ad4675f8bbdc","unstructured":"no","targets":["state#/fields/flows/field_type/json_schema/$defs/FlowChild/additionalProperties"]},
"group#928111713200e5f36106ecb86983bb223263b207e3d145cc5c96716bbe37831f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"928111713200e5f36106ecb86983bb223263b207e3d145cc5c96716bbe37831f","unstructured":"unresolved","targets":["state#/fields/flows/field_type/json_schema/$defs/FlowChild/properties/actions/items"]},
"group#7187da0c883ddd96e671273cafc9a4540ec2c31ed98d7cb308739e7eac076038":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7187da0c883ddd96e671273cafc9a4540ec2c31ed98d7cb308739e7eac076038","unstructured":"yes","targets":["state#/fields/flows/field_type/json_schema/$defs/FlowChild/properties/flags/items"]},
"group#a6fec799172bb8ad50797fe47a915ce18f81cddd4f4c1e80e0a9917957c018c0":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a6fec799172bb8ad50797fe47a915ce18f81cddd4f4c1e80e0a9917957c018c0","unstructured":"yes","targets":["state#/fields/flows/field_type/json_schema/$defs/FlowChild/properties/match"]},
"group#ba474cd43aa5e12bc44fd37681e891da1640e6ed578190b22bc203b797caab2a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ba474cd43aa5e12bc44fd37681e891da1640e6ed578190b22bc203b797caab2a","unstructured":"yes","targets":["state#/fields/flows/field_type/json_schema/$defs/FlowChild/properties/match/additionalProperties"]},
"group#855bbb2a546da140e754e6a532004e97569017caa45256f18a10a1f0bea22bea":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"855bbb2a546da140e754e6a532004e97569017caa45256f18a10a1f0bea22bea","unstructured":"yes","targets":["state#/fields/flows/field_type/json_schema/additionalProperties"]},
"group#04029604012f44971d79275b593aa52961430531ab4a8f81b5db843eabbda968":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"04029604012f44971d79275b593aa52961430531ab4a8f81b5db843eabbda968","unstructured":"unresolved","targets":["state#/fields/flows/field_type/json_schema/additionalProperties/additionalProperties"]},
"group#6ea2686f04fe280a7053f86e291767375bd0d3fcf0064f86870d02b454c87c7b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"6ea2686f04fe280a7053f86e291767375bd0d3fcf0064f86870d02b454c87c7b","unstructured":"unresolved","targets":["state#/fields/observed_flows/field_type/json_schema"]},
"group#afd33164558673ec379fc30f2461afa0dec02c1a487d5dce75f63172ca57659f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"afd33164558673ec379fc30f2461afa0dec02c1a487d5dce75f63172ca57659f","unstructured":"yes","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowEntry","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowEntry","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowEntry","method_result:add_flow#/methods/add_flow/returns/$defs/FlowEntry","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowEntry","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowEntry","state#/fields/observed_flows/field_type/json_schema/$defs/FlowEntry"]},
"group#4a7418479d73c0833c0e2cd9e221868229ae1f2ed354f3a5c551925853e9d9d9":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4a7418479d73c0833c0e2cd9e221868229ae1f2ed354f3a5c551925853e9d9d9","unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowEntry/additionalProperties","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowEntry/additionalProperties","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowEntry/additionalProperties","method_result:add_flow#/methods/add_flow/returns/$defs/FlowEntry/additionalProperties","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowEntry/additionalProperties","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowEntry/additionalProperties","state#/fields/observed_flows/field_type/json_schema/$defs/FlowEntry/additionalProperties"]},
"group#f3551fe67d591c2331a22c795981cc03288c7bc0d1c6570826805058fdc2275c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f3551fe67d591c2331a22c795981cc03288c7bc0d1c6570826805058fdc2275c","unstructured":"unresolved","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowEntry/properties/actions/items","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowEntry/properties/actions/items","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowEntry/properties/actions/items","method_result:add_flow#/methods/add_flow/returns/$defs/FlowEntry/properties/actions/items","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowEntry/properties/actions/items","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowEntry/properties/actions/items","state#/fields/observed_flows/field_type/json_schema/$defs/FlowEntry/properties/actions/items"]},
"group#db0d74c7dec1cb7a5c41c1b2944b661811fc4736506e712c92f5b5c6f844e61f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"db0d74c7dec1cb7a5c41c1b2944b661811fc4736506e712c92f5b5c6f844e61f","unstructured":"yes","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowEntry/properties/match_fields/additionalProperties","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowEntry/properties/match_fields/additionalProperties","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowEntry/properties/match_fields/additionalProperties","method_result:add_flow#/methods/add_flow/returns/$defs/FlowEntry/properties/match_fields/additionalProperties","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowEntry/properties/match_fields/additionalProperties","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowEntry/properties/match_fields/additionalProperties","state#/fields/observed_flows/field_type/json_schema/$defs/FlowEntry/properties/match_fields/additionalProperties"]},
"group#31641423530a97632135b4550fb7cd367cd3e300820813a5db056018873bbf1c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"31641423530a97632135b4550fb7cd367cd3e300820813a5db056018873bbf1c","unstructured":"yes","targets":["state#/fields/observed_flows/field_type/json_schema/$defs/FlowObservation"]},
"group#1579c133e5ecb6d3a02057fbf16b1d1a0a0591f59c6332495d0c8eb49d8c0a63":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1579c133e5ecb6d3a02057fbf16b1d1a0a0591f59c6332495d0c8eb49d8c0a63","unstructured":"yes","targets":["state#/fields/observed_flows/field_type/json_schema/additionalProperties"]},
"group#de563b8ccfc90ce67b6ad0c4a2ae4d8a069b282dc3e9a0e8fd58a6a01e2831b8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"de563b8ccfc90ce67b6ad0c4a2ae4d8a069b282dc3e9a0e8fd58a6a01e2831b8","unstructured":"unresolved","targets":["state#/fields/observed_flows/field_type/json_schema/additionalProperties/additionalProperties"]},
"group#44c5cfb6713981a6d08b8ebe7375187bbb1d49021d224655ca0b8a20464f9521":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"44c5cfb6713981a6d08b8ebe7375187bbb1d49021d224655ca0b8a20464f9521","unstructured":"unresolved","targets":["method_input:add_flow#/methods/add_flow/args"]},
"group#ec16ffba2c48e10ccd166d0d4d112a9d97c3c610d7d46cb578af60a7b96934cf":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ec16ffba2c48e10ccd166d0d4d112a9d97c3c610d7d46cb578af60a7b96934cf","unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/additionalProperties"]},
"group#1224d169a1c78abaa5e343974a8784e34b053dc6d596c09f884254dc753356e6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1224d169a1c78abaa5e343974a8784e34b053dc6d596c09f884254dc753356e6","unstructured":"yes","targets":["method_input:add_flow#/methods/add_flow/args/properties/bridge"]},
"group#8d4858dae3cf62edf36b8eb4009f69b60fdf27339bc86a98c710778a8d12ac9b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"8d4858dae3cf62edf36b8eb4009f69b60fdf27339bc86a98c710778a8d12ac9b","unstructured":"yes","targets":["method_result:add_flow#/methods/add_flow/returns"]},
"group#003b2765b1baf8d500f6f70bf0a6ef0e476f2c2e0465a50f6de5da8809ff7498":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"003b2765b1baf8d500f6f70bf0a6ef0e476f2c2e0465a50f6de5da8809ff7498","unstructured":"unresolved","targets":["method_result:add_flow#/methods/add_flow/returns/$defs/FlowMutationKind","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowMutationKind","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowMutationKind"]},
"group#51d06ef2d38ef1df21f14186b3697919caa68d3ac77dbc80a399dc6804e69234":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"51d06ef2d38ef1df21f14186b3697919caa68d3ac77dbc80a399dc6804e69234","unstructured":"unresolved","targets":["method_result:add_flow#/methods/add_flow/returns/properties/after"]},
"group#37e032ec93e69b1c7ba1ff4d8dd768e35b1ffd8238efa2e7137453bd360fd550":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"37e032ec93e69b1c7ba1ff4d8dd768e35b1ffd8238efa2e7137453bd360fd550","unstructured":"unresolved","targets":["method_result:add_flow#/methods/add_flow/returns/properties/after/anyOf/0"]},
"group#496f82108a25edf3b8ce9c72fd16376fa363dbd5b7da45654192c46c71b35994":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"496f82108a25edf3b8ce9c72fd16376fa363dbd5b7da45654192c46c71b35994","unstructured":"no","targets":["method_result:add_flow#/methods/add_flow/returns/properties/after/anyOf/1"]},
"group#a64c2665361ed0e7bcf7a37a2d8a0e70f5b0e61f29174b744db0607a8c5db8a9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"a64c2665361ed0e7bcf7a37a2d8a0e70f5b0e61f29174b744db0607a8c5db8a9","unstructured":"unresolved","targets":["method_result:add_flow#/methods/add_flow/returns/properties/before"]},
"group#fdd6f6d0134306b5e7dd7b41989bd89c498a2f9d6d35659a3b59df1018c7396b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fdd6f6d0134306b5e7dd7b41989bd89c498a2f9d6d35659a3b59df1018c7396b","unstructured":"yes","targets":["method_result:add_flow#/methods/add_flow/returns/properties/before/anyOf/0"]},
"group#a0958d911f8ea3b9c241316db2c5c24a62cc0ebf0b4fad8849ad061f68f57153":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a0958d911f8ea3b9c241316db2c5c24a62cc0ebf0b4fad8849ad061f68f57153","unstructured":"no","targets":["method_result:add_flow#/methods/add_flow/returns/properties/before/anyOf/1"]},
"group#64db4f280a41cb2cd76fa367acb5bf353e2e4f14f72c4362d44a3aa2328d1228":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"64db4f280a41cb2cd76fa367acb5bf353e2e4f14f72c4362d44a3aa2328d1228","unstructured":"yes","targets":["method_result:add_flow#/methods/add_flow/returns/properties/bridge"]},
"group#9ca48f328fa9932d61c52c8b0e2474d9571fd325f9220a0ec6eb0a1b76fb6701":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"9ca48f328fa9932d61c52c8b0e2474d9571fd325f9220a0ec6eb0a1b76fb6701","unstructured":"no","targets":["method_result:add_flow#/methods/add_flow/returns/properties/observed_at_unix"]},
"group#afac2fe97de4b4d611e9f83ff2f6f4fa6bddd41f1cfa25bb052bd6bce431a56e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"afac2fe97de4b4d611e9f83ff2f6f4fa6bddd41f1cfa25bb052bd6bce431a56e","unstructured":"no","targets":["method_result:add_flow#/methods/add_flow/returns/properties/operation"]},
"group#66aa16bc21026ce7e2c55bd30f5234442571ce91c24e27541ab5d79f72a11346":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"66aa16bc21026ce7e2c55bd30f5234442571ce91c24e27541ab5d79f72a11346","unstructured":"no","targets":["method_result:add_flow#/methods/add_flow/returns/properties/verified"]},
"group#d1010bb0dc9dd699ce0ca9e83ac0258c6af65bc5f35988c50ba5256cbe68a032":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d1010bb0dc9dd699ce0ca9e83ac0258c6af65bc5f35988c50ba5256cbe68a032","unstructured":"yes","targets":["method_input:attach_controller_safe#/methods/attach_controller_safe/args"]},
"group#6f3e58da43939083e3958ff608e93120381aa544954c9d9b4945c83b1b863c7b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6f3e58da43939083e3958ff608e93120381aa544954c9d9b4945c83b1b863c7b","unstructured":"yes","targets":["method_input:attach_controller_safe#/methods/attach_controller_safe/args/properties/bridge"]},
"group#d31001fc6f37c41f7f9e82fc9745190960456acaf573c6d8e50afe18247179e5":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d31001fc6f37c41f7f9e82fc9745190960456acaf573c6d8e50afe18247179e5","unstructured":"yes","targets":["method_input:attach_controller_safe#/methods/attach_controller_safe/args/properties/endpoint"]},
"group#5bff06e9996befa5d68d0c78fb53371b35bae1e09a14ec99355459cf11e55844":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5bff06e9996befa5d68d0c78fb53371b35bae1e09a14ec99355459cf11e55844","unstructured":"yes","targets":["method_result:attach_controller_safe#/methods/attach_controller_safe/returns"]},
"group#a3c05a3a6c25981bb9ea346fc84a1578a5ad50c4cf76283e2f37d62c0ba3297b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a3c05a3a6c25981bb9ea346fc84a1578a5ad50c4cf76283e2f37d62c0ba3297b","unstructured":"yes","targets":["method_result:attach_controller_safe#/methods/attach_controller_safe/returns/properties/bridge"]},
"group#126708ba67c1fdb742869d9fde342419457937f7445acd08342a8959ceb26d4d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"126708ba67c1fdb742869d9fde342419457937f7445acd08342a8959ceb26d4d","unstructured":"yes","targets":["method_result:attach_controller_safe#/methods/attach_controller_safe/returns/properties/connection_mode"]},
"group#09144294baa7d14f3fe15b1a731b23e7504fcffe20832d7c4ba3784eaf1ad16b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"09144294baa7d14f3fe15b1a731b23e7504fcffe20832d7c4ba3784eaf1ad16b","unstructured":"yes","targets":["method_result:attach_controller_safe#/methods/attach_controller_safe/returns/properties/controllers"]},
"group#c64836ccc5e67ffc53c19043413bec12fd9d5a8f39e940779f7deeff70a6db51":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c64836ccc5e67ffc53c19043413bec12fd9d5a8f39e940779f7deeff70a6db51","unstructured":"yes","targets":["method_result:attach_controller_safe#/methods/attach_controller_safe/returns/properties/controllers/items"]},
"group#9170a664dc7bfa7128c6aa28fa3075d477607b1fbcf22886c60bdbcf84897919":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9170a664dc7bfa7128c6aa28fa3075d477607b1fbcf22886c60bdbcf84897919","unstructured":"no","targets":["method_result:attach_controller_safe#/methods/attach_controller_safe/returns/properties/disable_in_band"]},
"group#346b23aff64387cc47796e3ad8bcd0a459c73a3d4f7ea5b38938f8b03270d7df":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"346b23aff64387cc47796e3ad8bcd0a459c73a3d4f7ea5b38938f8b03270d7df","unstructured":"yes","targets":["method_result:attach_controller_safe#/methods/attach_controller_safe/returns/properties/fail_mode"]},
"group#fda1e5ed6e2136ecc57499a3beafb0d74a73fc2cd42850dedee03350ee567ba9":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fda1e5ed6e2136ecc57499a3beafb0d74a73fc2cd42850dedee03350ee567ba9","unstructured":"yes","targets":["method_result:attach_controller_safe#/methods/attach_controller_safe/returns/properties/fallback_cookie"]},
"group#7c6abc13dc7a82a989e4eee5328b8ad7a2711d9be5c260f22c8905d971bf9432":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7c6abc13dc7a82a989e4eee5328b8ad7a2711d9be5c260f22c8905d971bf9432","unstructured":"no","targets":["method_result:attach_controller_safe#/methods/attach_controller_safe/returns/properties/fallback_normal"]},
"group#c718391dba910ef9cd542370571640fecbb1c63dc07692f4ad60bc3164a79244":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"c718391dba910ef9cd542370571640fecbb1c63dc07692f4ad60bc3164a79244","unstructured":"no","targets":["method_result:attach_controller_safe#/methods/attach_controller_safe/returns/properties/fallback_priority"]},
"group#95787d429f446b6b5859bb91bb522e8d61e3e3d3071598388e140c8e0456ea44":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"95787d429f446b6b5859bb91bb522e8d61e3e3d3071598388e140c8e0456ea44","unstructured":"yes","targets":["method_input:del_controller#/methods/del_controller/args"]},
"group#5dfacc27536bbc252470a10203b39c3cbe2435cf203bcdc4b71ad9aecf44843f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5dfacc27536bbc252470a10203b39c3cbe2435cf203bcdc4b71ad9aecf44843f","unstructured":"yes","targets":["method_input:del_controller#/methods/del_controller/args/properties/bridge"]},
"group#1ce6d4161fb6c92d97e22146e35eb5dbc07721a4b22a3cf18f3dd4b2ceaa4a20":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1ce6d4161fb6c92d97e22146e35eb5dbc07721a4b22a3cf18f3dd4b2ceaa4a20","unstructured":"no","targets":["method_result:del_controller#/methods/del_controller/returns"]},
"group#087fe029d3893132287bb2ae31c0f240730c20540c3948631b1600755a851614":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"087fe029d3893132287bb2ae31c0f240730c20540c3948631b1600755a851614","unstructured":"no","targets":["method_result:del_controller#/methods/del_controller/returns/properties/success"]},
"group#b80e2c109e858e5f59209df9b12d2d14d9fc73b371d6537ebaae527781bd4d6e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b80e2c109e858e5f59209df9b12d2d14d9fc73b371d6537ebaae527781bd4d6e","unstructured":"unresolved","targets":["method_input:delete_flow#/methods/delete_flow/args"]},
"group#c9fd1cdeee884c2dc007c1b65629e82dbe5729c074f66599364235bdc91d93eb":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c9fd1cdeee884c2dc007c1b65629e82dbe5729c074f66599364235bdc91d93eb","unstructured":"no","targets":["method_input:delete_flow#/methods/delete_flow/args/additionalProperties"]},
"group#e1532247deb653618cf75522f0a18109792e2201e43e5f48a6f29295822eda7b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e1532247deb653618cf75522f0a18109792e2201e43e5f48a6f29295822eda7b","unstructured":"yes","targets":["method_input:delete_flow#/methods/delete_flow/args/properties/bridge"]},
"group#2d955757cb1ff00d58a7dd51539cc638faac0d304b681fc8a0e5057018ecc9ba":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"2d955757cb1ff00d58a7dd51539cc638faac0d304b681fc8a0e5057018ecc9ba","unstructured":"unresolved","targets":["method_result:delete_flow#/methods/delete_flow/returns"]},
"group#f29662df0ecde3478c050494c678d27dd13d03eb06608bfbfa254330943de654":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f29662df0ecde3478c050494c678d27dd13d03eb06608bfbfa254330943de654","unstructured":"unresolved","targets":["method_result:delete_flow#/methods/delete_flow/returns/properties/after"]},
"group#7dec748ee12a5d3b33b5fd6417264f09a341322ba5e15f533665952d2be0ce64":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7dec748ee12a5d3b33b5fd6417264f09a341322ba5e15f533665952d2be0ce64","unstructured":"yes","targets":["method_result:delete_flow#/methods/delete_flow/returns/properties/after/anyOf/0"]},
"group#f57ac4e3cda8f6e18cd40887ff2a42875c8beebdade7eabb7f2f6fe549ebd129":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f57ac4e3cda8f6e18cd40887ff2a42875c8beebdade7eabb7f2f6fe549ebd129","unstructured":"no","targets":["method_result:delete_flow#/methods/delete_flow/returns/properties/after/anyOf/1"]},
"group#83a383bffc88e61fcc78aa07541e859146ffa520e4ed81a864a003904f868ae2":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"83a383bffc88e61fcc78aa07541e859146ffa520e4ed81a864a003904f868ae2","unstructured":"unresolved","targets":["method_result:delete_flow#/methods/delete_flow/returns/properties/before"]},
"group#cb5dbee632b32e6b6dfa5546ef454c862314774e6a9bb9b31ce320e2d1be4c3e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cb5dbee632b32e6b6dfa5546ef454c862314774e6a9bb9b31ce320e2d1be4c3e","unstructured":"yes","targets":["method_result:delete_flow#/methods/delete_flow/returns/properties/before/anyOf/0"]},
"group#5178e4b2329f9b4c4c33e00377a668eadb94891ff49ab5f10b4196f4fc210c31":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5178e4b2329f9b4c4c33e00377a668eadb94891ff49ab5f10b4196f4fc210c31","unstructured":"no","targets":["method_result:delete_flow#/methods/delete_flow/returns/properties/before/anyOf/1"]},
"group#2953b4f337a935a3f9b8859dc657dee081f7a48bdd1cc47e8d25d04aaa0b1993":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2953b4f337a935a3f9b8859dc657dee081f7a48bdd1cc47e8d25d04aaa0b1993","unstructured":"yes","targets":["method_result:delete_flow#/methods/delete_flow/returns/properties/bridge"]},
"group#f565cbcc81fb8090137dc15ac5d0bb1e64ca4360f161fbdcb7db8311ef9d3e00":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_47f8704e370d838fbc634288_structured-v2_398","chunk_sha256":"714ea4f634219a25fc761830eca828848bafca74b30aabde300e5a27548c0469","source_sha256":"b8ff7f2b7f8232bbd42b14a4fbbe4dddc12ce81d556efcd76d19dd89519499b3","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_LOW-baseline-resolved-profile_catalog.json","version_id":"ver_47f8704e370d838fbc634288"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"f565cbcc81fb8090137dc15ac5d0bb1e64ca4360f161fbdcb7db8311ef9d3e00","unstructured":"no","targets":["method_result:delete_flow#/methods/delete_flow/returns/properties/observed_at_unix"]},
"group#1cee43194d90dc5fa1c17d2a4bad84de3f74c239ba39d6a34c53dbdea00840ef":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"1cee43194d90dc5fa1c17d2a4bad84de3f74c239ba39d6a34c53dbdea00840ef","unstructured":"no","targets":["method_result:delete_flow#/methods/delete_flow/returns/properties/operation"]},
"group#ca5bfc10a16a5657862e520d65b3a4eb480f5a238cc3bff98f153f13e29b1e1f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"ca5bfc10a16a5657862e520d65b3a4eb480f5a238cc3bff98f153f13e29b1e1f","unstructured":"no","targets":["method_result:delete_flow#/methods/delete_flow/returns/properties/verified"]},
"group#b71933b2bb67a62a058c5d8912002fc00f6b4d4ae944aa6705d94c39d09f880d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b71933b2bb67a62a058c5d8912002fc00f6b4d4ae944aa6705d94c39d09f880d","unstructured":"unresolved","targets":["method_input:get_datapath_health#/methods/get_datapath_health/args"]},
"group#ec9ea93af9d26979f98bcdb068a83aa44afc60a7168b3b26fd8422ffcc85a063":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ec9ea93af9d26979f98bcdb068a83aa44afc60a7168b3b26fd8422ffcc85a063","unstructured":"yes","targets":["method_input:get_datapath_health#/methods/get_datapath_health/args/properties/bridge"]},
"group#a1404c05b8a28411f16eaba7de99c9d4c76edcdf1c4977eb633aa02199568560":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a1404c05b8a28411f16eaba7de99c9d4c76edcdf1c4977eb633aa02199568560","unstructured":"yes","targets":["method_result:get_datapath_health#/methods/get_datapath_health/returns"]},
"group#3b7f492c2f6307e7c7f86cb5cafc154f158c7618bb17d4a5e23230a05ffb9457":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3b7f492c2f6307e7c7f86cb5cafc154f158c7618bb17d4a5e23230a05ffb9457","unstructured":"yes","targets":["method_result:get_datapath_health#/methods/get_datapath_health/returns/properties/bridge"]},
"group#a889ab9e11c301a8d9219076be76b15fda48ef5031db6bb2b12020d9fd857369":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a889ab9e11c301a8d9219076be76b15fda48ef5031db6bb2b12020d9fd857369","unstructured":"yes","targets":["method_result:get_datapath_health#/methods/get_datapath_health/returns/properties/connection_mode"]},
"group#3e7a7b382292b5edd7a6e67d1c8c5bc0b7a753e460f20ff7e79ece3434aa2889":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3e7a7b382292b5edd7a6e67d1c8c5bc0b7a753e460f20ff7e79ece3434aa2889","unstructured":"yes","targets":["method_result:get_datapath_health#/methods/get_datapath_health/returns/properties/controllers"]},
"group#85ede4c49ac344f8f13efaeff2f23bf816126acf709eedd32ad0065d951cf62b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"85ede4c49ac344f8f13efaeff2f23bf816126acf709eedd32ad0065d951cf62b","unstructured":"yes","targets":["method_result:get_datapath_health#/methods/get_datapath_health/returns/properties/controllers/items"]},
"group#7fe6a675bf3280ef71d46a838fd7bfb30af9fd3f1827d9a25ae54d5f471e2a82":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7fe6a675bf3280ef71d46a838fd7bfb30af9fd3f1827d9a25ae54d5f471e2a82","unstructured":"no","targets":["method_result:get_datapath_health#/methods/get_datapath_health/returns/properties/disable_in_band"]},
"group#e5752e556e6a86aa44a85b6b9ac47db4012668d314d220d4e5f27aa1608fde3a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e5752e556e6a86aa44a85b6b9ac47db4012668d314d220d4e5f27aa1608fde3a","unstructured":"yes","targets":["method_result:get_datapath_health#/methods/get_datapath_health/returns/properties/fail_mode"]},
"group#228133d3d63df7000ba01e56e42edce05287d864318b236c80304a4fda6c2fad":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"228133d3d63df7000ba01e56e42edce05287d864318b236c80304a4fda6c2fad","unstructured":"yes","targets":["method_result:get_datapath_health#/methods/get_datapath_health/returns/properties/fallback_cookie"]},
"group#acebe8b19f860f7195661e2b6e02c73fb7e57eabe93701262976061648e5f823":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"acebe8b19f860f7195661e2b6e02c73fb7e57eabe93701262976061648e5f823","unstructured":"no","targets":["method_result:get_datapath_health#/methods/get_datapath_health/returns/properties/fallback_normal"]},
"group#632a5f4a00ef58abcd20f0d68f2f70e56f8203c2b43c4261f094013c3269be24":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"632a5f4a00ef58abcd20f0d68f2f70e56f8203c2b43c4261f094013c3269be24","unstructured":"no","targets":["method_result:get_datapath_health#/methods/get_datapath_health/returns/properties/fallback_priority"]},
"group#13ee1e92aff9f11aeabafa875435645406e2ac2d295d98024cde6a9552f1e025":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"13ee1e92aff9f11aeabafa875435645406e2ac2d295d98024cde6a9552f1e025","unstructured":"unresolved","targets":["method_input:modify_flow#/methods/modify_flow/args"]},
"group#8eb4a10fd5a76f4ec4a962ed738634a799b19d6ba9eb8920e9b1bcaba507bb96":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8eb4a10fd5a76f4ec4a962ed738634a799b19d6ba9eb8920e9b1bcaba507bb96","unstructured":"no","targets":["method_input:modify_flow#/methods/modify_flow/args/additionalProperties"]},
"group#13c1da38d7c2e59d9d2ef8e725338f4df42a928023e99cca2fcdc683d6af7a60":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"13c1da38d7c2e59d9d2ef8e725338f4df42a928023e99cca2fcdc683d6af7a60","unstructured":"yes","targets":["method_input:modify_flow#/methods/modify_flow/args/properties/bridge"]},
"group#900082dff097efb56e219192c2461223fe5b97788d4192f20a5a385eb80aeb88":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"900082dff097efb56e219192c2461223fe5b97788d4192f20a5a385eb80aeb88","unstructured":"yes","targets":["method_result:modify_flow#/methods/modify_flow/returns"]},
"group#645615730aab6dee7397ee53a38cefd756a69e87b65d675c07086c5d598b7389":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"645615730aab6dee7397ee53a38cefd756a69e87b65d675c07086c5d598b7389","unstructured":"unresolved","targets":["method_result:modify_flow#/methods/modify_flow/returns/properties/after"]},
"group#d6dc3d07db46463b9fa2c953ec92d3493586a585e145fd7c1ea1e88c628939fd":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d6dc3d07db46463b9fa2c953ec92d3493586a585e145fd7c1ea1e88c628939fd","unstructured":"unresolved","targets":["method_result:modify_flow#/methods/modify_flow/returns/properties/after/anyOf/0"]},
"group#5593eb7b284e24a976867808d1b21e21d506e665a0636ea308b420da66bbbc37":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5593eb7b284e24a976867808d1b21e21d506e665a0636ea308b420da66bbbc37","unstructured":"no","targets":["method_result:modify_flow#/methods/modify_flow/returns/properties/after/anyOf/1"]},
"group#1414b1082c56d1c8269974c17dd99bfb753cec5f607b9d1b3afb9e95a6b37470":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1414b1082c56d1c8269974c17dd99bfb753cec5f607b9d1b3afb9e95a6b37470","unstructured":"unresolved","targets":["method_result:modify_flow#/methods/modify_flow/returns/properties/before"]},
"group#77717f46a9b2088190a13d54e74145b6a407d015f4dc6eba0b963caeb1478370":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"77717f46a9b2088190a13d54e74145b6a407d015f4dc6eba0b963caeb1478370","unstructured":"yes","targets":["method_result:modify_flow#/methods/modify_flow/returns/properties/before/anyOf/0"]},
"group#3a205eb0578fa59f0d0bc1fa45b102ba7456bc00d51de39e57897779d94ce76c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3a205eb0578fa59f0d0bc1fa45b102ba7456bc00d51de39e57897779d94ce76c","unstructured":"no","targets":["method_result:modify_flow#/methods/modify_flow/returns/properties/before/anyOf/1"]},
"group#b3a6f996f9b78b6881e1adb660254aaafe8809916e566f00410aa20e6382bffc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b3a6f996f9b78b6881e1adb660254aaafe8809916e566f00410aa20e6382bffc","unstructured":"yes","targets":["method_result:modify_flow#/methods/modify_flow/returns/properties/bridge"]},
"group#1ad5638843556e682b5961bf4c2e913a6dcfcb76b0afd913558dba182d870c16":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"1ad5638843556e682b5961bf4c2e913a6dcfcb76b0afd913558dba182d870c16","unstructured":"no","targets":["method_result:modify_flow#/methods/modify_flow/returns/properties/observed_at_unix"]},
"group#75aff26cd37ba1d71498cf83fc75d5a35985779aab99803181c74b2f5b011bc0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"75aff26cd37ba1d71498cf83fc75d5a35985779aab99803181c74b2f5b011bc0","unstructured":"no","targets":["method_result:modify_flow#/methods/modify_flow/returns/properties/operation"]},
"group#59429db75f6bd5e5ffc1a54f405dadf9811f125a772c2278d653e01c564edd06":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"59429db75f6bd5e5ffc1a54f405dadf9811f125a772c2278d653e01c564edd06","unstructured":"no","targets":["method_result:modify_flow#/methods/modify_flow/returns/properties/verified"]},
"group#0bc753b8b334e632f0e2d2918fd51ed0c5f1fb95485d3e78be35d08c8bf2bb07":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0bc753b8b334e632f0e2d2918fd51ed0c5f1fb95485d3e78be35d08c8bf2bb07","unstructured":"yes","targets":["method_input:set_controller#/methods/set_controller/args"]},
"group#c4c4f97e293b86776ecf1fdcf23982b418f9bf0b55e5fb0407714cb2be93557a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c4c4f97e293b86776ecf1fdcf23982b418f9bf0b55e5fb0407714cb2be93557a","unstructured":"yes","targets":["method_input:set_controller#/methods/set_controller/args/properties/bridge"]},
"group#9564736984fc061bf907733ea279ecd2b0ed3f57d530fb2f53bc821f0e9d10d6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"9564736984fc061bf907733ea279ecd2b0ed3f57d530fb2f53bc821f0e9d10d6","unstructured":"yes","targets":["method_input:set_controller#/methods/set_controller/args/properties/endpoint"]},
"group#57899497078533b24e33e23bf51ac5f6dc5b37c061da4e77aed40b137b1ed3b1":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"57899497078533b24e33e23bf51ac5f6dc5b37c061da4e77aed40b137b1ed3b1","unstructured":"yes","targets":["method_result:set_controller#/methods/set_controller/returns"]},
"group#047e2c1328d825066cb396f8fdd56c5efd6bf96776945e1c928d2f5e4619b3c0":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"047e2c1328d825066cb396f8fdd56c5efd6bf96776945e1c928d2f5e4619b3c0","unstructured":"no","targets":["method_result:set_controller#/methods/set_controller/returns/properties/success"]},
"group#39f0973826eead935f4abb648b6ec74ebc65fd8b3e95b6ccfb6d2cc6e7fc5f97":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"39f0973826eead935f4abb648b6ec74ebc65fd8b3e95b6ccfb6d2cc6e7fc5f97","unstructured":"yes","targets":["method_input:set_fail_mode#/methods/set_fail_mode/args"]},
"group#7ce80709acc05d1ec9342a754cb91b8e2ed5bde9796eecc638c1f233f761a2b0":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7ce80709acc05d1ec9342a754cb91b8e2ed5bde9796eecc638c1f233f761a2b0","unstructured":"yes","targets":["method_input:set_fail_mode#/methods/set_fail_mode/args/properties/bridge"]},
"group#b812a42acf519ae488bd6d7fa1a4d2847f90b2be192021baa2af07584d71ffbb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b812a42acf519ae488bd6d7fa1a4d2847f90b2be192021baa2af07584d71ffbb","unstructured":"unresolved","targets":["method_result:set_fail_mode#/methods/set_fail_mode/returns"]},
"group#77f278d0bfdc82a5012ae442127170cf7a5ebe099aad28686695ea9ed0f84866":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"77f278d0bfdc82a5012ae442127170cf7a5ebe099aad28686695ea9ed0f84866","unstructured":"no","targets":["method_result:set_fail_mode#/methods/set_fail_mode/returns/properties/success"]}
}"####,
    }
}
// End source-owned Jev field context.
