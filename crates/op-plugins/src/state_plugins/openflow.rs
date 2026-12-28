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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[80,940],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9f299982c03bb6ddb24fb7a0b288ebf0c427af73c04243da0925515462afe828","st":[3,1000,3],"unstructured":"yes","semantic_type_hint":"collection"} */ /// Bridges managed by this controller
    pub bridges: Vec<BridgeFlowConfig>,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[60,940],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"3f6e70bab7e99639ae65ac20e6f13d77a31d9eb12a9053f1245a9c8b57757c90","st":[65,460,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// Exact flow members confirmed by the native compare/exchange owner,
    /// keyed first by bridge and then by canonical flow identity. This is an
    /// observation tree; it never replaces the authored bridge configuration.
    #[serde(default)]
    #[schemars(extend("x-opdbus-exact-json-schema" = true))]
    pub observed_flows: BTreeMap<String, BTreeMap<String, FlowObservation>>,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[20,990],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"1ddd0dd8e5ec8b645d9d8b1abaa104cf8f67e51e4d2743fb7ba0d11b1b03eae2","st":[35,520,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// Live flow children, keyed first by bridge and then by flow id (cookie).
    /// A projection of the switch's flow table (the switch is the source of
    /// truth); it is never authored. D-Bus path of each child:
    /// `/org/opdbus/v1/plugins/openflow/bridges/<bridge>/flows/<cookie>`.
    #[serde(default)]
    #[schemars(extend("x-opdbus-exact-json-schema" = true))]
    pub flows: BTreeMap<String, BTreeMap<String, FlowChild>>,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[20,990],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"ed0954d3bb0dfa16a8f6369c70ecece04ad207c0a563d33c5ed499a7f322a8fb","st":[71,490,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// Controller endpoint (tcp:IP:PORT)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub controller_endpoint: Option<String>,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"894e19353019565ec6d8943c288540b8a4601a816e6d55ee07d9467ad254c114","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ /// Legacy discovery toggle retained for compatibility.
    #[serde(default)]
    pub auto_discover_containers: bool,

    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_b31837cfa6a88670867edd5f_structured-v2_5070","chunk_sha256":"5fd7b914037f00ffabf2e654e4ba3451b1a162ad66819e495e54ab9a1ffb1af7","source_sha256":"2669049c8022811243fab135cc9e807212655386d040219b6d24c501d1573da9","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_b31837cfa6a88670867edd5f"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"67a7c3916eed3040806c0f53537ab825bfa99c06094ef65cf937ef56abd15f2c","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ /// Enable security hardening flows (default: true)
    #[serde(default = "default_security_enabled")]
    pub enable_security_flows: bool,

    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_a4bf287e6c75ef47a792e631_structured-v2_7958","chunk_sha256":"8e5d5f0817b98a1b17fc9603cb31b64a4d0686a66a46139908e72142060bde74","source_sha256":"9324021d5d88aeb4ba8f52dd225321bbc64ccc52af0270f9c1b26f1be18ed8ea","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_a4bf287e6c75ef47a792e631"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":960,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"a961b102984d1f91de9833cadecc5f44144dc3aa5027f230017b5202682f56f2","st":[30,650,3],"unstructured":"no","semantic_type_hint":"integer"} */ /// Traffic obfuscation level for privacy (0=none, 1=basic, 2=pattern-hiding, 3=advanced)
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[20,980],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c8d37bd2459a817e7b9985b694c3f18a8b71b4f8a0a6667e61d81287b27e85f9","st":[59,600,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub flow: FlowEntry,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"005ec7c338c5aaaa93e561cdcdaa5a62f51651ab2738845bc716a7f414924928","st":[1,990,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ pub installed: bool,
}

/// The sealed `flow` child type: one flow on a managed bridge, as read from
/// the switch. Child D-Bus path (documentation only):
/// `/org/opdbus/v1/plugins/openflow/bridges/<bridge>/flows/<cookie>`.
/// Every field carries `x-oscal-subid` = `obs.network.openflow.flow.<field>@v1`;
/// the sealed-catalog registry collects them from this schema.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FlowChild {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"22bbffa7e1bb958b0eca431ad0bc349019b89128ca066697989d0851e7e87571","st":[57,920,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// Bridge the flow lives on (e.g. "ovsbr0")
    #[schemars(extend("x-oscal-subid" = "obs.network.openflow.flow.bridge@v1"))]
    pub bridge: String,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c30fbaf818c491c7ee7cf6c3f1ce80d7871b7983b52cf30d36ab6d67f42eed3d","st":[29,680,3],"unstructured":"no","semantic_type_hint":"index"} */ /// Flow table number (0-254)
    #[schemars(extend("x-oscal-subid" = "obs.network.openflow.flow.table@v1"))]
    pub table: u8,

    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_10797","chunk_sha256":"901fb54ac055434d2a49a456ad34159164fc29578e727533028bf3409aa41a81","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":970,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"bb4b337f35935dcdfd847684026109dbd7325534782e2ebc4d3ec94af214a110","st":[30,860,3],"unstructured":"no","semantic_type_hint":"integer"} */ /// Flow priority (0-65535)
    #[schemars(extend("x-oscal-subid" = "obs.network.openflow.flow.priority@v1"))]
    pub priority: u16,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"088784c6ada4df12337498ac2b2e02cdfe0ef64fc23866aa98684f616e8679e6","st":[57,870,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// Flow id: the plugin-assigned cookie as hex, `0x33444348` followed by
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

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"b3cf4e832d379773d5b28cadf0d9a6a8908b8fda57f620621df7bafd49e904b9","st":[3,930,3],"unstructured":"yes","semantic_type_hint":"collection"} */ /// Actions (the plugin's `FlowAction` list)
    #[schemars(
        extend("x-oscal-subid" = "obs.network.openflow.flow.actions@v1"),
        extend("x-opdbus-exact-json-schema" = true)
    )]
    pub actions: Vec<FlowAction>,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"35d6132458281bd8a8fe2f36de227b32e243f2b751bbe4eb459f0136c84e862a","st":[3,940,3],"unstructured":"yes","semantic_type_hint":"collection"} */ /// OpenFlow flow flags (e.g. "send_flow_rem")
    #[schemars(extend("x-oscal-subid" = "obs.network.openflow.flow.flags@v1"))]
    pub flags: Vec<String>,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a8c55ed1140271aa9ed748a6a3ebfa243c5083a8d7041dc1886d167480b73ecf","st":[17,990,3],"unstructured":"no","semantic_type_hint":"duration"} */ /// Idle timeout in seconds (0 = permanent)
    #[schemars(extend("x-oscal-subid" = "obs.network.openflow.flow.idle_timeout@v1"))]
    pub idle_timeout: u16,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"41cb8196c26866d8619d07b66fa989c58d0b8ea988084cc81bf8cbacb5ce5156","st":[17,990,3],"unstructured":"no","semantic_type_hint":"duration"} */ /// Hard timeout in seconds (0 = permanent)
    #[schemars(extend("x-oscal-subid" = "obs.network.openflow.flow.hard_timeout@v1"))]
    pub hard_timeout: u16,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"1137d2c7276b2dcf54c68bdd659a5c097e092c5941a136b5e1b553b24a746c0d","st":[8,790,3],"unstructured":"no","semantic_type_hint":"count"} */ /// Packets matched, as reported by the switch
    #[schemars(extend("x-oscal-subid" = "obs.network.openflow.flow.packet_count@v1"))]
    pub packet_count: u64,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"75281068aaa5e7afd0e3a4e3db7b8a260ef1da29d579de434f92a2f07ce935c4","st":[36,620,3],"unstructured":"no","semantic_type_hint":"unknown"} */ /// Bytes matched, as reported by the switch
    #[schemars(extend("x-oscal-subid" = "obs.network.openflow.flow.byte_count@v1"))]
    pub byte_count: u64,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"b4623b3c23d6e04c60a65b0ee26b6cfc814aa5f011e5e7f819220bbed586d22e","st":[17,1000,3],"unstructured":"no","semantic_type_hint":"duration"} */ /// Seconds the flow has existed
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[20,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ccca70dc85af13c93002ac946cde53bd361009c452b30b7e1a1289863da42d0f","st":[57,880,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// Bridge name (e.g., "ovsbr0")
    pub name: String,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[30,980],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"058621061bdad984cc867c0f7b6173a5cf7c393ab0900fa713e732cc0e8c1533","st":[3,970,3],"unstructured":"yes","semantic_type_hint":"collection"} */ /// OpenFlow flows for this bridge
    pub flows: Vec<FlowEntry>,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[20,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c800d680c04e2038ba0a1ee8c089106178ecc39897a10998805cae888757edbd","st":[3,970,3],"unstructured":"yes","semantic_type_hint":"collection"} */ /// Container socket ports (internal OVS ports for containerless networking)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub socket_ports: Option<Vec<SocketPort>>,
}

/// OpenFlow flow entry
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FlowEntry {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6b777947a6abc49a86e45c008209f2e58d93efe337e56a71161db3fd6e23bc43","st":[29,630,3],"unstructured":"no","semantic_type_hint":"unknown"} */ /// Flow table number (0-254)
    pub table: u8,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7ad5bae187cadd0257297f8561fa220e0f9416a04c5178a705d560f9a69f2cc1","st":[30,900,3],"unstructured":"no","semantic_type_hint":"integer"} */ /// Flow priority (0-65535, higher = more specific)
    pub priority: u16,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[90,920],"pii":[540,520]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"82f2857d2638a1cceb4359e18637058dd55c7ce3c7dcfcd87751a29140f0f079","st":[35,520,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// Match criteria (OpenFlow match fields).
    ///
    /// Reserved keys for future tag routing (OD-06); there is no NORMAL
    /// fallback any more (owner, 2026-11-26), so every flow on a managed
    /// bridge is explicit and these keys are not consumed yet:
    /// - `oscal_subid` — sealed capability / classification subid
    /// - `identity_tag` — sealed identity or service tag
    /// - `service_tag` — named service route (distinct from Xray name→socket)
    #[schemars(extend("x-opdbus-exact-json-schema" = true))]
    pub match_fields: HashMap<String, String>,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[20,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"c8e02b81bb6c3c035f32e5a8365a901bbdc62057e355e3542472b7ff09125f69","st":[3,680,3],"unstructured":"yes","semantic_type_hint":"collection"} */ /// Actions to perform
    #[schemars(extend("x-opdbus-exact-json-schema" = true))]
    pub actions: Vec<FlowAction>,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"c1e3ee1358a96508ce1155d277996eceaeaa00364faad2ef0158f388de3dfe36","st":[57,850,3],"unstructured":"unresolved","semantic_type_hint":"resource_identifier"} */ /// Cookie for flow identification
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cookie: Option<u64>,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"300ae92bc91b8bd08dc80816dcea025c43a5cb885ac065ad5dd64ad9f6e084fd","st":[17,1000,3],"unstructured":"no","semantic_type_hint":"duration"} */ /// Idle timeout in seconds (0 = permanent)
    #[serde(default)]
    pub idle_timeout: u16,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"8b00999455793db0d506a89de86e96bfaa9fa331d9d2beb5c7d61dc2858c8ce7","st":[17,1000,3],"unstructured":"no","semantic_type_hint":"duration"} */ /// Hard timeout in seconds (0 = permanent)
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[220,790],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d3592a1ac5d2686f98b97a762eb429bad54e0c8d879077120d6da3452af54e50","st":[57,930,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// Port name:
    /// - Privacy: "gbr_wg", "gbr_xray", "gbr_warp" (predefined GhostBridge chain)
    /// - SharedIngress: "{bridge}-sock" (shared gRPC bridge ingress)
    pub name: String,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"c1ab5956d8ebd09a5bb36aece834fc597e3fa6869b71ba4705667b9fd21b2486","st":[19,890,3],"unstructured":"unresolved","semantic_type_hint":"enum_discriminator"} */ /// Port type
    pub port_type: SocketPortType,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"09437fc3a5e8044d2f4f8ea1ef2a4fa117cc5971c7929d1246ef11f32efccb6e","st":[50,860,3],"unstructured":"no","semantic_type_hint":"port_number"} */ /// OVS port number (assigned by OVS)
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"518d095b69d8a36cc73aa83771a2ac22137e098e72a7b094b5fdc6343c60cfc3","st":[19,880,3],"unstructured":"no","semantic_type_hint":"enum_discriminator"} */ /// `standalone` or `secure`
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[60,950],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"479f6cf01940294a09d8792f8604d0e024da5015ffd38be3787ddc872d62fe39","st":[65,850,3],"unstructured":"yes","semantic_type_hint":"structured_record"} */ /// Exact desired member. Add succeeds only when its live identity is absent.
    #[schemars(extend("x-opdbus-exact-json-schema" = true))]
    pub flow: FlowEntry,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DeleteFlowInput {
    pub bridge: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[70,940],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9e40fcbac0a11a82a2f89e7a9cb2a06eff842bfa1b0913d1d726847dfbfe81f8","st":[65,870,3],"unstructured":"yes","semantic_type_hint":"structured_record"} */ /// Full expected live member. Wildcard deletion is not representable.
    #[schemars(extend("x-opdbus-exact-json-schema" = true))]
    pub expected: FlowEntry,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ModifyFlowInput {
    pub bridge: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[60,950],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7e3aac6075e0b5092a0453e96e8525f613de10b3e472b4cc1765077bccbff320","st":[65,880,3],"unstructured":"yes","semantic_type_hint":"structured_record"} */ /// Full exact revision that must be live before replacement.
    #[schemars(extend("x-opdbus-exact-json-schema" = true))]
    pub expected: FlowEntry,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[40,960],"pii":[120,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"010a18d06d49803eaa754535a51ca267a4199ae91bc664d46cfcf704b2301d7d","st":[65,820,3],"unstructured":"yes","semantic_type_hint":"structured_record"} */ /// Replacement with the same table, priority and match identity.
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
"group#9f299982c03bb6ddb24fb7a0b288ebf0c427af73c04243da0925515462afe828":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[80,940],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9f299982c03bb6ddb24fb7a0b288ebf0c427af73c04243da0925515462afe828","st":[3,1000,3],"unstructured":"yes","targets":["state#/fields/bridges"]},
"group#3f6e70bab7e99639ae65ac20e6f13d77a31d9eb12a9053f1245a9c8b57757c90":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[60,940],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"3f6e70bab7e99639ae65ac20e6f13d77a31d9eb12a9053f1245a9c8b57757c90","st":[65,460,3],"unstructured":"yes","targets":["state#/fields/observed_flows"]},
"group#1ddd0dd8e5ec8b645d9d8b1abaa104cf8f67e51e4d2743fb7ba0d11b1b03eae2":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[20,990],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"1ddd0dd8e5ec8b645d9d8b1abaa104cf8f67e51e4d2743fb7ba0d11b1b03eae2","st":[35,520,3],"unstructured":"yes","targets":["state#/fields/flows"]},
"group#ed0954d3bb0dfa16a8f6369c70ecece04ad207c0a563d33c5ed499a7f322a8fb":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[20,990],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"ed0954d3bb0dfa16a8f6369c70ecece04ad207c0a563d33c5ed499a7f322a8fb","st":[71,490,3],"unstructured":"yes","targets":["state#/fields/controller_endpoint"]},
"group#894e19353019565ec6d8943c288540b8a4601a816e6d55ee07d9467ad254c114":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"894e19353019565ec6d8943c288540b8a4601a816e6d55ee07d9467ad254c114","st":[1,1000,3],"unstructured":"no","targets":["state#/fields/auto_discover_containers"]},
"group#67a7c3916eed3040806c0f53537ab825bfa99c06094ef65cf937ef56abd15f2c":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_b31837cfa6a88670867edd5f_structured-v2_5070","chunk_sha256":"5fd7b914037f00ffabf2e654e4ba3451b1a162ad66819e495e54ab9a1ffb1af7","source_sha256":"2669049c8022811243fab135cc9e807212655386d040219b6d24c501d1573da9","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_b31837cfa6a88670867edd5f"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"67a7c3916eed3040806c0f53537ab825bfa99c06094ef65cf937ef56abd15f2c","st":[1,1000,3],"unstructured":"no","targets":["state#/fields/enable_security_flows"]},
"group#a961b102984d1f91de9833cadecc5f44144dc3aa5027f230017b5202682f56f2":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_a4bf287e6c75ef47a792e631_structured-v2_7958","chunk_sha256":"8e5d5f0817b98a1b17fc9603cb31b64a4d0686a66a46139908e72142060bde74","source_sha256":"9324021d5d88aeb4ba8f52dd225321bbc64ccc52af0270f9c1b26f1be18ed8ea","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_a4bf287e6c75ef47a792e631"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":960,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"a961b102984d1f91de9833cadecc5f44144dc3aa5027f230017b5202682f56f2","st":[30,650,3],"unstructured":"no","targets":["state#/fields/obfuscation_level"]},
"group#c8d37bd2459a817e7b9985b694c3f18a8b71b4f8a0a6667e61d81287b27e85f9":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[20,980],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c8d37bd2459a817e7b9985b694c3f18a8b71b4f8a0a6667e61d81287b27e85f9","st":[59,600,3],"unstructured":"yes","targets":["state#/fields/observed_flows/field_type/json_schema/$defs/FlowObservation/properties/flow"]},
"group#005ec7c338c5aaaa93e561cdcdaa5a62f51651ab2738845bc716a7f414924928":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"005ec7c338c5aaaa93e561cdcdaa5a62f51651ab2738845bc716a7f414924928","st":[1,990,3],"unstructured":"no","targets":["state#/fields/observed_flows/field_type/json_schema/$defs/FlowObservation/properties/installed"]},
"group#22bbffa7e1bb958b0eca431ad0bc349019b89128ca066697989d0851e7e87571":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"22bbffa7e1bb958b0eca431ad0bc349019b89128ca066697989d0851e7e87571","st":[57,920,3],"unstructured":"yes","targets":["state#/fields/flows/field_type/json_schema/$defs/FlowChild/properties/bridge"]},
"group#c30fbaf818c491c7ee7cf6c3f1ce80d7871b7983b52cf30d36ab6d67f42eed3d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c30fbaf818c491c7ee7cf6c3f1ce80d7871b7983b52cf30d36ab6d67f42eed3d","st":[29,680,3],"unstructured":"no","targets":["state#/fields/flows/field_type/json_schema/$defs/FlowChild/properties/table"]},
"group#bb4b337f35935dcdfd847684026109dbd7325534782e2ebc4d3ec94af214a110":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_10797","chunk_sha256":"901fb54ac055434d2a49a456ad34159164fc29578e727533028bf3409aa41a81","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":970,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"bb4b337f35935dcdfd847684026109dbd7325534782e2ebc4d3ec94af214a110","st":[30,860,3],"unstructured":"no","targets":["state#/fields/flows/field_type/json_schema/$defs/FlowChild/properties/priority"]},
"group#088784c6ada4df12337498ac2b2e02cdfe0ef64fc23866aa98684f616e8679e6":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"088784c6ada4df12337498ac2b2e02cdfe0ef64fc23866aa98684f616e8679e6","st":[57,870,3],"unstructured":"yes","targets":["state#/fields/flows/field_type/json_schema/$defs/FlowChild/properties/cookie"]},
"group#b3cf4e832d379773d5b28cadf0d9a6a8908b8fda57f620621df7bafd49e904b9":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"b3cf4e832d379773d5b28cadf0d9a6a8908b8fda57f620621df7bafd49e904b9","st":[3,930,3],"unstructured":"yes","targets":["state#/fields/flows/field_type/json_schema/$defs/FlowChild/properties/actions"]},
"group#35d6132458281bd8a8fe2f36de227b32e243f2b751bbe4eb459f0136c84e862a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"35d6132458281bd8a8fe2f36de227b32e243f2b751bbe4eb459f0136c84e862a","st":[3,940,3],"unstructured":"yes","targets":["state#/fields/flows/field_type/json_schema/$defs/FlowChild/properties/flags"]},
"group#a8c55ed1140271aa9ed748a6a3ebfa243c5083a8d7041dc1886d167480b73ecf":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a8c55ed1140271aa9ed748a6a3ebfa243c5083a8d7041dc1886d167480b73ecf","st":[17,990,3],"unstructured":"no","targets":["state#/fields/flows/field_type/json_schema/$defs/FlowChild/properties/idle_timeout"]},
"group#41cb8196c26866d8619d07b66fa989c58d0b8ea988084cc81bf8cbacb5ce5156":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"41cb8196c26866d8619d07b66fa989c58d0b8ea988084cc81bf8cbacb5ce5156","st":[17,990,3],"unstructured":"no","targets":["state#/fields/flows/field_type/json_schema/$defs/FlowChild/properties/hard_timeout"]},
"group#1137d2c7276b2dcf54c68bdd659a5c097e092c5941a136b5e1b553b24a746c0d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"1137d2c7276b2dcf54c68bdd659a5c097e092c5941a136b5e1b553b24a746c0d","st":[8,790,3],"unstructured":"no","targets":["state#/fields/flows/field_type/json_schema/$defs/FlowChild/properties/packet_count"]},
"group#75281068aaa5e7afd0e3a4e3db7b8a260ef1da29d579de434f92a2f07ce935c4":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"75281068aaa5e7afd0e3a4e3db7b8a260ef1da29d579de434f92a2f07ce935c4","st":[36,620,3],"unstructured":"no","targets":["state#/fields/flows/field_type/json_schema/$defs/FlowChild/properties/byte_count"]},
"group#b4623b3c23d6e04c60a65b0ee26b6cfc814aa5f011e5e7f819220bbed586d22e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"b4623b3c23d6e04c60a65b0ee26b6cfc814aa5f011e5e7f819220bbed586d22e","st":[17,1000,3],"unstructured":"no","targets":["state#/fields/flows/field_type/json_schema/$defs/FlowChild/properties/duration_sec"]},
"group#ccca70dc85af13c93002ac946cde53bd361009c452b30b7e1a1289863da42d0f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[20,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ccca70dc85af13c93002ac946cde53bd361009c452b30b7e1a1289863da42d0f","st":[57,880,3],"unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/name"]},
"group#058621061bdad984cc867c0f7b6173a5cf7c393ab0900fa713e732cc0e8c1533":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[30,980],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"058621061bdad984cc867c0f7b6173a5cf7c393ab0900fa713e732cc0e8c1533","st":[3,970,3],"unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/flows"]},
"group#c800d680c04e2038ba0a1ee8c089106178ecc39897a10998805cae888757edbd":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[20,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c800d680c04e2038ba0a1ee8c089106178ecc39897a10998805cae888757edbd","st":[3,970,3],"unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/socket_ports"]},
"group#6b777947a6abc49a86e45c008209f2e58d93efe337e56a71161db3fd6e23bc43":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6b777947a6abc49a86e45c008209f2e58d93efe337e56a71161db3fd6e23bc43","st":[29,630,3],"unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowEntry/properties/table","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowEntry/properties/table","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowEntry/properties/table","method_result:add_flow#/methods/add_flow/returns/$defs/FlowEntry/properties/table","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowEntry/properties/table","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowEntry/properties/table","state#/fields/observed_flows/field_type/json_schema/$defs/FlowEntry/properties/table"]},
"group#7ad5bae187cadd0257297f8561fa220e0f9416a04c5178a705d560f9a69f2cc1":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7ad5bae187cadd0257297f8561fa220e0f9416a04c5178a705d560f9a69f2cc1","st":[30,900,3],"unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowEntry/properties/priority","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowEntry/properties/priority","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowEntry/properties/priority","method_result:add_flow#/methods/add_flow/returns/$defs/FlowEntry/properties/priority","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowEntry/properties/priority","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowEntry/properties/priority","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/priority","state#/fields/observed_flows/field_type/json_schema/$defs/FlowEntry/properties/priority"]},
"group#82f2857d2638a1cceb4359e18637058dd55c7ce3c7dcfcd87751a29140f0f079":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[90,920],"pii":[540,520]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"82f2857d2638a1cceb4359e18637058dd55c7ce3c7dcfcd87751a29140f0f079","st":[35,520,3],"unstructured":"yes","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowEntry/properties/match_fields","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowEntry/properties/match_fields","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowEntry/properties/match_fields","method_result:add_flow#/methods/add_flow/returns/$defs/FlowEntry/properties/match_fields","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowEntry/properties/match_fields","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowEntry/properties/match_fields","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/match_fields","state#/fields/observed_flows/field_type/json_schema/$defs/FlowEntry/properties/match_fields"]},
"group#c8e02b81bb6c3c035f32e5a8365a901bbdc62057e355e3542472b7ff09125f69":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[20,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"c8e02b81bb6c3c035f32e5a8365a901bbdc62057e355e3542472b7ff09125f69","st":[3,680,3],"unstructured":"yes","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowEntry/properties/actions","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowEntry/properties/actions","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowEntry/properties/actions","method_result:add_flow#/methods/add_flow/returns/$defs/FlowEntry/properties/actions","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowEntry/properties/actions","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowEntry/properties/actions","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions","state#/fields/observed_flows/field_type/json_schema/$defs/FlowEntry/properties/actions"]},
"group#c1e3ee1358a96508ce1155d277996eceaeaa00364faad2ef0158f388de3dfe36":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"c1e3ee1358a96508ce1155d277996eceaeaa00364faad2ef0158f388de3dfe36","st":[57,850,3],"unstructured":"unresolved","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowEntry/properties/cookie","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowEntry/properties/cookie","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowEntry/properties/cookie","method_result:add_flow#/methods/add_flow/returns/$defs/FlowEntry/properties/cookie","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowEntry/properties/cookie","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowEntry/properties/cookie","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/cookie","state#/fields/observed_flows/field_type/json_schema/$defs/FlowEntry/properties/cookie"]},
"group#300ae92bc91b8bd08dc80816dcea025c43a5cb885ac065ad5dd64ad9f6e084fd":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"300ae92bc91b8bd08dc80816dcea025c43a5cb885ac065ad5dd64ad9f6e084fd","st":[17,1000,3],"unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowEntry/properties/idle_timeout","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowEntry/properties/idle_timeout","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowEntry/properties/idle_timeout","method_result:add_flow#/methods/add_flow/returns/$defs/FlowEntry/properties/idle_timeout","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowEntry/properties/idle_timeout","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowEntry/properties/idle_timeout","state#/fields/observed_flows/field_type/json_schema/$defs/FlowEntry/properties/idle_timeout"]},
"group#8b00999455793db0d506a89de86e96bfaa9fa331d9d2beb5c7d61dc2858c8ce7":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"8b00999455793db0d506a89de86e96bfaa9fa331d9d2beb5c7d61dc2858c8ce7","st":[17,1000,3],"unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowEntry/properties/hard_timeout","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowEntry/properties/hard_timeout","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowEntry/properties/hard_timeout","method_result:add_flow#/methods/add_flow/returns/$defs/FlowEntry/properties/hard_timeout","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowEntry/properties/hard_timeout","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowEntry/properties/hard_timeout","state#/fields/observed_flows/field_type/json_schema/$defs/FlowEntry/properties/hard_timeout"]},
"group#d3592a1ac5d2686f98b97a762eb429bad54e0c8d879077120d6da3452af54e50":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[220,790],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d3592a1ac5d2686f98b97a762eb429bad54e0c8d879077120d6da3452af54e50","st":[57,930,3],"unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/socket_ports/field_type/array/object/name"]},
"group#c1ab5956d8ebd09a5bb36aece834fc597e3fa6869b71ba4705667b9fd21b2486":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"c1ab5956d8ebd09a5bb36aece834fc597e3fa6869b71ba4705667b9fd21b2486","st":[19,890,3],"unstructured":"unresolved","targets":["state#/fields/bridges/field_type/array/object/socket_ports/field_type/array/object/port_type"]},
"group#09437fc3a5e8044d2f4f8ea1ef2a4fa117cc5971c7929d1246ef11f32efccb6e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"09437fc3a5e8044d2f4f8ea1ef2a4fa117cc5971c7929d1246ef11f32efccb6e","st":[50,860,3],"unstructured":"no","targets":["state#/fields/bridges/field_type/array/object/socket_ports/field_type/array/object/ofport"]},
"group#518d095b69d8a36cc73aa83771a2ac22137e098e72a7b094b5fdc6343c60cfc3":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"518d095b69d8a36cc73aa83771a2ac22137e098e72a7b094b5fdc6343c60cfc3","st":[19,880,3],"unstructured":"no","targets":["method_input:set_fail_mode#/methods/set_fail_mode/args/properties/mode"]},
"group#479f6cf01940294a09d8792f8604d0e024da5015ffd38be3787ddc872d62fe39":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[60,950],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"479f6cf01940294a09d8792f8604d0e024da5015ffd38be3787ddc872d62fe39","st":[65,850,3],"unstructured":"yes","targets":["method_input:add_flow#/methods/add_flow/args/properties/flow"]},
"group#9e40fcbac0a11a82a2f89e7a9cb2a06eff842bfa1b0913d1d726847dfbfe81f8":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[70,940],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9e40fcbac0a11a82a2f89e7a9cb2a06eff842bfa1b0913d1d726847dfbfe81f8","st":[65,870,3],"unstructured":"yes","targets":["method_input:delete_flow#/methods/delete_flow/args/properties/expected"]},
"group#7e3aac6075e0b5092a0453e96e8525f613de10b3e472b4cc1765077bccbff320":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[60,950],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7e3aac6075e0b5092a0453e96e8525f613de10b3e472b4cc1765077bccbff320","st":[65,880,3],"unstructured":"yes","targets":["method_input:modify_flow#/methods/modify_flow/args/properties/expected"]},
"group#010a18d06d49803eaa754535a51ca267a4199ae91bc664d46cfcf704b2301d7d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[40,960],"pii":[120,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"010a18d06d49803eaa754535a51ca267a4199ae91bc664d46cfcf704b2301d7d","st":[65,820,3],"unstructured":"yes","targets":["method_input:modify_flow#/methods/modify_flow/args/properties/replacement"]},
"group#c4eb0f01e9ea665c9d9e78c970f52f4d4024e212263119fba861ba006e68149f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[20,980],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c4eb0f01e9ea665c9d9e78c970f52f4d4024e212263119fba861ba006e68149f","st":[3,670,3],"unstructured":"yes","targets":["state#/fields/bridges/field_type/array"]},
"group#912ed0c68ca64b2687145709edc5c0fbe839aa6a27e7e0eb2ff26f34c45f2473":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"912ed0c68ca64b2687145709edc5c0fbe839aa6a27e7e0eb2ff26f34c45f2473","st":[3,540,3],"unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/flows/field_type/array"]},
"group#ef904389c58cc8d0abffd7136f270a317e7ceb3ffc75875ba7305af4af670f3f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"infrastructure","ip":[30,980],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ef904389c58cc8d0abffd7136f270a317e7ceb3ffc75875ba7305af4af670f3f","st":[3,920,3],"unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema"]},
"group#9591cbbcd41f0e2d0384bd428e287ebfcbcfac23839ccafe61cb7eeb23c6dfe9":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"code_schema","ip":[20,980],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9591cbbcd41f0e2d0384bd428e287ebfcbcfac23839ccafe61cb7eeb23c6dfe9","st":[65,450,3],"unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction","state#/fields/flows/field_type/json_schema/$defs/FlowAction","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction"]},
"group#10cf9d3227c5d75e5df652a3e98df8663c24e6dffcf8b4e81aaebb93079b4880":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"infrastructure","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"10cf9d3227c5d75e5df652a3e98df8663c24e6dffcf8b4e81aaebb93079b4880","st":[65,1000,2],"unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/0","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/0","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/0","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/0","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/0","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/0","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/0","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/0","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/0"]},
"group#672b6f03449e8d857b253e48ac0e12c5f441d35fa3c8cabcaa551cb4d5ce1b77":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"code_schema","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"672b6f03449e8d857b253e48ac0e12c5f441d35fa3c8cabcaa551cb4d5ce1b77","st":[58,1000,2],"unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/0/additionalProperties","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/0/additionalProperties","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/0/additionalProperties","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/0/additionalProperties","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/0/additionalProperties","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/0/additionalProperties","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/0/additionalProperties","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/0/additionalProperties","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/0/additionalProperties"]},
"group#a2785bf6167da95593acb7ef5fcefe99235a2be5159d448ec3231ac0f9d47d16":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a2785bf6167da95593acb7ef5fcefe99235a2be5159d448ec3231ac0f9d47d16","st":[50,900,3],"unstructured":"yes","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/0/properties/port","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/0/properties/port","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/0/properties/port","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/0/properties/port","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/0/properties/port","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/0/properties/port","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/0/properties/port","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/0/properties/port","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/0/properties/port"]},
"group#d0fd02360e2191d80b8dc3749930c9be6357cf54b05e201ea2653c8d6d1192e4":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"d0fd02360e2191d80b8dc3749930c9be6357cf54b05e201ea2653c8d6d1192e4","st":[19,650,3],"unstructured":"yes","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/0/properties/type","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/0/properties/type","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/0/properties/type","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/0/properties/type","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/0/properties/type","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/0/properties/type","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/0/properties/type","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/0/properties/type","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/0/properties/type"]},
"group#e536a9b6d97109c4c9125ca1eb38f85e0f0099407204c473a5e40a769ccf0c04":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"code_schema","ip":[20,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"e536a9b6d97109c4c9125ca1eb38f85e0f0099407204c473a5e40a769ccf0c04","st":[65,1000,2],"unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/1","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/1","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/1","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/1","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/1","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/1","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/1","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/1","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/1"]},
"group#98e3b8b14ec8dafab055c6b8628db7d2ae78616e68d2f00080192390434e6671":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"code_schema","ip":[20,980],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"98e3b8b14ec8dafab055c6b8628db7d2ae78616e68d2f00080192390434e6671","st":[58,1000,2],"unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/1/additionalProperties","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/1/additionalProperties","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/1/additionalProperties","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/1/additionalProperties","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/1/additionalProperties","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/1/additionalProperties","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/1/additionalProperties","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/1/additionalProperties","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/1/additionalProperties"]},
"group#b59fac8d5c04148330d8d2dbe20c3636453f9efc92a97225c0466ff9e971a834":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b59fac8d5c04148330d8d2dbe20c3636453f9efc92a97225c0466ff9e971a834","st":[30,660,3],"unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/1/properties/register","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/1/properties/register","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/1/properties/register","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/1/properties/register","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/1/properties/register","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/1/properties/register","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/1/properties/register","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/1/properties/register","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/1/properties/register"]},
"group#5ed031c33e8d5ccecf9ef025a45c953b08e35ec7cb4ce1864e100570d3f7ea9d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"5ed031c33e8d5ccecf9ef025a45c953b08e35ec7cb4ce1864e100570d3f7ea9d","st":[19,990,3],"unstructured":"yes","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/1/properties/type","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/1/properties/type","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/1/properties/type","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/1/properties/type","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/1/properties/type","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/1/properties/type","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/1/properties/type","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/1/properties/type","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/1/properties/type"]},
"group#d4758ba6bccb79e890099484fa6bad834e6d95a59179d5ed212d85bad00d1ebb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"infrastructure","ip":[20,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d4758ba6bccb79e890099484fa6bad834e6d95a59179d5ed212d85bad00d1ebb","st":[30,990,3],"unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/1/properties/value","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/1/properties/value","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/1/properties/value","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/1/properties/value","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/1/properties/value","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/1/properties/value","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/1/properties/value","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/1/properties/value","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/1/properties/value"]},
"group#a9f1cb2fa76fb9418b00656339a189cdbd74d8c766aa9de67ea6898594000db4":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"infrastructure","ip":[20,980],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"a9f1cb2fa76fb9418b00656339a189cdbd74d8c766aa9de67ea6898594000db4","st":[65,1000,2],"unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/2","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/2","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/2","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/2","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/2","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/2","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/2","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/2","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/2"]},
"group#d26326db2c4f0a67a2061403ff849beda59746e308df8a9f355bf991a94cf145":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"code_schema","ip":[20,980],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d26326db2c4f0a67a2061403ff849beda59746e308df8a9f355bf991a94cf145","st":[58,1000,2],"unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/2/additionalProperties","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/2/additionalProperties","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/2/additionalProperties","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/2/additionalProperties","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/2/additionalProperties","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/2/additionalProperties","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/2/additionalProperties","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/2/additionalProperties","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/2/additionalProperties"]},
"group#cc945ec1f78f0e1d09ce5d5654d0a9d4ced3700e16effe5712686eea465f52f2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cc945ec1f78f0e1d09ce5d5654d0a9d4ced3700e16effe5712686eea465f52f2","st":[30,600,3],"unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/2/properties/table","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/2/properties/table","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/2/properties/table","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/2/properties/table","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/2/properties/table","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/2/properties/table","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/2/properties/table","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/2/properties/table","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/2/properties/table"]},
"group#2fe041caf3823e0812f07b0f2c5f5052b5bde6b5cffa678964f469851d9246f6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"infrastructure","ip":[20,980],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"2fe041caf3823e0812f07b0f2c5f5052b5bde6b5cffa678964f469851d9246f6","st":[19,1000,3],"unstructured":"yes","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/2/properties/type","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/2/properties/type","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/2/properties/type","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/2/properties/type","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/2/properties/type","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/2/properties/type","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/2/properties/type","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/2/properties/type","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/2/properties/type"]},
"group#e3c2a7304cb8377a699c5f3bf63529ca1f5a805a4c8b850162854af88bc35e98":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"infrastructure","ip":[40,970],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"e3c2a7304cb8377a699c5f3bf63529ca1f5a805a4c8b850162854af88bc35e98","st":[65,1000,2],"unstructured":"yes","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/3","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/3","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/3","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/3","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/3","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/3","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/3","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/3","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/3"]},
"group#0ea3ab1ab31a9d91cd6706cd779da6fc8b1a3b97652e4a5d1046f67d19715537":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"code_schema","ip":[30,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0ea3ab1ab31a9d91cd6706cd779da6fc8b1a3b97652e4a5d1046f67d19715537","st":[58,1000,2],"unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/3/additionalProperties","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/3/additionalProperties","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/3/additionalProperties","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/3/additionalProperties","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/3/additionalProperties","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/3/additionalProperties","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/3/additionalProperties","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/3/additionalProperties","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/3/additionalProperties"]},
"group#ac01438d2a813de04b17b0d0d824568d4ca01831f40436a3395c3ba0953dc396":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"infrastructure","ip":[30,980],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ac01438d2a813de04b17b0d0d824568d4ca01831f40436a3395c3ba0953dc396","st":[5,430,3],"unstructured":"yes","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/3/properties/field","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/3/properties/field","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/3/properties/field","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/3/properties/field","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/3/properties/field","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/3/properties/field","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/3/properties/field","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/3/properties/field","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/3/properties/field"]},
"group#5ecea601e7e7efc351d899f4eff12f3e8c780e81f14ab97a8bc9bb53d42d2351":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"infrastructure","ip":[20,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5ecea601e7e7efc351d899f4eff12f3e8c780e81f14ab97a8bc9bb53d42d2351","st":[19,920,3],"unstructured":"yes","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/3/properties/type","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/3/properties/type","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/3/properties/type","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/3/properties/type","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/3/properties/type","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/3/properties/type","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/3/properties/type","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/3/properties/type","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/3/properties/type"]},
"group#8c4a39bf268f9a69dbfafd2ea51fedd343081deba3996a1b25d483bee99f0d57":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[50,960],"pii":[170,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8c4a39bf268f9a69dbfafd2ea51fedd343081deba3996a1b25d483bee99f0d57","st":[66,690,3],"unstructured":"yes","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/3/properties/value","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/3/properties/value","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/3/properties/value","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/3/properties/value","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/3/properties/value","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/3/properties/value","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/3/properties/value","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/3/properties/value","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/3/properties/value"]},
"group#6f5d028aa2604f81df30121e5c5e92962240200fe87b87fb71b341820f6d913b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"infrastructure","ip":[20,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"6f5d028aa2604f81df30121e5c5e92962240200fe87b87fb71b341820f6d913b","st":[65,1000,2],"unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/4","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/4","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/4","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/4","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/4","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/4","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/4","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/4","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/4"]},
"group#609143c39c4853ee031e9525376366f77665f6975cdbabf26ba5c51d7ae7a2ff":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"code_schema","ip":[20,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"609143c39c4853ee031e9525376366f77665f6975cdbabf26ba5c51d7ae7a2ff","st":[58,1000,2],"unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/4/additionalProperties","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/4/additionalProperties","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/4/additionalProperties","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/4/additionalProperties","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/4/additionalProperties","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/4/additionalProperties","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/4/additionalProperties","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/4/additionalProperties","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/4/additionalProperties"]},
"group#62711832621cbba0698dcf07c88fb4e27114b29c95a43d20d240d2a7cbd982df":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"62711832621cbba0698dcf07c88fb4e27114b29c95a43d20d240d2a7cbd982df","st":[19,980,3],"unstructured":"yes","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/4/properties/type","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/4/properties/type","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/4/properties/type","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/4/properties/type","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/4/properties/type","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/4/properties/type","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/4/properties/type","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/4/properties/type","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/4/properties/type"]},
"group#5ee0c7f02f93144655e43e3f01d7c181a4131826042938c1d23d285a086fe179":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"code_schema","ip":[20,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"5ee0c7f02f93144655e43e3f01d7c181a4131826042938c1d23d285a086fe179","st":[65,1000,2],"unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/5","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/5","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/5","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/5","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/5","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/5","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/5","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/5","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/5"]},
"group#f6290be968414564f94b94a4ca5c74ac5ce1c34a6ff32e5787d1f20dbda4f84c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f6290be968414564f94b94a4ca5c74ac5ce1c34a6ff32e5787d1f20dbda4f84c","st":[58,1000,2],"unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/5/additionalProperties","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/5/additionalProperties","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/5/additionalProperties","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/5/additionalProperties","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/5/additionalProperties","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/5/additionalProperties","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/5/additionalProperties","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/5/additionalProperties","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/5/additionalProperties"]},
"group#6a0254a62269926122ce081835c1c2c6b90ed9ec28a3925e5c4435bf81c0f428":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6a0254a62269926122ce081835c1c2c6b90ed9ec28a3925e5c4435bf81c0f428","st":[19,970,3],"unstructured":"unresolved","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/5/properties/type","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/5/properties/type","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/5/properties/type","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/5/properties/type","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/5/properties/type","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/5/properties/type","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/5/properties/type","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/5/properties/type","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/5/properties/type"]},
"group#28f4c5a92392eed859fe378fe8d22a31f720702392ef30508dce30c87f6cc39b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"28f4c5a92392eed859fe378fe8d22a31f720702392ef30508dce30c87f6cc39b","st":[65,1000,2],"unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/6","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/6","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/6","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/6","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/6","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/6","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/6","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/6","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/6"]},
"group#87b1c3c8ec2565c6f0196208602279faaf5c488b5fc2b092950cd7ff405530b8":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"code_schema","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"87b1c3c8ec2565c6f0196208602279faaf5c488b5fc2b092950cd7ff405530b8","st":[58,1000,2],"unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/6/additionalProperties","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/6/additionalProperties","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/6/additionalProperties","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/6/additionalProperties","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/6/additionalProperties","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/6/additionalProperties","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/6/additionalProperties","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/6/additionalProperties","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/6/additionalProperties"]},
"group#38a62b432d26278d54f5183b9c6fd89b28edd5f982d70a36704d0ca37fdb96ff":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"38a62b432d26278d54f5183b9c6fd89b28edd5f982d70a36704d0ca37fdb96ff","st":[62,930,3],"unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/6/properties/max_len","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/6/properties/max_len","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/6/properties/max_len","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/6/properties/max_len","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/6/properties/max_len","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/6/properties/max_len","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/6/properties/max_len","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/6/properties/max_len","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/6/properties/max_len"]},
"group#e96c53ec7edc36e3072796789df6103586b0604519368143772a557732931379":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e96c53ec7edc36e3072796789df6103586b0604519368143772a557732931379","st":[19,970,3],"unstructured":"unresolved","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/6/properties/type","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/6/properties/type","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/6/properties/type","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/6/properties/type","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/6/properties/type","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/6/properties/type","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/6/properties/type","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/6/properties/type","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/6/properties/type"]},
"group#6de11b973cfacbea1041dbd5765dac0a47f1d624e379810f2368f49993b3104e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"infrastructure","ip":[20,990],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"6de11b973cfacbea1041dbd5765dac0a47f1d624e379810f2368f49993b3104e","st":[65,1000,2],"unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/7","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/7","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/7","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/7","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/7","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/7","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/7","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/7","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/7"]},
"group#326432f27ab9ca065691a75529f386a428b3796395f478517228e84b86c4ddd2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"code_schema","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"326432f27ab9ca065691a75529f386a428b3796395f478517228e84b86c4ddd2","st":[58,1000,2],"unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/7/additionalProperties","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/7/additionalProperties","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/7/additionalProperties","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/7/additionalProperties","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/7/additionalProperties","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/7/additionalProperties","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/7/additionalProperties","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/7/additionalProperties","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/7/additionalProperties"]},
"group#6cd1a3c9715db1cc46277667f2ee03f9b275d3200a57573ef7fe77c43deaa561":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[560,510]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6cd1a3c9715db1cc46277667f2ee03f9b275d3200a57573ef7fe77c43deaa561","st":[31,990,3],"unstructured":"yes","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/7/properties/ip","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/7/properties/ip","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/7/properties/ip","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/7/properties/ip","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/7/properties/ip","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/7/properties/ip","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/7/properties/ip","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/7/properties/ip","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/7/properties/ip"]},
"group#c4123a060d62725fea567c53f18b27655a9a0f5d017eeafb1ce15fb4cf506786":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[0,1000],"pii":[460,560]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c4123a060d62725fea567c53f18b27655a9a0f5d017eeafb1ce15fb4cf506786","st":[34,990,3],"unstructured":"yes","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/7/properties/mac","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/7/properties/mac","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/7/properties/mac","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/7/properties/mac","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/7/properties/mac","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/7/properties/mac","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/7/properties/mac","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/7/properties/mac","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/7/properties/mac"]},
"group#8bcf35f8163cf02cf6356fd638720a67ac222bbff3fc8b3d59c2f7c4716740a7":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"8bcf35f8163cf02cf6356fd638720a67ac222bbff3fc8b3d59c2f7c4716740a7","st":[19,1000,3],"unstructured":"yes","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowAction/oneOf/7/properties/type","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowAction/oneOf/7/properties/type","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowAction/oneOf/7/properties/type","method_result:add_flow#/methods/add_flow/returns/$defs/FlowAction/oneOf/7/properties/type","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowAction/oneOf/7/properties/type","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowAction/oneOf/7/properties/type","state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/$defs/FlowAction/oneOf/7/properties/type","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/7/properties/type","state#/fields/observed_flows/field_type/json_schema/$defs/FlowAction/oneOf/7/properties/type"]},
"group#bc82f90ac217e1b2326e2541acea10b38125f9bd1466c043961d2bd19cd8edb3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[20,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"bc82f90ac217e1b2326e2541acea10b38125f9bd1466c043961d2bd19cd8edb3","st":[59,1000,2],"unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/flows/field_type/array/object/actions/field_type/json_schema/items"]},
"group#4b572f0f52d2c37fdcdbf401d61cd973001f5718ff7146aba406397b3ed5e810":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"4b572f0f52d2c37fdcdbf401d61cd973001f5718ff7146aba406397b3ed5e810","st":[17,1000,3],"unstructured":"no","targets":["state#/fields/bridges/field_type/array/object/flows/field_type/array/object/hard_timeout"]},
"group#c5edce4f0634961a730994da645bd21c53161a442e96145b6d2401e3db905e16":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"c5edce4f0634961a730994da645bd21c53161a442e96145b6d2401e3db905e16","st":[17,1000,3],"unstructured":"no","targets":["state#/fields/bridges/field_type/array/object/flows/field_type/array/object/idle_timeout"]},
"group#8d8487a171b6a53e6139c700a37683ef6152280fa899adc9bab060e89c0fb271":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[70,960],"pii":[180,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8d8487a171b6a53e6139c700a37683ef6152280fa899adc9bab060e89c0fb271","st":[35,430,3],"unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/flows/field_type/array/object/match_fields/field_type/json_schema"]},
"group#b49d7a1ef3b0d08232a4abfad613cfff0959d3639991200e3488cc6abd04693e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"infrastructure","ip":[60,950],"pii":[200,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b49d7a1ef3b0d08232a4abfad613cfff0959d3639991200e3488cc6abd04693e","st":[66,510,3],"unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/flows/field_type/array/object/match_fields/field_type/json_schema/additionalProperties"]},
"group#acccdc6e480d8e9e36e59ce6a5dc0d7368af48a800b3157b14a4aac0d941b780":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"acccdc6e480d8e9e36e59ce6a5dc0d7368af48a800b3157b14a4aac0d941b780","st":[29,690,3],"unstructured":"no","targets":["state#/fields/bridges/field_type/array/object/flows/field_type/array/object/table"]},
"group#1457c227fe30131316c2c9de4ef4bbf6fd39bfec80e90998bdf81196562229b0":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[20,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1457c227fe30131316c2c9de4ef4bbf6fd39bfec80e90998bdf81196562229b0","st":[3,920,3],"unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/socket_ports/field_type/array"]},
"group#99ffe415dd2d653d87856ab70afc3c34137199920b02010ec1e50c3e32e8c304":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"99ffe415dd2d653d87856ab70afc3c34137199920b02010ec1e50c3e32e8c304","st":[58,700,3],"unstructured":"no","targets":["state#/fields/bridges/field_type/array/object/socket_ports/field_type/array/object/port_type/field_type/one_of/0"]},
"group#aba9ee78e78664c7967611dd2b70b6f1a39daccf52dcf3edd25bd7ac3d085cf3":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"aba9ee78e78664c7967611dd2b70b6f1a39daccf52dcf3edd25bd7ac3d085cf3","st":[58,750,3],"unstructured":"no","targets":["state#/fields/bridges/field_type/array/object/socket_ports/field_type/array/object/port_type/field_type/one_of/1"]},
"group#2321b6094947229e22e9d3278b2c28628cfe1d94d4ab160d38c0f7a6bc9c896a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"infrastructure","ip":[20,990],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2321b6094947229e22e9d3278b2c28628cfe1d94d4ab160d38c0f7a6bc9c896a","st":[35,930,3],"unstructured":"yes","targets":["state#/fields/flows/field_type/json_schema"]},
"group#b8ca2d2483b457d5b36d33c068252b807b070f4dbd4c29681b4c8274e795df1e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"infrastructure","ip":[30,980],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"b8ca2d2483b457d5b36d33c068252b807b070f4dbd4c29681b4c8274e795df1e","st":[65,1000,3],"unstructured":"yes","targets":["state#/fields/flows/field_type/json_schema/$defs/FlowChild"]},
"group#72ac6f9534eb4cfd3cb39f4b9f938fe4d410bcaa1752c5dc7adf1d79b53dd9a3":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"code_schema","ip":[20,980],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"72ac6f9534eb4cfd3cb39f4b9f938fe4d410bcaa1752c5dc7adf1d79b53dd9a3","st":[58,1000,2],"unstructured":"no","targets":["state#/fields/flows/field_type/json_schema/$defs/FlowChild/additionalProperties"]},
"group#61074f3310eaabeca35459f618666249af211d69146bf609c5e4b3960a7fee7a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"infrastructure","ip":[30,980],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"61074f3310eaabeca35459f618666249af211d69146bf609c5e4b3960a7fee7a","st":[59,1000,2],"unstructured":"unresolved","targets":["state#/fields/flows/field_type/json_schema/$defs/FlowChild/properties/actions/items"]},
"group#f7aead27becdc6ce286b6025eff05042b24b2393d97bf6962d84601fc44e1d17":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f7aead27becdc6ce286b6025eff05042b24b2393d97bf6962d84601fc44e1d17","st":[66,650,3],"unstructured":"yes","targets":["state#/fields/flows/field_type/json_schema/$defs/FlowChild/properties/flags/items"]},
"group#ae5b445bd52623e36ea87b13d7559dc0c7d10ddccbe85e5d4842577aa1ab4bfc":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[30,980],"pii":[270,740]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ae5b445bd52623e36ea87b13d7559dc0c7d10ddccbe85e5d4842577aa1ab4bfc","st":[35,910,3],"unstructured":"yes","targets":["state#/fields/flows/field_type/json_schema/$defs/FlowChild/properties/match"]},
"group#1e8d0faf6e18cbd7c3ef64a9407a26783fea6368d46d7b5002ad2de095286b10":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"infrastructure","ip":[20,980],"pii":[350,650]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1e8d0faf6e18cbd7c3ef64a9407a26783fea6368d46d7b5002ad2de095286b10","st":[66,620,3],"unstructured":"yes","targets":["state#/fields/flows/field_type/json_schema/$defs/FlowChild/properties/match/additionalProperties"]},
"group#26364b2842b5a89e4ddb777cbd89801201aa52abcf28bc5c85f6bbbcb9b202f2":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"infrastructure","ip":[20,980],"pii":[170,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"26364b2842b5a89e4ddb777cbd89801201aa52abcf28bc5c85f6bbbcb9b202f2","st":[65,1000,2],"unstructured":"yes","targets":["state#/fields/flows/field_type/json_schema/additionalProperties"]},
"group#966a647bf3875657e7cac8d978ef3c35d201ee34e844987e6ef30d0bf51c7703":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"infrastructure","ip":[20,980],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"966a647bf3875657e7cac8d978ef3c35d201ee34e844987e6ef30d0bf51c7703","st":[59,1000,2],"unstructured":"unresolved","targets":["state#/fields/flows/field_type/json_schema/additionalProperties/additionalProperties"]},
"group#020b74c1bceab8cffd0f3eafb8a969af796a767170065e84f6adf5364eea8410":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[30,970],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"020b74c1bceab8cffd0f3eafb8a969af796a767170065e84f6adf5364eea8410","st":[35,860,3],"unstructured":"unresolved","targets":["state#/fields/observed_flows/field_type/json_schema"]},
"group#03e2447947e559e42b0fd535fc3d43018c44850a95310e36efd8388c1753cc26":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"infrastructure","ip":[10,990],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"03e2447947e559e42b0fd535fc3d43018c44850a95310e36efd8388c1753cc26","st":[65,1000,3],"unstructured":"yes","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowEntry","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowEntry","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowEntry","method_result:add_flow#/methods/add_flow/returns/$defs/FlowEntry","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowEntry","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowEntry","state#/fields/observed_flows/field_type/json_schema/$defs/FlowEntry"]},
"group#b64219fb050947d44744f1e3079a15edacbe6951af0ffa8f61a530ae57072995":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"code_schema","ip":[30,970],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b64219fb050947d44744f1e3079a15edacbe6951af0ffa8f61a530ae57072995","st":[58,1000,2],"unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowEntry/additionalProperties","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowEntry/additionalProperties","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowEntry/additionalProperties","method_result:add_flow#/methods/add_flow/returns/$defs/FlowEntry/additionalProperties","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowEntry/additionalProperties","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowEntry/additionalProperties","state#/fields/observed_flows/field_type/json_schema/$defs/FlowEntry/additionalProperties"]},
"group#c3e6134a61b71c7fce9b28a89e5978131bfc5e7c8d8526c914e741ce53ac540d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c3e6134a61b71c7fce9b28a89e5978131bfc5e7c8d8526c914e741ce53ac540d","st":[59,1000,2],"unstructured":"unresolved","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowEntry/properties/actions/items","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowEntry/properties/actions/items","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowEntry/properties/actions/items","method_result:add_flow#/methods/add_flow/returns/$defs/FlowEntry/properties/actions/items","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowEntry/properties/actions/items","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowEntry/properties/actions/items","state#/fields/observed_flows/field_type/json_schema/$defs/FlowEntry/properties/actions/items"]},
"group#05390a627daa1010140da6078fa5a56a86a24b83c7cf4123c2ab4bb148f0b12b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[30,970],"pii":[180,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"05390a627daa1010140da6078fa5a56a86a24b83c7cf4123c2ab4bb148f0b12b","st":[66,680,3],"unstructured":"yes","targets":["method_input:add_flow#/methods/add_flow/args/$defs/FlowEntry/properties/match_fields/additionalProperties","method_input:delete_flow#/methods/delete_flow/args/$defs/FlowEntry/properties/match_fields/additionalProperties","method_input:modify_flow#/methods/modify_flow/args/$defs/FlowEntry/properties/match_fields/additionalProperties","method_result:add_flow#/methods/add_flow/returns/$defs/FlowEntry/properties/match_fields/additionalProperties","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowEntry/properties/match_fields/additionalProperties","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowEntry/properties/match_fields/additionalProperties","state#/fields/observed_flows/field_type/json_schema/$defs/FlowEntry/properties/match_fields/additionalProperties"]},
"group#b9cd87fd9ae0612c0f238151059e9c8fe837f414bc11c0884a105839fe9dac6f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"infrastructure","ip":[20,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"b9cd87fd9ae0612c0f238151059e9c8fe837f414bc11c0884a105839fe9dac6f","st":[65,1000,3],"unstructured":"yes","targets":["state#/fields/observed_flows/field_type/json_schema/$defs/FlowObservation"]},
"group#4f46c867c581fe379dfab2e7b6ae85673b704603f2749851ad96ffc56cbe770a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"infrastructure","ip":[20,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4f46c867c581fe379dfab2e7b6ae85673b704603f2749851ad96ffc56cbe770a","st":[65,1000,2],"unstructured":"yes","targets":["state#/fields/observed_flows/field_type/json_schema/additionalProperties"]},
"group#7bc3db7227ed02bfdfe4cda9f39bb2499cf36104f76939519bf2527ec1bf3e28":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7bc3db7227ed02bfdfe4cda9f39bb2499cf36104f76939519bf2527ec1bf3e28","st":[59,1000,2],"unstructured":"unresolved","targets":["state#/fields/observed_flows/field_type/json_schema/additionalProperties/additionalProperties"]},
"group#afe0614557bf0c5435bf04ccc382578a004049aca4deab124667f72574a7d004":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":780,"context":"infrastructure","ip":[20,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"afe0614557bf0c5435bf04ccc382578a004049aca4deab124667f72574a7d004","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:add_flow#/methods/add_flow/args"]},
"group#6e12fe76e67eb8f40bd45197de90b6463fc64c4e5488e1911299c55d4061dcac":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6e12fe76e67eb8f40bd45197de90b6463fc64c4e5488e1911299c55d4061dcac","st":[58,1000,2],"unstructured":"no","targets":["method_input:add_flow#/methods/add_flow/args/additionalProperties"]},
"group#3e2dce18f9d5b333e191b11bc5c10754a7da18b149e06ec73da7f4c8939457e3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3e2dce18f9d5b333e191b11bc5c10754a7da18b149e06ec73da7f4c8939457e3","st":[57,860,3],"unstructured":"yes","targets":["method_input:add_flow#/methods/add_flow/args/properties/bridge"]},
"group#893004895bf695d9848c7a1f2eae885d3abc29124fb538d26f55cb03aef27432":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[20,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"893004895bf695d9848c7a1f2eae885d3abc29124fb538d26f55cb03aef27432","st":[65,1000,2],"unstructured":"yes","targets":["method_result:add_flow#/methods/add_flow/returns"]},
"group#a24527238fd8fa84126e44aa9b04245392cb36ad76efec21f6d89d34c37e7ee0":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"structural_metadata","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"a24527238fd8fa84126e44aa9b04245392cb36ad76efec21f6d89d34c37e7ee0","st":[19,760,3],"unstructured":"unresolved","targets":["method_result:add_flow#/methods/add_flow/returns/$defs/FlowMutationKind","method_result:delete_flow#/methods/delete_flow/returns/$defs/FlowMutationKind","method_result:modify_flow#/methods/modify_flow/returns/$defs/FlowMutationKind"]},
"group#503f9316dab0e846be7aae57575e340696d685ffa4775985260a7f3c38031484":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[20,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"503f9316dab0e846be7aae57575e340696d685ffa4775985260a7f3c38031484","st":[65,810,3],"unstructured":"unresolved","targets":["method_result:add_flow#/methods/add_flow/returns/properties/after"]},
"group#5478350f04cb5cee5ec5f9d00e3e7094ddb51d3a861b3b3d8ea774eeed74c287":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5478350f04cb5cee5ec5f9d00e3e7094ddb51d3a861b3b3d8ea774eeed74c287","st":[59,1000,2],"unstructured":"unresolved","targets":["method_result:add_flow#/methods/add_flow/returns/properties/after/anyOf/0"]},
"group#76afe11ca15ed9b759e227d55af31401f6e719891815b948b7dae7751ae37947":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"structural_metadata","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"76afe11ca15ed9b759e227d55af31401f6e719891815b948b7dae7751ae37947","st":[40,1000,2],"unstructured":"no","targets":["method_result:add_flow#/methods/add_flow/returns/properties/after/anyOf/1"]},
"group#e921fd0575fbd5854e2868d8c020c4b14e04ea80132961c651822358b0d2b64d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[20,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"e921fd0575fbd5854e2868d8c020c4b14e04ea80132961c651822358b0d2b64d","st":[65,870,3],"unstructured":"unresolved","targets":["method_result:add_flow#/methods/add_flow/returns/properties/before"]},
"group#e765f066d7853e9175a8010fa102ea251acda53eb3aef343e3dfb262c3044e2e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e765f066d7853e9175a8010fa102ea251acda53eb3aef343e3dfb262c3044e2e","st":[59,1000,2],"unstructured":"yes","targets":["method_result:add_flow#/methods/add_flow/returns/properties/before/anyOf/0"]},
"group#178160ef3e53e515db7e52f6f6dddf89b0343f32fb94687ac72bdd78269cfdcd":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"structural_metadata","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"178160ef3e53e515db7e52f6f6dddf89b0343f32fb94687ac72bdd78269cfdcd","st":[40,1000,2],"unstructured":"no","targets":["method_result:add_flow#/methods/add_flow/returns/properties/before/anyOf/1"]},
"group#292841b8d7f35281e5876150965e2ebe9c3c8441dd339b49fdd30d0e76f1e30b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"292841b8d7f35281e5876150965e2ebe9c3c8441dd339b49fdd30d0e76f1e30b","st":[57,700,3],"unstructured":"yes","targets":["method_result:add_flow#/methods/add_flow/returns/properties/bridge"]},
"group#54515eb26b5a2893cf19803baefefe559ab0a22566773d663e9bd5b982219cb9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"infrastructure","ip":[0,1000],"pii":[40,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"54515eb26b5a2893cf19803baefefe559ab0a22566773d663e9bd5b982219cb9","st":[68,970,3],"unstructured":"no","targets":["method_result:add_flow#/methods/add_flow/returns/properties/observed_at_unix"]},
"group#6bd7067013ecfb2493ef3063e85c02396b9781a57097ee11eb6217694c3f07ce":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"infrastructure","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"6bd7067013ecfb2493ef3063e85c02396b9781a57097ee11eb6217694c3f07ce","st":[19,500,3],"unstructured":"no","targets":["method_result:add_flow#/methods/add_flow/returns/properties/operation"]},
"group#dd4c0daa9668cb623d8c897bc09188fe76a40f7743095681acf00a80f26bf007":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"dd4c0daa9668cb623d8c897bc09188fe76a40f7743095681acf00a80f26bf007","st":[1,1000,3],"unstructured":"no","targets":["method_result:add_flow#/methods/add_flow/returns/properties/verified"]},
"group#105717660b8846f9f9494d8d19cb5999325149c0397d30dae710647813a234a7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"infrastructure","ip":[10,990],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"105717660b8846f9f9494d8d19cb5999325149c0397d30dae710647813a234a7","st":[65,1000,2],"unstructured":"yes","targets":["method_input:attach_controller_safe#/methods/attach_controller_safe/args"]},
"group#f05b80e8ac82735c3d73a68db5cebc81a2d6e590fd88458847dd2b9f56f81f85":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f05b80e8ac82735c3d73a68db5cebc81a2d6e590fd88458847dd2b9f56f81f85","st":[57,890,3],"unstructured":"yes","targets":["method_input:attach_controller_safe#/methods/attach_controller_safe/args/properties/bridge"]},
"group#f9cda2237ee317c7f94c5f3b457f15cfe76fb5eae4de8f057428a27464ab633e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[10,990],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f9cda2237ee317c7f94c5f3b457f15cfe76fb5eae4de8f057428a27464ab633e","st":[70,360,3],"unstructured":"yes","targets":["method_input:attach_controller_safe#/methods/attach_controller_safe/args/properties/endpoint"]},
"group#125bb25df68b47c9ee6153f444fb5396ef0e1a38ecd4c12c3851f95b91237152":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"125bb25df68b47c9ee6153f444fb5396ef0e1a38ecd4c12c3851f95b91237152","st":[65,1000,2],"unstructured":"yes","targets":["method_result:attach_controller_safe#/methods/attach_controller_safe/returns"]},
"group#837c1f983673685fd7bd7f41cfb7cba3d5c3565a7273594bf260866f2cee7089":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"837c1f983673685fd7bd7f41cfb7cba3d5c3565a7273594bf260866f2cee7089","st":[57,860,3],"unstructured":"yes","targets":["method_result:attach_controller_safe#/methods/attach_controller_safe/returns/properties/bridge"]},
"group#92f48b46f4277800626e302909c6207a60ac2a0e89ef5bac4d51977cdd8dae2e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"92f48b46f4277800626e302909c6207a60ac2a0e89ef5bac4d51977cdd8dae2e","st":[19,300,3],"unstructured":"yes","targets":["method_result:attach_controller_safe#/methods/attach_controller_safe/returns/properties/connection_mode"]},
"group#81af820effe718465ec769f35eccc7822439b8f5bd14d220511ef9ad06e51a73":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"81af820effe718465ec769f35eccc7822439b8f5bd14d220511ef9ad06e51a73","st":[3,990,3],"unstructured":"yes","targets":["method_result:attach_controller_safe#/methods/attach_controller_safe/returns/properties/controllers"]},
"group#4b11ca51feeafb3ca57ac6275f4475c03c29777643c065aa5511599207380d94":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4b11ca51feeafb3ca57ac6275f4475c03c29777643c065aa5511599207380d94","st":[66,360,3],"unstructured":"yes","targets":["method_result:attach_controller_safe#/methods/attach_controller_safe/returns/properties/controllers/items"]},
"group#2df09fb0f3a4ed77fd0a4546cd627a32577e4a5b082eb029923a619a706f7b88":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2df09fb0f3a4ed77fd0a4546cd627a32577e4a5b082eb029923a619a706f7b88","st":[1,1000,3],"unstructured":"no","targets":["method_result:attach_controller_safe#/methods/attach_controller_safe/returns/properties/disable_in_band"]},
"group#a2e48de0712522f8f179b8f43a6b67fae702aeaa21a1ba1e21ad36faa266c285":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"a2e48de0712522f8f179b8f43a6b67fae702aeaa21a1ba1e21ad36faa266c285","st":[66,290,3],"unstructured":"yes","targets":["method_result:attach_controller_safe#/methods/attach_controller_safe/returns/properties/fail_mode"]},
"group#f3fedeedbc7621573d89e7cc612beea2bdcef596322d4c2c7cee8d598ca8635c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f3fedeedbc7621573d89e7cc612beea2bdcef596322d4c2c7cee8d598ca8635c","st":[66,360,3],"unstructured":"yes","targets":["method_result:attach_controller_safe#/methods/attach_controller_safe/returns/properties/fallback_cookie"]},
"group#b0720299360050976bb626912fd88801e49734ef0c6583924a49d5f6a8c1877c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b0720299360050976bb626912fd88801e49734ef0c6583924a49d5f6a8c1877c","st":[1,1000,3],"unstructured":"no","targets":["method_result:attach_controller_safe#/methods/attach_controller_safe/returns/properties/fallback_normal"]},
"group#a53e0f0e039d88473529914adfb6a7956a08308753d34a71d9a35760942fb881":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"a53e0f0e039d88473529914adfb6a7956a08308753d34a71d9a35760942fb881","st":[30,910,3],"unstructured":"no","targets":["method_result:attach_controller_safe#/methods/attach_controller_safe/returns/properties/fallback_priority"]},
"group#8d8227c6a878f008f2790866f4629c0fc151e03918c6677554320b797a355d2f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8d8227c6a878f008f2790866f4629c0fc151e03918c6677554320b797a355d2f","st":[65,1000,2],"unstructured":"yes","targets":["method_input:del_controller#/methods/del_controller/args"]},
"group#19365ec2c36290865c1b9f0efcf25094e8794463076e3f9f36947117290b3ac4":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"19365ec2c36290865c1b9f0efcf25094e8794463076e3f9f36947117290b3ac4","st":[57,880,3],"unstructured":"yes","targets":["method_input:del_controller#/methods/del_controller/args/properties/bridge"]},
"group#6266fadf3f401635ab0a1442f79bba85c54b89e4144b9118ba7df6c2d35b737e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6266fadf3f401635ab0a1442f79bba85c54b89e4144b9118ba7df6c2d35b737e","st":[65,1000,2],"unstructured":"no","targets":["method_result:del_controller#/methods/del_controller/returns"]},
"group#59751a0352d97f878945b93be2d8bef92353fd03a2a47683564bafa85ffdff51":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"59751a0352d97f878945b93be2d8bef92353fd03a2a47683564bafa85ffdff51","st":[1,1000,3],"unstructured":"no","targets":["method_result:del_controller#/methods/del_controller/returns/properties/success"]},
"group#72d3c7a47458e354a05bee0522b1f92b0853682d1f0564bc925821e1e29dd4c8":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"72d3c7a47458e354a05bee0522b1f92b0853682d1f0564bc925821e1e29dd4c8","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:delete_flow#/methods/delete_flow/args"]},
"group#4ebf6f85a7f0395dfd3aa661f4a8ee6aeb4496b8e3a6d7e9a9626bcf525ed109":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"code_schema","ip":[20,980],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4ebf6f85a7f0395dfd3aa661f4a8ee6aeb4496b8e3a6d7e9a9626bcf525ed109","st":[58,1000,2],"unstructured":"no","targets":["method_input:delete_flow#/methods/delete_flow/args/additionalProperties"]},
"group#db78ff550da86175b7561c739b731720c7e5a54d579f22120f03275b12d44d51":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"db78ff550da86175b7561c739b731720c7e5a54d579f22120f03275b12d44d51","st":[57,860,3],"unstructured":"yes","targets":["method_input:delete_flow#/methods/delete_flow/args/properties/bridge"]},
"group#a48a25371e36bf550cb26a0aac12096d86279a67b0e51212cb29028c7cf28bd1":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure","ip":[30,980],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"a48a25371e36bf550cb26a0aac12096d86279a67b0e51212cb29028c7cf28bd1","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:delete_flow#/methods/delete_flow/returns"]},
"group#8f802bfa776099b2beff0297b93edcbf5c255fe0ca7f8f5dc26b258ab1e7868c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8f802bfa776099b2beff0297b93edcbf5c255fe0ca7f8f5dc26b258ab1e7868c","st":[65,560,3],"unstructured":"unresolved","targets":["method_result:delete_flow#/methods/delete_flow/returns/properties/after"]},
"group#18c40677c8fa903491f5d81ed6a6e30751c5fdba2c479146e6e985889e039405":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"infrastructure","ip":[20,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"18c40677c8fa903491f5d81ed6a6e30751c5fdba2c479146e6e985889e039405","st":[59,1000,2],"unstructured":"yes","targets":["method_result:delete_flow#/methods/delete_flow/returns/properties/after/anyOf/0"]},
"group#0e2f24f7950b69b94b31091c6c2f6438556c1825b44c87588a02a3fedd4478f2":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"infrastructure","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0e2f24f7950b69b94b31091c6c2f6438556c1825b44c87588a02a3fedd4478f2","st":[40,1000,2],"unstructured":"no","targets":["method_result:delete_flow#/methods/delete_flow/returns/properties/after/anyOf/1"]},
"group#fcee4063ac243e60a8f1b3b98f8e0696f9269e03ce45759c6195724ee5f016f0":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[30,980],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"fcee4063ac243e60a8f1b3b98f8e0696f9269e03ce45759c6195724ee5f016f0","st":[65,590,3],"unstructured":"unresolved","targets":["method_result:delete_flow#/methods/delete_flow/returns/properties/before"]},
"group#d45193679ba0a2ecf6513717ee1094765b4b6eb1c046cbecd9e3a8e8edbf1a9b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[20,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d45193679ba0a2ecf6513717ee1094765b4b6eb1c046cbecd9e3a8e8edbf1a9b","st":[59,1000,2],"unstructured":"yes","targets":["method_result:delete_flow#/methods/delete_flow/returns/properties/before/anyOf/0"]},
"group#d326df7a9692a0c2300cf15668573ad9e8b63ec10d880a81b80a5c603016b40a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d326df7a9692a0c2300cf15668573ad9e8b63ec10d880a81b80a5c603016b40a","st":[40,1000,2],"unstructured":"no","targets":["method_result:delete_flow#/methods/delete_flow/returns/properties/before/anyOf/1"]},
"group#75765c984c8afbfa02875243441b36956522388bc0b8e0fad477813ef5cf03ee":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"75765c984c8afbfa02875243441b36956522388bc0b8e0fad477813ef5cf03ee","st":[57,850,3],"unstructured":"yes","targets":["method_result:delete_flow#/methods/delete_flow/returns/properties/bridge"]},
"group#50e452fde6d2b7a310df316fa73034a0730ff5056c3b74ef7fe85f055b7e69db":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_47f8704e370d838fbc634288_structured-v2_398","chunk_sha256":"714ea4f634219a25fc761830eca828848bafca74b30aabde300e5a27548c0469","source_sha256":"b8ff7f2b7f8232bbd42b14a4fbbe4dddc12ce81d556efcd76d19dd89519499b3","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_LOW-baseline-resolved-profile_catalog.json","version_id":"ver_47f8704e370d838fbc634288"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":570,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"50e452fde6d2b7a310df316fa73034a0730ff5056c3b74ef7fe85f055b7e69db","st":[68,990,3],"unstructured":"no","targets":["method_result:delete_flow#/methods/delete_flow/returns/properties/observed_at_unix"]},
"group#763bc38fd438594f45aeac339e739517fc1bce2e3297f337b35a49a03262a539":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"763bc38fd438594f45aeac339e739517fc1bce2e3297f337b35a49a03262a539","st":[19,600,3],"unstructured":"no","targets":["method_result:delete_flow#/methods/delete_flow/returns/properties/operation"]},
"group#b84fe2c69114d3989a7d9ff3c9b542ccea4f43057bb1d9df485057d1f85471ff":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"b84fe2c69114d3989a7d9ff3c9b542ccea4f43057bb1d9df485057d1f85471ff","st":[1,1000,3],"unstructured":"no","targets":["method_result:delete_flow#/methods/delete_flow/returns/properties/verified"]},
"group#b44466474f49f3ea62a73494683ef3dcd65e55923d5f0c04bd29829f64732d6d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b44466474f49f3ea62a73494683ef3dcd65e55923d5f0c04bd29829f64732d6d","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:get_datapath_health#/methods/get_datapath_health/args"]},
"group#7bb60e1ee63ce6fd18d45129dd9edd6b0182f7380daa54cfa5f8c9d4f18113a9":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7bb60e1ee63ce6fd18d45129dd9edd6b0182f7380daa54cfa5f8c9d4f18113a9","st":[57,900,3],"unstructured":"yes","targets":["method_input:get_datapath_health#/methods/get_datapath_health/args/properties/bridge"]},
"group#19362d510d835ed4bd400fee76b9eafe3ac7b789df1d026220cdf90f71411b3a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"19362d510d835ed4bd400fee76b9eafe3ac7b789df1d026220cdf90f71411b3a","st":[65,1000,2],"unstructured":"yes","targets":["method_result:get_datapath_health#/methods/get_datapath_health/returns"]},
"group#cce18b8ea8c06e9a99f832fc76c3cc5b807511ea1e3b6cff26b7fa4aa0aab4f7":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cce18b8ea8c06e9a99f832fc76c3cc5b807511ea1e3b6cff26b7fa4aa0aab4f7","st":[57,830,3],"unstructured":"yes","targets":["method_result:get_datapath_health#/methods/get_datapath_health/returns/properties/bridge"]},
"group#4f4831587694472038e261ee4bc653d6f09c30634c0587b11e6c6c74090dc5ba":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4f4831587694472038e261ee4bc653d6f09c30634c0587b11e6c6c74090dc5ba","st":[66,350,3],"unstructured":"yes","targets":["method_result:get_datapath_health#/methods/get_datapath_health/returns/properties/connection_mode"]},
"group#b8421371fdb9772cc78a631d9f309819631255f721ae06ec1c52967760858f80":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b8421371fdb9772cc78a631d9f309819631255f721ae06ec1c52967760858f80","st":[3,1000,3],"unstructured":"yes","targets":["method_result:get_datapath_health#/methods/get_datapath_health/returns/properties/controllers"]},
"group#cbc3f33bfe52ea192f60c72ef7b96f3db633f463962f9c3402901ad367dcd61e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cbc3f33bfe52ea192f60c72ef7b96f3db633f463962f9c3402901ad367dcd61e","st":[66,410,3],"unstructured":"yes","targets":["method_result:get_datapath_health#/methods/get_datapath_health/returns/properties/controllers/items"]},
"group#a24b173e769f01bb851b4bb94125488f83a924a902140337082469546dc96aa8":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a24b173e769f01bb851b4bb94125488f83a924a902140337082469546dc96aa8","st":[1,1000,3],"unstructured":"no","targets":["method_result:get_datapath_health#/methods/get_datapath_health/returns/properties/disable_in_band"]},
"group#3604b004bd1f5aec2388002d507fa289723005bbd5856f4ada3a9b597ee2b9f9":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3604b004bd1f5aec2388002d507fa289723005bbd5856f4ada3a9b597ee2b9f9","st":[66,360,3],"unstructured":"yes","targets":["method_result:get_datapath_health#/methods/get_datapath_health/returns/properties/fail_mode"]},
"group#339aed5e6c1d8568b79d116cafdfa1a727974babb9c1bb2f4cdf5b79f4f251e0":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"339aed5e6c1d8568b79d116cafdfa1a727974babb9c1bb2f4cdf5b79f4f251e0","st":[66,280,3],"unstructured":"yes","targets":["method_result:get_datapath_health#/methods/get_datapath_health/returns/properties/fallback_cookie"]},
"group#fcb4e6428cdd7b9fe160e524bb6b37230e7017448f3d739c5a3a4d0fd87777bf":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fcb4e6428cdd7b9fe160e524bb6b37230e7017448f3d739c5a3a4d0fd87777bf","st":[1,1000,3],"unstructured":"no","targets":["method_result:get_datapath_health#/methods/get_datapath_health/returns/properties/fallback_normal"]},
"group#c9e0bd0e8e533d54ac76df44296b82d81f7f24006d43c54a6ba98ffbed66ac75":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c9e0bd0e8e533d54ac76df44296b82d81f7f24006d43c54a6ba98ffbed66ac75","st":[30,930,3],"unstructured":"no","targets":["method_result:get_datapath_health#/methods/get_datapath_health/returns/properties/fallback_priority"]},
"group#91f1c5cbbe2dfee19748ec73770b9276f602b6148c21fbb684cbc86110984c2f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"91f1c5cbbe2dfee19748ec73770b9276f602b6148c21fbb684cbc86110984c2f","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:modify_flow#/methods/modify_flow/args"]},
"group#8456335f5acf35fd32597649d316c6a06a844e6a1544a70b80d654459d570a4c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"code_schema","ip":[20,980],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8456335f5acf35fd32597649d316c6a06a844e6a1544a70b80d654459d570a4c","st":[58,1000,2],"unstructured":"no","targets":["method_input:modify_flow#/methods/modify_flow/args/additionalProperties"]},
"group#37b893b27efbe866e0a38a45ea48511ecdc3a2e25e9df97d08b656f9f0eeac81":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"37b893b27efbe866e0a38a45ea48511ecdc3a2e25e9df97d08b656f9f0eeac81","st":[57,900,3],"unstructured":"yes","targets":["method_input:modify_flow#/methods/modify_flow/args/properties/bridge"]},
"group#72bf934d73aa17bca2b68cf4f454c3222bd151ef6337a407ee17a88b51d5da9b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"72bf934d73aa17bca2b68cf4f454c3222bd151ef6337a407ee17a88b51d5da9b","st":[65,1000,2],"unstructured":"yes","targets":["method_result:modify_flow#/methods/modify_flow/returns"]},
"group#5c0a416e29b036b3b53647ae9c0b3cc89aa200cc9d7561893509ed6b32910609":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[20,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5c0a416e29b036b3b53647ae9c0b3cc89aa200cc9d7561893509ed6b32910609","st":[65,760,3],"unstructured":"unresolved","targets":["method_result:modify_flow#/methods/modify_flow/returns/properties/after"]},
"group#ac3a195279f35cba533ef1ee4b6715ae542ac24e605d457b512bf9dcc6e995cb":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[20,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ac3a195279f35cba533ef1ee4b6715ae542ac24e605d457b512bf9dcc6e995cb","st":[59,1000,2],"unstructured":"unresolved","targets":["method_result:modify_flow#/methods/modify_flow/returns/properties/after/anyOf/0"]},
"group#11229f76bf4c07d7c47606bd11f4aade09a31a3fca2dbd9a1dc48240a023133a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"11229f76bf4c07d7c47606bd11f4aade09a31a3fca2dbd9a1dc48240a023133a","st":[40,1000,2],"unstructured":"no","targets":["method_result:modify_flow#/methods/modify_flow/returns/properties/after/anyOf/1"]},
"group#d169de6a158525b451c7acd10595b8de0736d20c34e37a9751e4182dc63cfdb2":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[20,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d169de6a158525b451c7acd10595b8de0736d20c34e37a9751e4182dc63cfdb2","st":[65,730,3],"unstructured":"unresolved","targets":["method_result:modify_flow#/methods/modify_flow/returns/properties/before"]},
"group#e58b78f1bc7ec4d946975bcf07884d6b79e0e9b8bfea7861d572f948f6aa2b79":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e58b78f1bc7ec4d946975bcf07884d6b79e0e9b8bfea7861d572f948f6aa2b79","st":[59,1000,2],"unstructured":"yes","targets":["method_result:modify_flow#/methods/modify_flow/returns/properties/before/anyOf/0"]},
"group#02a021115ab497d6ecd45e3b874ece1614e093fba4b1a63233b91d1aed856391":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"02a021115ab497d6ecd45e3b874ece1614e093fba4b1a63233b91d1aed856391","st":[40,1000,2],"unstructured":"no","targets":["method_result:modify_flow#/methods/modify_flow/returns/properties/before/anyOf/1"]},
"group#4a3c55562b6e893108ec9216aa2c74c79cac06ea3213e6bf24abd92a802df434":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[70,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4a3c55562b6e893108ec9216aa2c74c79cac06ea3213e6bf24abd92a802df434","st":[57,730,3],"unstructured":"yes","targets":["method_result:modify_flow#/methods/modify_flow/returns/properties/bridge"]},
"group#fd6d348686b65b2bbbfaa0c75f4649340af7bf1efe8edbdd6393a0989f4f55b2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"infrastructure","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"fd6d348686b65b2bbbfaa0c75f4649340af7bf1efe8edbdd6393a0989f4f55b2","st":[68,990,3],"unstructured":"no","targets":["method_result:modify_flow#/methods/modify_flow/returns/properties/observed_at_unix"]},
"group#07e3d4cd4fdba9962cdb6c5a552418d169d1f86fdfb667e52fd7d1a411ced2d5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"infrastructure","ip":[10,990],"pii":[40,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"07e3d4cd4fdba9962cdb6c5a552418d169d1f86fdfb667e52fd7d1a411ced2d5","st":[59,740,3],"unstructured":"no","targets":["method_result:modify_flow#/methods/modify_flow/returns/properties/operation"]},
"group#85d8a144672bcc85d8b422367da97659093bf9064f60bacf95ee687c55e2237a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[20,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"85d8a144672bcc85d8b422367da97659093bf9064f60bacf95ee687c55e2237a","st":[1,1000,3],"unstructured":"no","targets":["method_result:modify_flow#/methods/modify_flow/returns/properties/verified"]},
"group#1d3c6e695220feb0f50e3593f5516dec54cc37c998369967620e60b7017145f8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"infrastructure","ip":[10,990],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1d3c6e695220feb0f50e3593f5516dec54cc37c998369967620e60b7017145f8","st":[65,1000,2],"unstructured":"yes","targets":["method_input:set_controller#/methods/set_controller/args"]},
"group#6de2a61524891183ad1ea74acb0817b82ca557551fef74c66b4882043b41641d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6de2a61524891183ad1ea74acb0817b82ca557551fef74c66b4882043b41641d","st":[57,880,3],"unstructured":"yes","targets":["method_input:set_controller#/methods/set_controller/args/properties/bridge"]},
"group#bb86e09d068913b299fd6f97b91f5d54899580899fa28499b2eb7dbd849eafed":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"bb86e09d068913b299fd6f97b91f5d54899580899fa28499b2eb7dbd849eafed","st":[66,400,3],"unstructured":"yes","targets":["method_input:set_controller#/methods/set_controller/args/properties/endpoint"]},
"group#0db49358119d033d0d42d82b66a62525de4f5f36c36d356b7c2a5a155f6bca98":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0db49358119d033d0d42d82b66a62525de4f5f36c36d356b7c2a5a155f6bca98","st":[65,1000,2],"unstructured":"yes","targets":["method_result:set_controller#/methods/set_controller/returns"]},
"group#a4bbb99b03192d75a2a9a4beb3bc603c6f53ad7f75635cc99f2e0815a8e92195":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"a4bbb99b03192d75a2a9a4beb3bc603c6f53ad7f75635cc99f2e0815a8e92195","st":[1,1000,3],"unstructured":"no","targets":["method_result:set_controller#/methods/set_controller/returns/properties/success"]},
"group#7b2d5c1542df5fda654bbe0f9a4735c4a49684842bb55f17c7f8036dd2b98291":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7b2d5c1542df5fda654bbe0f9a4735c4a49684842bb55f17c7f8036dd2b98291","st":[65,1000,2],"unstructured":"yes","targets":["method_input:set_fail_mode#/methods/set_fail_mode/args"]},
"group#2ad4563c2ef115736614e57ba7e8909f1bee6e92833913ccb06cfe84f39dcf63":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2ad4563c2ef115736614e57ba7e8909f1bee6e92833913ccb06cfe84f39dcf63","st":[57,880,3],"unstructured":"yes","targets":["method_input:set_fail_mode#/methods/set_fail_mode/args/properties/bridge"]},
"group#16f9ca8f9f52d10e9c085585c546a27afef59bea4e26ba546e5fc6b1d7b2296b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"infrastructure","ip":[10,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"16f9ca8f9f52d10e9c085585c546a27afef59bea4e26ba546e5fc6b1d7b2296b","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:set_fail_mode#/methods/set_fail_mode/returns"]},
"group#87bf6bd908cc8d7e341e5112334c4d477f46db253237d7dae3d125dee0e280e1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"87bf6bd908cc8d7e341e5112334c4d477f46db253237d7dae3d125dee0e280e1","st":[1,1000,3],"unstructured":"no","targets":["method_result:set_fail_mode#/methods/set_fail_mode/returns/properties/success"]}
}"####,
    }
}
// End source-owned Jev field context.
