//! Full System State Plugin
//!
//! This plugin captures the COMPLETE system state for disaster recovery.
//! It aggregates state from all other plugins into a single JSON document
//! that can be used to reinstall/restore the entire system.
//!
//! ## State Categories
//!
//! - **system**: hostname, timezone, locale, kernel parameters
//! - **network**: interfaces, routes, DNS, bridges, VLANs
//! - **services**: systemd units and their configurations
//! - **packages**: installed packages and versions
//! - **users**: user accounts and groups
//! - **storage**: mounts, fstab entries
//! - **containers**: Incus instances (read from SHM present state)
//! - **security**: firewall rules, SELinux/AppArmor policies
//!
//! This plugin is special: it queries OTHER plugins to build the full state.

use anyhow::{Context, Result};
use async_trait::async_trait;
use op_state::{ApplyResult, Checkpoint, StateAction, StateDiff, StatePlugin};
use op_state_store::{Constraint, FieldSchema, FieldType, PluginSchema};
use serde::{Deserialize, Serialize};
use simd_json::prelude::*;
use simd_json::{OwnedValue as Value, json};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::process::Command;
use tokio::sync::RwLock;
use tracing::{debug, info, warn};
use zbus::{Connection, Proxy};

/// Full system state for disaster recovery
#[derive(Debug, Clone, Serialize, Deserialize, Default, schemars::JsonSchema)]
#[schemars(extend("x-oscal-category" = "system"))]
pub struct FullSystemState {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5d428a7c56f458b73fb500586fb27fc731b42d7499c22492b9876ae6bc776ac2","st":[76,1000,3],"unstructured":"no","semantic_type_hint":"version"} */ /// State schema version
    pub version: u32,

    /* x-3tched-field-context: {"direct_pii":"no","domain":"audit","evidence":[{"chunk_id":"chk_ver_ef5e4305ff3561fbd47075af_structured-v3_0","chunk_sha256":"bcd48b154e3524f712312f9d8b37c620171d6a9aae5fd6e9727edd1a42cc98ca","source_sha256":"ad76d5f8c1e8b82d9ecf14eecb124d6ce671a2df6e3ac7d80dbd3cd7c58cc2e0","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-to-policy/3b29242c6313395278dc521426e5ed301a3a12c8/go/docs/ocm/oscal/component-definition.json","version_id":"ver_ef5e4305ff3561fbd47075af"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"d78b4a10aa28a047d4fb1a1f15171d226f14e8f6acd22895537984909746481d","st":[68,1000,3],"unstructured":"yes","semantic_type_hint":"timestamp"} */ /// Timestamp of when this state was captured
    pub captured_at: String,

    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_2982","chunk_sha256":"041df0ac1da4df55355e3b4282cd8101c18c8bbbe388c49ed28ddc776d2469a4","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"fd649b776f00388e5a9556e441ec27b20d2a91cf9c793f3555f54a8bdccc1a84","st":[28,960,1],"unstructured":"yes","semantic_type_hint":"hostname"} */ /// Hostname
    pub hostname: String,

    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_6f6ee26a5c7301d49527398a_structured-v3_3","chunk_sha256":"b9206a86ea0edcbfec5c8179079558d49e8927a46cfdb0cc8fa15fec6ccc74d4","source_sha256":"2537db692a7d5417a2cdb80a3764947465e14a06b106f9f837e651090f9ed7fa","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/cp/cp-9.md","version_id":"ver_6f6ee26a5c7301d49527398a"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"2b7c49569083818d3773912225c699f87c9d3a309b522b8f97ecd3c7f6a1ef95","st":[65,970,3],"unstructured":"yes","semantic_type_hint":"structured_record"} */ /// System information
    pub system: SystemInfo,

    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_c05ccf78b01bfda73c4b7cea_structured-v3_1","chunk_sha256":"126762ba732dceab30255f3ae5e95c33a2c418f63a73f6d561a5f25a9416780b","source_sha256":"a5ab3da3d55d11fb1c0546fd8b9216f4e26ee4bd2dbc7907794874c45c7e496e","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/tests/data/author/governed_folders/good_instance_with_version/network.md","version_id":"ver_c05ccf78b01bfda73c4b7cea"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"yes","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"25bfb133d32d38f5392ca9e2f63767be3cc26ea268edef2ac28659585aaf84d5","st":[65,950,3],"unstructured":"yes","semantic_type_hint":"structured_record"} */ /// Network configuration
    pub network: NetworkState,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"78a4a17503c24d8ee01c7de41341d2761c616091502e3c5bd95b5c6a2706e7bd","st":[3,990,3],"unstructured":"yes","semantic_type_hint":"collection"} */ /// Systemd services
    pub services: Vec<ServiceState>,

    /* x-3tched-field-context: {"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_e823fd303d024a79cf4c1bfb_structured-v3_571","chunk_sha256":"68248fb6eb582b4a12582ab831eb39c92f8be86ffcdd617a3a2dbe9fea968c0d","source_sha256":"fd68bad4c1fee98dd1b2511884b585fb1f14265d4c5693d0492a25dd66e73dde","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-171/rev3/json/NIST_SP800-171_rev3_catalog.json","version_id":"ver_e823fd303d024a79cf4c1bfb"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"0d8ed7217edd3e65e487b2a58459b051814d1e72a92d71f160153b39672963f8","st":[3,990,3],"unstructured":"yes","semantic_type_hint":"collection"} */ /// Installed packages
    pub packages: Vec<PackageInfo>,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"identity_access","ip":[10,990],"pii":[1350,500]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"4a90790b8a317c47ad933ba00741165ee3d5e4be4587056f32aad1d78514221a","st":[3,970,3],"unstructured":"yes","semantic_type_hint":"collection"} */ /// User accounts
    pub users: Vec<UserInfo>,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[20,980],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1962aeac4c837c3f4652b371e2a900f93b2b746763b14937bbb751c177951edd","st":[65,970,3],"unstructured":"yes","semantic_type_hint":"structured_record"} */ /// Storage mounts
    pub storage: StorageState,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[50,950],"pii":[140,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"45756141758c0aa2aee474e00eb2192a12b0b0c4c91212c6717bba0f7751302a","st":[65,960,3],"unstructured":"yes","semantic_type_hint":"structured_record"} */ /// Container state (Incus instances)
    pub containers: ContainerState,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"infrastructure","ip":[70,930],"pii":[210,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"21fed8e1e0877f525ffc90b94914045e8aa1e3f28f1a45d59309b6d9fc806c98","st":[35,990,3],"unstructured":"yes","semantic_type_hint":"map"} */ /// Plugin-specific state (aggregated from all plugins)
    pub plugins: HashMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SystemInfo {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"76f44f24cba8bedfb3099fd297709405c913133fb725f0c24389d40a576c92e7","st":[76,990,3],"unstructured":"yes","semantic_type_hint":"version"} */ pub kernel_version: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"6d70445ca99afb6de8b44ba31b705ec1dd87c3ea3e3dc11f80d6dca0fa6b12a3","st":[76,570,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub os_release: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_feb2bd2c972de4e07900edcf_structured-v3_422","chunk_sha256":"e721e39649fa59b49d0a389331a3f34c7bbd5db4f66a5b1ed5f9fac0b42deb83","source_sha256":"21b6f3b118b6e5b305aaed3a0e4b70fa5d1d9aa388a0b92e7d6ddfed69e93ac3","source_uri":"https://raw.githubusercontent.com/oscal-compass/agentic-agile-authoring/bc0883cafab6067c25e05b65570c367a464c0e08/demos/pdf-to-catalog/comparison/nist-sp-800-171-rev3-catalog-official.json","version_id":"ver_feb2bd2c972de4e07900edcf"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"e378a0b100bd1f767adf0e6fbfa6bcf6fa9df7837eb063956e9d1d80bc83b8da","st":[69,960,1],"unstructured":"yes","semantic_type_hint":"timezone"} */ pub timezone: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[240,780]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8d547059b6ac4ffa46f8a44a2f40cdd406a86268c6ee95604419f2ae8b42aff0","st":[66,690,3],"unstructured":"yes","semantic_type_hint":"text"} */ pub locale: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"faf6768546885c61c86af998791343a7c9eebeb66b5596fa8e211eb5fd34dac6","st":[17,970,3],"unstructured":"no","semantic_type_hint":"duration"} */ pub uptime_seconds: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct NetworkState {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[180,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6d54e70f27b9e2aab4ab6392aa5fcf51eaed06fbc70e5266e49749df7229e853","st":[3,950,3],"unstructured":"yes","semantic_type_hint":"collection"} */ pub interfaces: Vec<InterfaceInfo>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[20,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5d717299dbb7dd19b0cc10fa73488e33e3d3a1bff645b0558aa0bcbce73a1f84","st":[3,930,3],"unstructured":"yes","semantic_type_hint":"collection"} */ pub routes: Vec<RouteInfo>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c40c100f30be84550c710fcd55a460fa2a523526b48456de4af9cbfe190f0227","st":[3,850,3],"unstructured":"yes","semantic_type_hint":"collection"} */ pub dns_servers: Vec<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"16b349e39aeb8801980f3f07dc4fc1ad3c2be83a852a899237dc04af003c9b80","st":[3,930,3],"unstructured":"yes","semantic_type_hint":"collection"} */ pub bridges: Vec<BridgeInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct InterfaceInfo {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3652dc9f9a2ce3c09d5b4e2d956a8651ec9090ebe7143dde93ef23384103262d","st":[57,910,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[260,750]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"673b5e1a969266ea28e633db6f0d8272881d2839033f65e3b7e7fa2c8092c312","st":[34,1000,3],"unstructured":"yes","semantic_type_hint":"mac_address"} */ pub mac: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,1000],"pii":[250,750]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2e33526994b00b91d50eeb9807c09d3dd1eb309ef866ce9fa75255fac1aa9d9a","st":[3,880,3],"unstructured":"yes","semantic_type_hint":"collection"} */ pub addresses: Vec<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"376f915fcbb9e4d0801dfffe97e09bccc170dd7941eb117aa00ece9e06ef5cf3","st":[64,980,3],"unstructured":"yes","semantic_type_hint":"status"} */ pub state: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2fe7bec83132b7bb7129542150ba9cc75907348e12c5fc58decb40f7687bbf07","st":[62,530,3],"unstructured":"no","semantic_type_hint":"unknown"} */ pub mtu: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct RouteInfo {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1902140668cbf7270dbf76f5a304164249117f90cd3b55d0b03c19c7f7f64d5a","st":[39,880,3],"unstructured":"yes","semantic_type_hint":"network_prefix"} */ pub destination: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,1000],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"654b0d1e13a65a2a2171554548b54f0d49793c234e8aa47dd7aec7f752ae29f7","st":[31,910,3],"unstructured":"yes","semantic_type_hint":"ip_address"} */ pub gateway: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"88e5b4fac243a570f5452b8c12b6aa60d2326af1c08f1b51246f73aab5a70ca5","st":[57,920,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub interface: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7bb3e0c1f7b9813bd764134249168c9d1753d8952b08f21353442a42f4eff0c2","st":[30,960,3],"unstructured":"no","semantic_type_hint":"integer"} */ pub metric: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct BridgeInfo {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"974a5938325a6d0f22c4a3b5e40d4c57fec4ecb65329c492369f8ddfb194287c","st":[57,920,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_181a908a11f5e03c7d8377c4_structured-v2_756","chunk_sha256":"e7870088c6156e509a7a7deb037db712221670b44d1c80cf85c24f9e93209537","source_sha256":"c28e597a497cabf1f8715e91e3d33d1aefbca92d4598ec83b8e40e383cd518e2","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_LOW-baseline-resolved-profile_catalog.json","version_id":"ver_181a908a11f5e03c7d8377c4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"4ec34da73c53e3c1c7039be591f7d5920b3040d93ff76f758cfa57868f939651","st":[3,900,3],"unstructured":"yes","semantic_type_hint":"collection"} */ pub ports: Vec<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"daea68823c8d23a6ccb518f0d6b92a39ddf7992e4c02785de6a822d5dd2be948","st":[19,670,3],"unstructured":"yes","semantic_type_hint":"enum_discriminator"} */ pub bridge_type: String, // "linux" or "ovs"
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ServiceState {
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_489314cd0f2450476711cec5_structured-v3_22","chunk_sha256":"9ad2f1d5d9654ec8dbe53be5694e0e20c13f49404d1701e8ad1511614c3eb92a","source_sha256":"f53c67f5f64cc49c9b3512834d2baa2f8da841cf2cc0c361e6d77ecce0f3d077","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_complete_schema.json","version_id":"ver_489314cd0f2450476711cec5"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":710,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"4c10c951fb81e8d005352263026a4be6f58fa0e71d6acb66a839c95cedd0ab19","st":[57,930,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":780,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"e9452216f212a2af3dbf7c4a9a1043c12aca459acf348b96a86994e47e4d5fd4","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ pub enabled: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"645f8c8a7f0916e195d759d46cd96018434c6e35cce4b149ccb330a190e7beb4","st":[1,910,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ pub running: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0fc21f064112ca80649e856f8769aef686653b4e8dba4eaac49b6af0d507c4c7","st":[19,680,3],"unstructured":"yes","semantic_type_hint":"enum_discriminator"} */ pub unit_type: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct PackageInfo {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"infrastructure","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7837fd0f2fe31e8659ffcab4a430c6cf67b80ea619cb9daf5582d13a0fe7ff83","st":[57,600,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f4277a79014bf58ab22b65404eae877ae215b3a63ec0d7670a0e5d9b079bc7a5","st":[76,960,1],"unstructured":"yes","semantic_type_hint":"version"} */ pub version: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c137dfd95c4308f0faa768e91b5b2a8e4f976aecae849af42ec0ba6c2b1d4af5","st":[66,530,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub arch: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct UserInfo {
    /* x-3tched-field-context: {"direct_pii":"yes","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"identity_access","ip":[0,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"1f444dfa1c449379566eb68434aaac7c1cb623ff4a01ffd8d1e4f9d3137d79f9","st":[73,920,3],"unstructured":"yes","semantic_type_hint":"username"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"yes","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"identity_access","ip":[0,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cff9b3762d099dad7ffe0420ec4a1f9977a71e056c9bd4200d23bd6b1f7f0845","st":[72,980,3],"unstructured":"unresolved","semantic_type_hint":"user_identifier"} */ pub uid: u32,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"identity_access","ip":[0,1000],"pii":[670,320]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8ecc40e6c2e0c63f82734a927d15a72af8eed45cfda71e8767714d9395ab3513","st":[30,400,3],"unstructured":"unresolved","semantic_type_hint":"unknown"} */ pub gid: u32,
    /* x-3tched-field-context: {"direct_pii":"yes","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"identity_access","ip":[0,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d606150f42c3022865f6203035d7e8a6b0829f29d594a0da5226de9e7031286c","st":[22,960,3],"unstructured":"yes","semantic_type_hint":"file_path"} */ pub home: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"identity_access","ip":[10,990],"pii":[930,430]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3d0cebc15fdb77f639aa3a895ac62b23f08c56e24b532eb258a66514c550ad58","st":[22,890,3],"unstructured":"yes","semantic_type_hint":"file_path"} */ pub shell: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"identity_access","ip":[0,1000],"pii":[850,500]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fd9c4e2f8aabbb79dae67b5c2fce85efb4b056c0105ebf77da805bef80a12211","st":[3,980,3],"unstructured":"yes","semantic_type_hint":"collection"} */ pub groups: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct StorageState {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,1000],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"144b89316907a875dc8446b009e70852b43e5c89bd35c5aced89deaab8257b3f","st":[3,960,3],"unstructured":"yes","semantic_type_hint":"collection"} */ pub mounts: Vec<MountInfo>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"58ef5d307d02750ebaf4dd2416e4f407e84bb6dafd31933eb5a8954b632882ea","st":[3,970,3],"unstructured":"yes","semantic_type_hint":"collection"} */ pub block_devices: Vec<BlockDeviceInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct MountInfo {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[10,990],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"aa321ae3c72dfabb1e3be0578feb9501ce784a362a3f4bb28d98fdced689b430","st":[22,330,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub source: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"42d1b2952dc00e91d4cf6819d29df6af140f954062639d6782e66f90182abb09","st":[22,960,3],"unstructured":"yes","semantic_type_hint":"file_path"} */ pub target: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"49cf5286fde4c754193077ca3757712cdda5e6c0a279e2ddaea2e84747f93b51","st":[66,400,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub fstype: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e22ee9ba7a57803c3279f56e41031646e24c529e023300b0e0f7fcb75400e260","st":[66,890,3],"unstructured":"yes","semantic_type_hint":"text"} */ pub options: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct BlockDeviceInfo {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"594251c5ce2e916fd87a8eacb2d9008beb804bd608954194913ee372ebf1b9e6","st":[57,900,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"d369807f4b6d99ea7c926cd8a6ff166ea1b5a4cbb1e31e6733874d6950486572","st":[62,970,3],"unstructured":"no","semantic_type_hint":"size"} */ pub size_bytes: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"186ccba0846f4c1df34b45d8231f9d0c45b27b001bacb1da02dcd10a959d776d","st":[66,480,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub fstype: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"f73473b0e592969c87ba2387835c0fc192181c1c66b4920922579ffe8272a2c2","st":[22,990,3],"unstructured":"yes","semantic_type_hint":"file_path"} */ pub mountpoint: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ContainerState {
    /* x-3tched-field-context: {"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_fe7910351279eba25ff49be3_structured-v2_908","chunk_sha256":"09a4ce59083a635fb5b6bfd99f13cc24f89d7130d3345b525388cc6aeb71d4b6","source_sha256":"1399db7af250941149d22c3d7070d7e5cc0d52c49a6d71ca17e2ea2f8539b3c3","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_LOW-baseline-resolved-profile_catalog.json","version_id":"ver_fe7910351279eba25ff49be3"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"f15dbe0463d661470001a4b3eba40b2bb480fa787b918a30dc6076f0dc1e441b","st":[3,970,3],"unstructured":"yes","semantic_type_hint":"collection"} */ /// Incus instances, read from the incus plugin's present state.
    pub instances: Vec<ContainerInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ContainerInfo {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[40,960],"pii":[270,740]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"952eed96f89ff3db8f7c11db1e976e07a38312e59292b8e2d41ee35ff55426a1","st":[57,910,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"f5f3ad0a9e9dde2dafdb87277c021114dc52a340591ebd2555a43b94db2b930b","st":[64,960,1],"unstructured":"unresolved","semantic_type_hint":"status"} */ /// "Running", "Stopped", "Frozen" -- as Incus reports it.
    pub status: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[30,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"96997c6d6ee03ac772a8fddda1d24213267ee8e3ce0b55dad0b0461b432ca047","st":[19,1000,3],"unstructured":"yes","semantic_type_hint":"enum_discriminator"} */ /// "container" or "virtual-machine".
    #[serde(default, rename = "type")]
    pub instance_type: String,
}

fn validate_hostname(hostname: &str) -> Result<String> {
    let trimmed = hostname.trim();
    if trimmed.is_empty()
        || trimmed.len() > 253
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
    {
        anyhow::bail!("invalid hostname: {hostname:?}");
    }
    Ok(trimmed.to_owned())
}

/// Owner of the hostname write side. Tests inject an isolated owner so they
/// can prove the method's effect and readback without changing the host UTS
/// namespace or `/etc/hostname`.
#[async_trait]
trait HostnameOwner: Send + Sync {
    async fn set_hostname(&self, hostname: &str) -> Result<()>;
}

struct NativeHostnameOwner {
    hostname_path: PathBuf,
}

impl NativeHostnameOwner {
    fn system() -> Self {
        Self {
            hostname_path: PathBuf::from("/etc/hostname"),
        }
    }

    #[cfg(test)]
    fn with_hostname_path(path: impl Into<PathBuf>) -> Self {
        Self {
            hostname_path: path.into(),
        }
    }

    /// Shared native effect implementation. The caller must already be in
    /// the intended UTS and mount namespaces before invoking this method.
    fn set_hostname_native(&self, hostname: &str) -> Result<()> {
        let trimmed = validate_hostname(hostname)?;
        nix::unistd::sethostname(&trimmed).with_context(|| format!("sethostname({trimmed})"))?;
        std::fs::write(&self.hostname_path, format!("{trimmed}\n"))
            .with_context(|| format!("write {}", self.hostname_path.display()))?;
        Ok(())
    }
}

#[async_trait]
impl HostnameOwner for NativeHostnameOwner {
    async fn set_hostname(&self, hostname: &str) -> Result<()> {
        self.set_hostname_native(hostname)
    }
}

/// The Full System State Plugin
pub struct FullSystemPlugin {
    /// Cached current state
    state_cache: Arc<RwLock<Option<FullSystemState>>>,

    /// Sender for snowball footprints
    #[allow(dead_code)]
    snowball_sender: Option<tokio::sync::mpsc::UnboundedSender<op_snowball::PluginFootprint>>,
}

impl Default for FullSystemPlugin {
    fn default() -> Self {
        Self::new()
    }
}

impl FullSystemPlugin {
    pub fn new() -> Self {
        Self {
            state_cache: Arc::new(RwLock::new(None)),
            snowball_sender: None,
        }
    }

    /// Create with snowball sender for change tracking
    pub fn with_snowball(
        sender: tokio::sync::mpsc::UnboundedSender<op_snowball::PluginFootprint>,
    ) -> Self {
        Self {
            state_cache: Arc::new(RwLock::new(None)),
            snowball_sender: Some(sender),
        }
    }

    /// Capture complete system state inside the admitted full_system owner.
    /// Request callers enter through the schema-declared `capture_state`
    /// capability and MutationEngine dispatch below.
    async fn capture_full_state(&self) -> Result<FullSystemState> {
        let now = chrono::Utc::now().to_rfc3339();

        info!("Capturing full system state...");

        let hostname = self
            .get_hostname()
            .await
            .unwrap_or_else(|_| "unknown".to_string());
        let system = self.capture_system_info().await.unwrap_or_default();
        let network = self.capture_network_state().await.unwrap_or_default();
        let services = self.capture_services().await.unwrap_or_default();
        let packages = self.capture_packages().await.unwrap_or_default();
        let users = self.capture_users().await.unwrap_or_default();
        let storage = self.capture_storage().await.unwrap_or_default();
        let containers = self.capture_containers().await.unwrap_or_default();

        let state = FullSystemState {
            version: 1,
            captured_at: now,
            hostname,
            system,
            network,
            services,
            packages,
            users,
            storage,
            containers,
            plugins: HashMap::new(), // Will be populated by StateManager
        };

        info!("Full system state captured");

        // Cache the state
        *self.state_cache.write().await = Some(state.clone());

        Ok(state)
    }

    async fn get_hostname(&self) -> Result<String> {
        tokio::fs::read_to_string("/proc/sys/kernel/hostname")
            .await
            .map(|s| s.trim().to_string())
            .context("Failed to read hostname from /proc/sys/kernel/hostname")
    }

    async fn capture_system_info(&self) -> Result<SystemInfo> {
        let kernel_version = tokio::fs::read_to_string("/proc/sys/kernel/osrelease")
            .await
            .map(|s| s.trim().to_string())
            .unwrap_or_default();

        let os_release = tokio::fs::read_to_string("/etc/os-release")
            .await
            .ok()
            .and_then(|content| {
                content
                    .lines()
                    .find(|l| l.starts_with("PRETTY_NAME="))
                    .map(|l| {
                        l.trim_start_matches("PRETTY_NAME=")
                            .trim_matches('"')
                            .to_string()
                    })
            })
            .unwrap_or_default();

        let timezone = tokio::fs::read_link("/etc/localtime")
            .await
            .ok()
            .and_then(|p| p.to_str().map(|s| s.replace("/usr/share/zoneinfo/", "")))
            .unwrap_or_else(|| "UTC".to_string());

        let locale = std::env::var("LANG").unwrap_or_else(|_| "C.UTF-8".to_string());

        let uptime = tokio::fs::read_to_string("/proc/uptime")
            .await
            .ok()
            .and_then(|s| {
                s.split_whitespace()
                    .next()
                    .and_then(|u| u.parse::<f64>().ok())
            })
            .map(|u| u as u64)
            .unwrap_or(0);

        Ok(SystemInfo {
            kernel_version,
            os_release,
            timezone,
            locale,
            uptime_seconds: uptime,
        })
    }

    async fn capture_network_state(&self) -> Result<NetworkState> {
        let mut state = NetworkState::default();

        // Get interfaces from /sys/class/net
        if let Ok(mut entries) = tokio::fs::read_dir("/sys/class/net").await {
            while let Ok(Some(entry)) = entries.next_entry().await {
                let name = entry.file_name().to_string_lossy().to_string();
                if name == "lo" {
                    continue;
                }

                let mac = tokio::fs::read_to_string(format!("/sys/class/net/{}/address", name))
                    .await
                    .unwrap_or_default()
                    .trim()
                    .to_string();

                let state_str =
                    tokio::fs::read_to_string(format!("/sys/class/net/{}/operstate", name))
                        .await
                        .unwrap_or_default()
                        .trim()
                        .to_string();

                let mtu: u32 = tokio::fs::read_to_string(format!("/sys/class/net/{}/mtu", name))
                    .await
                    .unwrap_or_default()
                    .trim()
                    .parse()
                    .unwrap_or(1500);

                state.interfaces.push(InterfaceInfo {
                    name,
                    mac,
                    addresses: vec![], // Would need ip tool to get addresses
                    state: state_str,
                    mtu,
                });
            }
        }

        // Get DNS from resolv.conf
        if let Ok(resolv) = tokio::fs::read_to_string("/etc/resolv.conf").await {
            for line in resolv.lines() {
                if line.starts_with("nameserver") {
                    if let Some(ns) = line.split_whitespace().nth(1) {
                        state.dns_servers.push(ns.to_string());
                    }
                }
            }
        }

        // Check for OVS bridges via D-Bus daemon (AGENTS.md §4)
        let ovs_client = op_network::rovs_proxy::OvsdbDbusClient::new();
        if let Ok(bridges) = ovs_client.list_bridges().await {
            for bridge in bridges {
                let ports = ovs_client
                    .list_bridge_ports(&bridge)
                    .await
                    .unwrap_or_default();

                state.bridges.push(BridgeInfo {
                    name: bridge,
                    ports,
                    bridge_type: "ovs".to_string(),
                });
            }
        }

        Ok(state)
    }

    async fn capture_services(&self) -> Result<Vec<ServiceState>> {
        let mut services = Vec::new();

        let conn = Connection::system()
            .await
            .context("Failed to connect to system D-Bus")?;

        // On non-systemd hosts (e.g. Artix runit), org.freedesktop.systemd1 is
        // not owned. Skip silently instead of hanging on a method call that
        // will never be answered.
        let dbus_proxy = Proxy::new(
            &conn,
            "org.freedesktop.DBus",
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
        )
        .await
        .context("Failed to create D-Bus proxy")?;
        let names: Vec<String> = dbus_proxy
            .call("ListActivatableNames", &())
            .await
            .unwrap_or_default();
        if !names.iter().any(|n| n == "org.freedesktop.systemd1") {
            debug!(
                "org.freedesktop.systemd1 not available — skipping service capture (non-systemd host)"
            );
            return Ok(services);
        }

        let proxy = Proxy::new(
            &conn,
            "org.freedesktop.systemd1",
            "/org/freedesktop/systemd1",
            "org.freedesktop.systemd1.Manager",
        )
        .await
        .context("Failed to create systemd D-Bus proxy")?;

        #[allow(clippy::type_complexity)]
        let units: Vec<(
            String,
            String,
            String,
            String,
            String,
            String,
            zbus::zvariant::OwnedObjectPath,
            u32,
            String,
            zbus::zvariant::OwnedObjectPath,
        )> = proxy
            .call("ListUnits", &())
            .await
            .context("Failed to list systemd units")?;

        let unit_files: Vec<(String, String)> = proxy
            .call("ListUnitFiles", &())
            .await
            .context("Failed to list systemd unit files")?;

        let enabled_map: std::collections::HashMap<String, bool> = unit_files
            .into_iter()
            .filter(|(name, _)| name.ends_with(".service"))
            .map(|(name, state)| (name, state == "enabled"))
            .collect();

        for (
            name,
            _desc,
            _load_state,
            active_state,
            _sub_state,
            _followed,
            _path,
            _job_id,
            _job_type,
            _job_path,
        ) in units
        {
            if !name.ends_with(".service") {
                continue;
            }
            let running = active_state == "active" || active_state == "running";
            let enabled = enabled_map.get(&name).copied().unwrap_or(false);
            services.push(ServiceState {
                name: name.trim_end_matches(".service").to_string(),
                enabled,
                running,
                unit_type: "service".to_string(),
            });
        }

        Ok(services)
    }

    async fn capture_packages(&self) -> Result<Vec<PackageInfo>> {
        let mut packages = Vec::new();

        // Read dpkg status directly (AGENTS.md §4: no subprocess bypasses)
        let content = tokio::fs::read_to_string("/var/lib/dpkg/status")
            .await
            .unwrap_or_default();

        let mut current_name = None;
        let mut current_version = None;
        let mut current_arch = None;

        for line in content.lines() {
            if let Some(stripped) = line.strip_prefix("Package: ") {
                current_name = Some(stripped.trim().to_string());
            } else if let Some(stripped) = line.strip_prefix("Version: ") {
                current_version = Some(stripped.trim().to_string());
            } else if let Some(stripped) = line.strip_prefix("Architecture: ") {
                current_arch = Some(stripped.trim().to_string());
            } else if line.is_empty() {
                if let (Some(name), Some(version)) = (current_name.take(), current_version.take()) {
                    let arch = current_arch.take().unwrap_or_else(|| "unknown".to_string());
                    packages.push(PackageInfo {
                        name,
                        version,
                        arch,
                    });
                }
            }
        }
        // Handle last stanza if file doesn't end with blank line
        if let (Some(name), Some(version)) = (current_name.take(), current_version.take()) {
            let arch = current_arch.take().unwrap_or_else(|| "unknown".to_string());
            packages.push(PackageInfo {
                name,
                version,
                arch,
            });
        }

        Ok(packages)
    }

    async fn capture_users(&self) -> Result<Vec<UserInfo>> {
        let mut users = Vec::new();

        // Read group memberships directly (AGENTS.md §4: no subprocess bypasses)
        let groups_content = tokio::fs::read_to_string("/etc/group")
            .await
            .unwrap_or_default();
        let mut group_map: HashMap<String, Vec<String>> = HashMap::new();
        for line in groups_content.lines() {
            let parts: Vec<&str> = line.split(':').collect();
            if parts.len() >= 4 {
                let group_name = parts[0].to_string();
                let members: Vec<String> = parts[3]
                    .split(',')
                    .filter(|s| !s.is_empty())
                    .map(|s| s.to_string())
                    .collect();
                for member in &members {
                    group_map
                        .entry(member.clone())
                        .or_default()
                        .push(group_name.clone());
                }
            }
        }

        if let Ok(passwd) = tokio::fs::read_to_string("/etc/passwd").await {
            for line in passwd.lines() {
                let parts: Vec<&str> = line.split(':').collect();
                if parts.len() >= 7 {
                    let uid: u32 = parts[2].parse().unwrap_or(0);

                    // Skip system users (uid < 1000) except root
                    if uid != 0 && uid < 1000 {
                        continue;
                    }

                    let name = parts[0].to_string();
                    let groups = group_map.get(&name).cloned().unwrap_or_default();

                    users.push(UserInfo {
                        name,
                        uid,
                        gid: parts[3].parse().unwrap_or(0),
                        home: parts[5].to_string(),
                        shell: parts[6].to_string(),
                        groups,
                    });
                }
            }
        }

        Ok(users)
    }

    async fn capture_storage(&self) -> Result<StorageState> {
        let mut state = StorageState::default();

        // Get mounts from /proc/mounts
        if let Ok(mounts) = tokio::fs::read_to_string("/proc/mounts").await {
            for line in mounts.lines() {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 4 {
                    let source = parts[0].to_string();
                    let target = parts[1].to_string();

                    // Skip virtual filesystems
                    if source.starts_with("none")
                        || target.starts_with("/sys")
                        || target.starts_with("/proc")
                        || target.starts_with("/dev")
                        || target.starts_with("/run")
                    {
                        continue;
                    }

                    state.mounts.push(MountInfo {
                        source,
                        target,
                        fstype: parts[2].to_string(),
                        options: parts[3].to_string(),
                    });
                }
            }
        }

        // Get block devices from /sys/block (AGENTS.md §4: no subprocess bypasses)
        let sysfs = std::path::Path::new("/sys/block");
        if sysfs.exists() {
            let mut entries = match tokio::fs::read_dir(sysfs).await {
                Ok(e) => e,
                Err(_) => return Ok(state),
            };

            while let Ok(Some(entry)) = entries.next_entry().await {
                let name = entry.file_name().to_string_lossy().to_string();
                // Skip loop devices and ramdisks
                if name.starts_with("loop") || name.starts_with("ram") {
                    continue;
                }

                let size_path = entry.path().join("size");
                let size_sectors = tokio::fs::read_to_string(&size_path)
                    .await
                    .ok()
                    .and_then(|s| s.trim().parse::<u64>().ok())
                    .unwrap_or(0);
                let size_bytes = size_sectors * 512;

                let mountpoint = Self::read_mountpoint(&name).await;

                state.block_devices.push(BlockDeviceInfo {
                    name,
                    size_bytes,
                    fstype: None,
                    mountpoint,
                });
            }
        }

        Ok(state)
    }

    async fn read_mountpoint(device: &str) -> Option<String> {
        let mounts = tokio::fs::read_to_string("/proc/mounts").await.ok()?;
        for line in mounts.lines() {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 2 {
                let dev = parts[0];
                if dev.contains(device) {
                    return Some(parts[1].to_string());
                }
            }
        }
        None
    }

    /// Containers are Incus instances, and their present state already lives in
    /// `/dev/shm/opdbus/state/incus.json`. There is nothing to "capture": SHM is
    /// the present state, so this reads it rather than collecting it again.
    ///
    /// The previous implementation scanned `/var/lib/lxc` (the wrong tree --
    /// Incus stores under `/var/lib/incus`) and then shelled out to `docker ps`.
    /// Docker is not installed on this host and never was; the subprocess failure
    /// was swallowed by `if let Ok(..)`, so this reported an empty container list
    /// on a machine running seven Incus instances and looked like it worked.
    async fn capture_containers(&self) -> Result<ContainerState> {
        #[derive(Deserialize)]
        struct IncusPresentState {
            #[serde(default)]
            instances: Vec<IncusInstanceView>,
        }
        #[derive(Deserialize)]
        struct IncusInstanceView {
            #[serde(default)]
            name: String,
            #[serde(default)]
            status: String,
            #[serde(default, rename = "type")]
            instance_type: String,
        }

        let Some(bytes) = op_core::projection_shm::read_projection_bytes("incus") else {
            return Ok(ContainerState::default());
        };
        let present: IncusPresentState = serde_json::from_slice(&bytes)
            .context("incus present state in SHM is not valid JSON")?;

        Ok(ContainerState {
            instances: present
                .instances
                .into_iter()
                .map(|i| ContainerInfo {
                    name: i.name,
                    status: i.status,
                    instance_type: i.instance_type,
                })
                .collect(),
        })
    }
}

#[async_trait]
impl StatePlugin for FullSystemPlugin {
    fn name(&self) -> &str {
        "full_system"
    }

    fn version(&self) -> &str {
        "1.0.0"
    }

    fn schema(&self) -> Option<PluginSchema> {
        let mut schema = super::schemars_adapter::plugin_schema_from_json(
            "full_system",
            "1.0.0",
            "Full system recovery snapshot",
            &serde_json::to_value(schemars::schema_for!(FullSystemState)).unwrap(),
        );
        super::schemars_adapter::apply_state_defaults(
            &mut schema,
            &simd_json::serde::to_owned_value(&FullSystemState::default()).unwrap(),
        );

        use super::plugin_scaffold_helpers::{
            AckOutput, EmptyInput, method_decl_from_schemars_with_output,
        };
        use op_state_store::SideEffect;

        #[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
        pub struct SetHostnameInput {
            pub hostname: String,
        }

        // Backed by real dispatchers (dispatch_full_system_method):
        // capture_state calls the plugin's own capture_full_state(), and
        // set_hostname reproduces apply_state's existing "hostname" action so
        // it's reachable directly, not only via a full StateDiff/apply_state
        // round trip.
        schema.methods.insert(
            "capture_state".to_string(),
            method_decl_from_schemars_with_output::<EmptyInput, FullSystemState>(
                "capture_state",
                SideEffect::Read,
                true,
                "full_system.read",
                "obs.system.plugin.full-system.state.capture@v1",
            ),
        );
        schema.methods.insert(
            "set_hostname".to_string(),
            method_decl_from_schemars_with_output::<SetHostnameInput, AckOutput>(
                "set_hostname",
                SideEffect::Mutation,
                true,
                "full_system.write",
                "mut.system.plugin.full-system.hostname.set@v1",
            ),
        );
        schema.capabilities.insert(
            "full_system.read".to_string(),
            op_state_store::CapabilityDecl {
                id: "full_system.read".to_string(),
                description: "Grants: capture_state.".to_string(),
            },
        );
        schema.capabilities.insert(
            "full_system.write".to_string(),
            op_state_store::CapabilityDecl {
                id: "full_system.write".to_string(),
                description: "Grants: set_hostname.".to_string(),
            },
        );

        Some(schema.subsidiary(|capability| matches!(capability, "full_system.read")))
    }

    async fn calculate_diff(&self, current: &Value, desired: &Value) -> Result<StateDiff> {
        use op_state::DiffMetadata;
        use sha2::{Digest, Sha256};

        let mut actions = Vec::new();

        // Check for hostname change
        if current.get("hostname") != desired.get("hostname") {
            actions.push(StateAction::Modify {
                resource: "hostname".to_string(),
                changes: json!({
                    "from": current.get("hostname"),
                    "to": desired.get("hostname"),
                }),
            });
        }

        // More sophisticated diffing would be done here
        // For now, just mark if there's any difference
        if current != desired {
            actions.push(StateAction::Modify {
                resource: "full_system".to_string(),
                changes: json!({
                    "message": "Full system state differs from desired"
                }),
            });
        }

        // Create hashes for metadata
        let current_str = simd_json::to_string(current).unwrap_or_default();
        let desired_str = simd_json::to_string(desired).unwrap_or_default();
        let current_hash = format!("{:x}", Sha256::digest(current_str.as_bytes()));
        let desired_hash = format!("{:x}", Sha256::digest(desired_str.as_bytes()));

        Ok(StateDiff {
            plugin: self.name().to_string(),
            actions,
            metadata: DiffMetadata {
                timestamp: chrono::Utc::now().timestamp(),
                current_hash,
                desired_hash,
            },
        })
    }

    async fn apply_state(&self, diff: &StateDiff) -> Result<ApplyResult> {
        let mut changes_applied = Vec::new();
        let mut errors = Vec::new();

        for action in &diff.actions {
            match action {
                StateAction::Modify { resource, changes } if resource == "hostname" => {
                    if let Some(hostname) = changes.get("to").and_then(|v| v.as_str()) {
                        match NativeHostnameOwner::system().set_hostname(hostname).await {
                            Ok(()) => {
                                changes_applied.push(format!("Set hostname to {}", hostname));
                            }
                            Err(e) => {
                                errors.push(format!("Failed to set hostname: {e}"));
                            }
                        }
                    }
                }
                _ => {
                    debug!("Unhandled action: {:?}", action);
                }
            }
        }

        Ok(ApplyResult {
            success: errors.is_empty(),
            changes_applied,
            errors,
            checkpoint: None,
        })
    }

    async fn create_checkpoint(&self) -> Result<Checkpoint> {
        let state = self.capture_full_state().await?;
        Ok(Checkpoint {
            id: uuid::Uuid::new_v4().to_string(),
            plugin: self.name().to_string(),
            timestamp: chrono::Utc::now().timestamp(),
            state_snapshot: simd_json::serde::to_owned_value(state)?,
            backend_checkpoint: None,
        })
    }

    async fn rollback(&self, _checkpoint: &Checkpoint) -> Result<()> {
        warn!("Full system rollback not implemented - requires manual intervention");
        Ok(())
    }

    async fn verify_state(&self, _desired: &Value) -> Result<bool> {
        // Would compare current vs desired
        Ok(true)
    }

    fn capabilities(&self) -> op_state::PluginCapabilities {
        op_state::PluginCapabilities {
            supports_rollback: false, // Too complex for automatic rollback
            supports_checkpoints: true,
            supports_verification: true,
            atomic_operations: false,
        }
    }
}

/// Dispatch a `full_system` schema method. Called from `op-grpc-bridge`'s
/// `MutationEngine::dispatch_method_call`.
pub async fn dispatch_full_system_method(
    method: &str,
    args: &serde_json::Value,
) -> Result<serde_json::Value> {
    let owner = NativeHostnameOwner::system();
    dispatch_full_system_method_with_owner(&owner, method, args).await
}

async fn dispatch_full_system_method_with_owner<O: HostnameOwner>(
    owner: &O,
    method: &str,
    args: &serde_json::Value,
) -> Result<serde_json::Value> {
    match method {
        "capture_state" => {
            let plugin = FullSystemPlugin::new();
            let state = plugin.capture_full_state().await?;
            Ok(serde_json::to_value(state)?)
        }
        "set_hostname" => {
            let hostname = args
                .get("hostname")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow::anyhow!("hostname is required"))?;
            owner.set_hostname(hostname).await?;
            Ok(serde_json::json!({ "success": true }))
        }
        other => Err(anyhow::anyhow!("unknown full_system method: {}", other)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;
    use std::process::Stdio;
    use std::sync::Mutex;
    use std::time::Duration;
    use tokio::io::{AsyncBufReadExt, BufReader};

    struct HostnameService {
        hostname: Mutex<String>,
    }

    #[zbus::interface(name = "org.freedesktop.hostname1")]
    impl HostnameService {
        async fn set_hostname(&self, hostname: &str, _interactive: bool) -> zbus::fdo::Result<()> {
            let hostname = validate_hostname(hostname)
                .map_err(|error| zbus::fdo::Error::Failed(error.to_string()))?;
            *self.hostname.lock().unwrap() = hostname;
            Ok(())
        }

        #[zbus(property)]
        fn hostname(&self) -> String {
            self.hostname.lock().unwrap().clone()
        }
    }

    struct DbusHostnameOwner {
        connection: zbus::Connection,
    }

    #[async_trait]
    impl HostnameOwner for DbusHostnameOwner {
        async fn set_hostname(&self, hostname: &str) -> Result<()> {
            let hostname = validate_hostname(hostname)?;
            let proxy = zbus::Proxy::new(
                &self.connection,
                "org.freedesktop.hostname1",
                "/org/freedesktop/hostname1",
                "org.freedesktop.hostname1",
            )
            .await?;
            proxy
                .call::<_, _, ()>("SetHostname", &(hostname, false))
                .await?;
            Ok(())
        }
    }

    #[tokio::test]
    async fn test_capture_system_info() {
        let plugin = FullSystemPlugin::new();
        let info = plugin.capture_system_info().await;
        assert!(info.is_ok());
        let info = info.unwrap();
        assert!(!info.kernel_version.is_empty());
    }

    #[tokio::test]
    async fn capture_state_dispatch_returns_complete_read_only_snapshot() {
        let captured = dispatch_full_system_method("capture_state", &serde_json::json!({}))
            .await
            .expect("capture_state dispatch");
        assert_eq!(captured["version"], 1);
        assert!(!captured["captured_at"].as_str().unwrap().is_empty());
        assert!(!captured["hostname"].as_str().unwrap().is_empty());
        assert!(captured["system"].is_object());
        assert!(captured["network"].is_object());
        assert!(captured["storage"].is_object());
        assert!(captured["containers"].is_object());
    }

    #[tokio::test]
    async fn set_hostname_dispatch_applies_private_dbus_owner_and_reads_back() {
        let mut command = tokio::process::Command::new("dbus-daemon");
        command
            .args(["--session", "--nofork", "--nopidfile", "--print-address=1"])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        let mut daemon = command.spawn().expect("spawn private dbus-daemon");
        let stdout = daemon.stdout.take().expect("private bus stdout");
        let mut lines = BufReader::new(stdout).lines();
        let address = tokio::time::timeout(Duration::from_secs(3), lines.next_line())
            .await
            .expect("private bus address timeout")
            .expect("read private bus address")
            .expect("private bus printed no address");
        let service = zbus::connection::Builder::address(address.as_str())
            .expect("service bus address")
            .build()
            .await
            .expect("connect hostname service");
        service
            .object_server()
            .at(
                "/org/freedesktop/hostname1",
                HostnameService {
                    hostname: Mutex::new("before".into()),
                },
            )
            .await
            .expect("mount hostname fixture");
        service
            .request_name("org.freedesktop.hostname1")
            .await
            .expect("request hostname service name");
        let client = zbus::connection::Builder::address(address.as_str())
            .expect("client bus address")
            .build()
            .await
            .expect("connect hostname client");
        let owner = DbusHostnameOwner {
            connection: client.clone(),
        };

        let result = dispatch_full_system_method_with_owner(
            &owner,
            "set_hostname",
            &serde_json::json!({"hostname":" fixture.local "}),
        )
        .await
        .expect("set_hostname dispatch");
        assert_eq!(result["success"], true);
        let proxy = zbus::Proxy::new(
            &client,
            "org.freedesktop.hostname1",
            "/org/freedesktop/hostname1",
            "org.freedesktop.hostname1",
        )
        .await
        .expect("hostname readback proxy");
        let readback: String = proxy.get_property("Hostname").await.unwrap();
        assert_eq!(readback, "fixture.local");

        assert!(
            dispatch_full_system_method_with_owner(
                &owner,
                "set_hostname",
                &serde_json::json!({"hostname":"bad/name"}),
            )
            .await
            .is_err()
        );
        let unchanged: String = proxy.get_property("Hostname").await.unwrap();
        assert_eq!(unchanged, "fixture.local");
        assert!(
            dispatch_full_system_method_with_owner(&owner, "set_hostname", &serde_json::json!({}),)
                .await
                .is_err()
        );
        daemon.kill().await.expect("stop private dbus-daemon");
    }

    #[test]
    #[ignore = "requires CAP_SYS_ADMIN for CLONE_NEWUTS; run explicitly as an isolated privileged test"]
    fn native_hostname_owner_effect_isolated_to_uts_namespace_and_file() {
        let directory = tempfile::tempdir().unwrap();
        let hostname_path = directory.path().join("hostname");
        let parent_before = nix::unistd::gethostname().unwrap();
        let thread_path = hostname_path.clone();
        std::thread::spawn(move || -> Result<(OsString, OsString, String)> {
            let result = unsafe { nix::libc::unshare(nix::libc::CLONE_NEWUTS) };
            if result != 0 {
                anyhow::bail!("unshare(CLONE_NEWUTS): {}", std::io::Error::last_os_error());
            }
            let before = nix::unistd::gethostname()?;
            let owner = NativeHostnameOwner::with_hostname_path(thread_path);
            owner.set_hostname_native("opdbus-native-fixture")?;
            let after = nix::unistd::gethostname()?;
            let file = std::fs::read_to_string(&owner.hostname_path)?;
            Ok((before, after, file))
        })
        .join()
        .expect("native hostname thread panicked")
        .map(|(before, after, file)| {
            assert_ne!(before, after);
            assert_eq!(after, OsString::from("opdbus-native-fixture"));
            assert_eq!(file, "opdbus-native-fixture\n");
        })
        .unwrap();
        assert_eq!(nix::unistd::gethostname().unwrap(), parent_before);
    }
}

// Self-registration: the plugin registry discovers this via inventory
// (single source of the catalog; no central dispatch list).
inventory::submit! {
    crate::default_registry::PluginReg::new("full_system", |_ctx| std::sync::Arc::new(FullSystemPlugin::new()))
}

// Source-owned Jev field context. Candidate classifications require review.
inventory::submit! {
    op_blob::field_context::PluginFieldContexts {
        plugin_id: "full_system",
        contract_sha256: "44eb5156b87472f52429d526871b5d39e91dcfbcbc9c561ad7611d8409fb347f",
        annotations_json: r####"{
"group#5d428a7c56f458b73fb500586fb27fc731b42d7499c22492b9876ae6bc776ac2":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5d428a7c56f458b73fb500586fb27fc731b42d7499c22492b9876ae6bc776ac2","st":[76,1000,3],"unstructured":"no","targets":["method_result:capture_state#/methods/capture_state/returns/properties/version","state#/fields/version"]},
"group#d78b4a10aa28a047d4fb1a1f15171d226f14e8f6acd22895537984909746481d":{"direct_pii":"no","domain":"audit","evidence":[{"chunk_id":"chk_ver_ef5e4305ff3561fbd47075af_structured-v3_0","chunk_sha256":"bcd48b154e3524f712312f9d8b37c620171d6a9aae5fd6e9727edd1a42cc98ca","source_sha256":"ad76d5f8c1e8b82d9ecf14eecb124d6ce671a2df6e3ac7d80dbd3cd7c58cc2e0","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-to-policy/3b29242c6313395278dc521426e5ed301a3a12c8/go/docs/ocm/oscal/component-definition.json","version_id":"ver_ef5e4305ff3561fbd47075af"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"d78b4a10aa28a047d4fb1a1f15171d226f14e8f6acd22895537984909746481d","st":[68,1000,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/properties/captured_at","state#/fields/captured_at"]},
"group#fd649b776f00388e5a9556e441ec27b20d2a91cf9c793f3555f54a8bdccc1a84":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_2982","chunk_sha256":"041df0ac1da4df55355e3b4282cd8101c18c8bbbe388c49ed28ddc776d2469a4","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"fd649b776f00388e5a9556e441ec27b20d2a91cf9c793f3555f54a8bdccc1a84","st":[28,960,1],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/properties/hostname","state#/fields/hostname"]},
"group#2b7c49569083818d3773912225c699f87c9d3a309b522b8f97ecd3c7f6a1ef95":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_6f6ee26a5c7301d49527398a_structured-v3_3","chunk_sha256":"b9206a86ea0edcbfec5c8179079558d49e8927a46cfdb0cc8fa15fec6ccc74d4","source_sha256":"2537db692a7d5417a2cdb80a3764947465e14a06b106f9f837e651090f9ed7fa","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/cp/cp-9.md","version_id":"ver_6f6ee26a5c7301d49527398a"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"2b7c49569083818d3773912225c699f87c9d3a309b522b8f97ecd3c7f6a1ef95","st":[65,970,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/properties/system","state#/fields/system"]},
"group#25bfb133d32d38f5392ca9e2f63767be3cc26ea268edef2ac28659585aaf84d5":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_c05ccf78b01bfda73c4b7cea_structured-v3_1","chunk_sha256":"126762ba732dceab30255f3ae5e95c33a2c418f63a73f6d561a5f25a9416780b","source_sha256":"a5ab3da3d55d11fb1c0546fd8b9216f4e26ee4bd2dbc7907794874c45c7e496e","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/tests/data/author/governed_folders/good_instance_with_version/network.md","version_id":"ver_c05ccf78b01bfda73c4b7cea"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"yes","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"25bfb133d32d38f5392ca9e2f63767be3cc26ea268edef2ac28659585aaf84d5","st":[65,950,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/properties/network","state#/fields/network"]},
"group#78a4a17503c24d8ee01c7de41341d2761c616091502e3c5bd95b5c6a2706e7bd":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"78a4a17503c24d8ee01c7de41341d2761c616091502e3c5bd95b5c6a2706e7bd","st":[3,990,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/properties/services","state#/fields/services"]},
"group#0d8ed7217edd3e65e487b2a58459b051814d1e72a92d71f160153b39672963f8":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_e823fd303d024a79cf4c1bfb_structured-v3_571","chunk_sha256":"68248fb6eb582b4a12582ab831eb39c92f8be86ffcdd617a3a2dbe9fea968c0d","source_sha256":"fd68bad4c1fee98dd1b2511884b585fb1f14265d4c5693d0492a25dd66e73dde","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-171/rev3/json/NIST_SP800-171_rev3_catalog.json","version_id":"ver_e823fd303d024a79cf4c1bfb"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"0d8ed7217edd3e65e487b2a58459b051814d1e72a92d71f160153b39672963f8","st":[3,990,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/properties/packages","state#/fields/packages"]},
"group#4a90790b8a317c47ad933ba00741165ee3d5e4be4587056f32aad1d78514221a":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"identity_access","ip":[10,990],"pii":[1350,500]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"4a90790b8a317c47ad933ba00741165ee3d5e4be4587056f32aad1d78514221a","st":[3,970,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/properties/users","state#/fields/users"]},
"group#1962aeac4c837c3f4652b371e2a900f93b2b746763b14937bbb751c177951edd":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[20,980],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1962aeac4c837c3f4652b371e2a900f93b2b746763b14937bbb751c177951edd","st":[65,970,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/properties/storage","state#/fields/storage"]},
"group#45756141758c0aa2aee474e00eb2192a12b0b0c4c91212c6717bba0f7751302a":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[50,950],"pii":[140,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"45756141758c0aa2aee474e00eb2192a12b0b0c4c91212c6717bba0f7751302a","st":[65,960,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/properties/containers","state#/fields/containers"]},
"group#21fed8e1e0877f525ffc90b94914045e8aa1e3f28f1a45d59309b6d9fc806c98":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"infrastructure","ip":[70,930],"pii":[210,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"21fed8e1e0877f525ffc90b94914045e8aa1e3f28f1a45d59309b6d9fc806c98","st":[35,990,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/properties/plugins","state#/fields/plugins"]},
"group#76f44f24cba8bedfb3099fd297709405c913133fb725f0c24389d40a576c92e7":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"76f44f24cba8bedfb3099fd297709405c913133fb725f0c24389d40a576c92e7","st":[76,990,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/SystemInfo/properties/kernel_version"]},
"group#6d70445ca99afb6de8b44ba31b705ec1dd87c3ea3e3dc11f80d6dca0fa6b12a3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"6d70445ca99afb6de8b44ba31b705ec1dd87c3ea3e3dc11f80d6dca0fa6b12a3","st":[76,570,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/SystemInfo/properties/os_release"]},
"group#e378a0b100bd1f767adf0e6fbfa6bcf6fa9df7837eb063956e9d1d80bc83b8da":{"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_feb2bd2c972de4e07900edcf_structured-v3_422","chunk_sha256":"e721e39649fa59b49d0a389331a3f34c7bbd5db4f66a5b1ed5f9fac0b42deb83","source_sha256":"21b6f3b118b6e5b305aaed3a0e4b70fa5d1d9aa388a0b92e7d6ddfed69e93ac3","source_uri":"https://raw.githubusercontent.com/oscal-compass/agentic-agile-authoring/bc0883cafab6067c25e05b65570c367a464c0e08/demos/pdf-to-catalog/comparison/nist-sp-800-171-rev3-catalog-official.json","version_id":"ver_feb2bd2c972de4e07900edcf"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"e378a0b100bd1f767adf0e6fbfa6bcf6fa9df7837eb063956e9d1d80bc83b8da","st":[69,960,1],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/SystemInfo/properties/timezone"]},
"group#8d547059b6ac4ffa46f8a44a2f40cdd406a86268c6ee95604419f2ae8b42aff0":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[240,780]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8d547059b6ac4ffa46f8a44a2f40cdd406a86268c6ee95604419f2ae8b42aff0","st":[66,690,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/SystemInfo/properties/locale"]},
"group#faf6768546885c61c86af998791343a7c9eebeb66b5596fa8e211eb5fd34dac6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"faf6768546885c61c86af998791343a7c9eebeb66b5596fa8e211eb5fd34dac6","st":[17,970,3],"unstructured":"no","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/SystemInfo/properties/uptime_seconds"]},
"group#6d54e70f27b9e2aab4ab6392aa5fcf51eaed06fbc70e5266e49749df7229e853":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[180,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6d54e70f27b9e2aab4ab6392aa5fcf51eaed06fbc70e5266e49749df7229e853","st":[3,950,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/NetworkState/properties/interfaces"]},
"group#5d717299dbb7dd19b0cc10fa73488e33e3d3a1bff645b0558aa0bcbce73a1f84":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[20,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5d717299dbb7dd19b0cc10fa73488e33e3d3a1bff645b0558aa0bcbce73a1f84","st":[3,930,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/NetworkState/properties/routes"]},
"group#c40c100f30be84550c710fcd55a460fa2a523526b48456de4af9cbfe190f0227":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c40c100f30be84550c710fcd55a460fa2a523526b48456de4af9cbfe190f0227","st":[3,850,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/NetworkState/properties/dns_servers"]},
"group#16b349e39aeb8801980f3f07dc4fc1ad3c2be83a852a899237dc04af003c9b80":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"16b349e39aeb8801980f3f07dc4fc1ad3c2be83a852a899237dc04af003c9b80","st":[3,930,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/NetworkState/properties/bridges"]},
"group#3652dc9f9a2ce3c09d5b4e2d956a8651ec9090ebe7143dde93ef23384103262d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3652dc9f9a2ce3c09d5b4e2d956a8651ec9090ebe7143dde93ef23384103262d","st":[57,910,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/InterfaceInfo/properties/name"]},
"group#673b5e1a969266ea28e633db6f0d8272881d2839033f65e3b7e7fa2c8092c312":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[260,750]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"673b5e1a969266ea28e633db6f0d8272881d2839033f65e3b7e7fa2c8092c312","st":[34,1000,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/InterfaceInfo/properties/mac"]},
"group#2e33526994b00b91d50eeb9807c09d3dd1eb309ef866ce9fa75255fac1aa9d9a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,1000],"pii":[250,750]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2e33526994b00b91d50eeb9807c09d3dd1eb309ef866ce9fa75255fac1aa9d9a","st":[3,880,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/InterfaceInfo/properties/addresses"]},
"group#376f915fcbb9e4d0801dfffe97e09bccc170dd7941eb117aa00ece9e06ef5cf3":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"376f915fcbb9e4d0801dfffe97e09bccc170dd7941eb117aa00ece9e06ef5cf3","st":[64,980,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/InterfaceInfo/properties/state"]},
"group#2fe7bec83132b7bb7129542150ba9cc75907348e12c5fc58decb40f7687bbf07":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2fe7bec83132b7bb7129542150ba9cc75907348e12c5fc58decb40f7687bbf07","st":[62,530,3],"unstructured":"no","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/InterfaceInfo/properties/mtu"]},
"group#1902140668cbf7270dbf76f5a304164249117f90cd3b55d0b03c19c7f7f64d5a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1902140668cbf7270dbf76f5a304164249117f90cd3b55d0b03c19c7f7f64d5a","st":[39,880,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/RouteInfo/properties/destination"]},
"group#654b0d1e13a65a2a2171554548b54f0d49793c234e8aa47dd7aec7f752ae29f7":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,1000],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"654b0d1e13a65a2a2171554548b54f0d49793c234e8aa47dd7aec7f752ae29f7","st":[31,910,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/RouteInfo/properties/gateway"]},
"group#88e5b4fac243a570f5452b8c12b6aa60d2326af1c08f1b51246f73aab5a70ca5":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"88e5b4fac243a570f5452b8c12b6aa60d2326af1c08f1b51246f73aab5a70ca5","st":[57,920,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/RouteInfo/properties/interface"]},
"group#7bb3e0c1f7b9813bd764134249168c9d1753d8952b08f21353442a42f4eff0c2":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7bb3e0c1f7b9813bd764134249168c9d1753d8952b08f21353442a42f4eff0c2","st":[30,960,3],"unstructured":"no","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/RouteInfo/properties/metric"]},
"group#974a5938325a6d0f22c4a3b5e40d4c57fec4ecb65329c492369f8ddfb194287c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"974a5938325a6d0f22c4a3b5e40d4c57fec4ecb65329c492369f8ddfb194287c","st":[57,920,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/BridgeInfo/properties/name"]},
"group#4ec34da73c53e3c1c7039be591f7d5920b3040d93ff76f758cfa57868f939651":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_181a908a11f5e03c7d8377c4_structured-v2_756","chunk_sha256":"e7870088c6156e509a7a7deb037db712221670b44d1c80cf85c24f9e93209537","source_sha256":"c28e597a497cabf1f8715e91e3d33d1aefbca92d4598ec83b8e40e383cd518e2","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_LOW-baseline-resolved-profile_catalog.json","version_id":"ver_181a908a11f5e03c7d8377c4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"4ec34da73c53e3c1c7039be591f7d5920b3040d93ff76f758cfa57868f939651","st":[3,900,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/BridgeInfo/properties/ports"]},
"group#daea68823c8d23a6ccb518f0d6b92a39ddf7992e4c02785de6a822d5dd2be948":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"daea68823c8d23a6ccb518f0d6b92a39ddf7992e4c02785de6a822d5dd2be948","st":[19,670,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/BridgeInfo/properties/bridge_type"]},
"group#4c10c951fb81e8d005352263026a4be6f58fa0e71d6acb66a839c95cedd0ab19":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_489314cd0f2450476711cec5_structured-v3_22","chunk_sha256":"9ad2f1d5d9654ec8dbe53be5694e0e20c13f49404d1701e8ad1511614c3eb92a","source_sha256":"f53c67f5f64cc49c9b3512834d2baa2f8da841cf2cc0c361e6d77ecce0f3d077","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_complete_schema.json","version_id":"ver_489314cd0f2450476711cec5"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":710,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"4c10c951fb81e8d005352263026a4be6f58fa0e71d6acb66a839c95cedd0ab19","st":[57,930,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/ServiceState/properties/name"]},
"group#e9452216f212a2af3dbf7c4a9a1043c12aca459acf348b96a86994e47e4d5fd4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":780,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"e9452216f212a2af3dbf7c4a9a1043c12aca459acf348b96a86994e47e4d5fd4","st":[1,1000,3],"unstructured":"no","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/ServiceState/properties/enabled"]},
"group#645f8c8a7f0916e195d759d46cd96018434c6e35cce4b149ccb330a190e7beb4":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"645f8c8a7f0916e195d759d46cd96018434c6e35cce4b149ccb330a190e7beb4","st":[1,910,3],"unstructured":"no","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/ServiceState/properties/running"]},
"group#0fc21f064112ca80649e856f8769aef686653b4e8dba4eaac49b6af0d507c4c7":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0fc21f064112ca80649e856f8769aef686653b4e8dba4eaac49b6af0d507c4c7","st":[19,680,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/ServiceState/properties/unit_type"]},
"group#7837fd0f2fe31e8659ffcab4a430c6cf67b80ea619cb9daf5582d13a0fe7ff83":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"infrastructure","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7837fd0f2fe31e8659ffcab4a430c6cf67b80ea619cb9daf5582d13a0fe7ff83","st":[57,600,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/PackageInfo/properties/name"]},
"group#f4277a79014bf58ab22b65404eae877ae215b3a63ec0d7670a0e5d9b079bc7a5":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f4277a79014bf58ab22b65404eae877ae215b3a63ec0d7670a0e5d9b079bc7a5","st":[76,960,1],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/PackageInfo/properties/version"]},
"group#c137dfd95c4308f0faa768e91b5b2a8e4f976aecae849af42ec0ba6c2b1d4af5":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c137dfd95c4308f0faa768e91b5b2a8e4f976aecae849af42ec0ba6c2b1d4af5","st":[66,530,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/PackageInfo/properties/arch"]},
"group#1f444dfa1c449379566eb68434aaac7c1cb623ff4a01ffd8d1e4f9d3137d79f9":{"direct_pii":"yes","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"identity_access","ip":[0,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"1f444dfa1c449379566eb68434aaac7c1cb623ff4a01ffd8d1e4f9d3137d79f9","st":[73,920,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/UserInfo/properties/name"]},
"group#cff9b3762d099dad7ffe0420ec4a1f9977a71e056c9bd4200d23bd6b1f7f0845":{"direct_pii":"yes","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"identity_access","ip":[0,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cff9b3762d099dad7ffe0420ec4a1f9977a71e056c9bd4200d23bd6b1f7f0845","st":[72,980,3],"unstructured":"unresolved","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/UserInfo/properties/uid"]},
"group#8ecc40e6c2e0c63f82734a927d15a72af8eed45cfda71e8767714d9395ab3513":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"identity_access","ip":[0,1000],"pii":[670,320]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8ecc40e6c2e0c63f82734a927d15a72af8eed45cfda71e8767714d9395ab3513","st":[30,400,3],"unstructured":"unresolved","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/UserInfo/properties/gid"]},
"group#d606150f42c3022865f6203035d7e8a6b0829f29d594a0da5226de9e7031286c":{"direct_pii":"yes","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"identity_access","ip":[0,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d606150f42c3022865f6203035d7e8a6b0829f29d594a0da5226de9e7031286c","st":[22,960,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/UserInfo/properties/home"]},
"group#3d0cebc15fdb77f639aa3a895ac62b23f08c56e24b532eb258a66514c550ad58":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"identity_access","ip":[10,990],"pii":[930,430]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3d0cebc15fdb77f639aa3a895ac62b23f08c56e24b532eb258a66514c550ad58","st":[22,890,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/UserInfo/properties/shell"]},
"group#fd9c4e2f8aabbb79dae67b5c2fce85efb4b056c0105ebf77da805bef80a12211":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"identity_access","ip":[0,1000],"pii":[850,500]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fd9c4e2f8aabbb79dae67b5c2fce85efb4b056c0105ebf77da805bef80a12211","st":[3,980,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/UserInfo/properties/groups"]},
"group#144b89316907a875dc8446b009e70852b43e5c89bd35c5aced89deaab8257b3f":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,1000],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"144b89316907a875dc8446b009e70852b43e5c89bd35c5aced89deaab8257b3f","st":[3,960,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/StorageState/properties/mounts"]},
"group#58ef5d307d02750ebaf4dd2416e4f407e84bb6dafd31933eb5a8954b632882ea":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"58ef5d307d02750ebaf4dd2416e4f407e84bb6dafd31933eb5a8954b632882ea","st":[3,970,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/StorageState/properties/block_devices"]},
"group#aa321ae3c72dfabb1e3be0578feb9501ce784a362a3f4bb28d98fdced689b430":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[10,990],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"aa321ae3c72dfabb1e3be0578feb9501ce784a362a3f4bb28d98fdced689b430","st":[22,330,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/MountInfo/properties/source"]},
"group#42d1b2952dc00e91d4cf6819d29df6af140f954062639d6782e66f90182abb09":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"42d1b2952dc00e91d4cf6819d29df6af140f954062639d6782e66f90182abb09","st":[22,960,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/MountInfo/properties/target"]},
"group#49cf5286fde4c754193077ca3757712cdda5e6c0a279e2ddaea2e84747f93b51":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"49cf5286fde4c754193077ca3757712cdda5e6c0a279e2ddaea2e84747f93b51","st":[66,400,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/MountInfo/properties/fstype"]},
"group#e22ee9ba7a57803c3279f56e41031646e24c529e023300b0e0f7fcb75400e260":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e22ee9ba7a57803c3279f56e41031646e24c529e023300b0e0f7fcb75400e260","st":[66,890,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/MountInfo/properties/options"]},
"group#594251c5ce2e916fd87a8eacb2d9008beb804bd608954194913ee372ebf1b9e6":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"594251c5ce2e916fd87a8eacb2d9008beb804bd608954194913ee372ebf1b9e6","st":[57,900,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/BlockDeviceInfo/properties/name"]},
"group#d369807f4b6d99ea7c926cd8a6ff166ea1b5a4cbb1e31e6733874d6950486572":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"d369807f4b6d99ea7c926cd8a6ff166ea1b5a4cbb1e31e6733874d6950486572","st":[62,970,3],"unstructured":"no","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/BlockDeviceInfo/properties/size_bytes"]},
"group#186ccba0846f4c1df34b45d8231f9d0c45b27b001bacb1da02dcd10a959d776d":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"186ccba0846f4c1df34b45d8231f9d0c45b27b001bacb1da02dcd10a959d776d","st":[66,480,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/BlockDeviceInfo/properties/fstype"]},
"group#f73473b0e592969c87ba2387835c0fc192181c1c66b4920922579ffe8272a2c2":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"f73473b0e592969c87ba2387835c0fc192181c1c66b4920922579ffe8272a2c2","st":[22,990,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/BlockDeviceInfo/properties/mountpoint"]},
"group#f15dbe0463d661470001a4b3eba40b2bb480fa787b918a30dc6076f0dc1e441b":{"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_fe7910351279eba25ff49be3_structured-v2_908","chunk_sha256":"09a4ce59083a635fb5b6bfd99f13cc24f89d7130d3345b525388cc6aeb71d4b6","source_sha256":"1399db7af250941149d22c3d7070d7e5cc0d52c49a6d71ca17e2ea2f8539b3c3","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_LOW-baseline-resolved-profile_catalog.json","version_id":"ver_fe7910351279eba25ff49be3"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"f15dbe0463d661470001a4b3eba40b2bb480fa787b918a30dc6076f0dc1e441b","st":[3,970,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/ContainerState/properties/instances","state#/fields/containers/field_type/object/instances"]},
"group#952eed96f89ff3db8f7c11db1e976e07a38312e59292b8e2d41ee35ff55426a1":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[40,960],"pii":[270,740]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"952eed96f89ff3db8f7c11db1e976e07a38312e59292b8e2d41ee35ff55426a1","st":[57,910,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/ContainerInfo/properties/name"]},
"group#f5f3ad0a9e9dde2dafdb87277c021114dc52a340591ebd2555a43b94db2b930b":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"f5f3ad0a9e9dde2dafdb87277c021114dc52a340591ebd2555a43b94db2b930b","st":[64,960,1],"unstructured":"unresolved","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/ContainerInfo/properties/status","state#/fields/containers/field_type/object/instances/field_type/array/object/status"]},
"group#96997c6d6ee03ac772a8fddda1d24213267ee8e3ce0b55dad0b0461b432ca047":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[30,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"96997c6d6ee03ac772a8fddda1d24213267ee8e3ce0b55dad0b0461b432ca047","st":[19,1000,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/ContainerInfo/properties/type","state#/fields/containers/field_type/object/instances/field_type/array/object/type"]},
"group#95b7d97229aaab3a0ae579e74e37b91ced9ba39198c8f2943ee13051214f1681":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[50,960],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"95b7d97229aaab3a0ae579e74e37b91ced9ba39198c8f2943ee13051214f1681","st":[65,700,3],"unstructured":"yes","targets":["state#/fields/containers/field_type/object/instances/field_type/array"]},
"group#a59ae4b7f91161dabd779e89d09e73abc7679e681ba5d465a6dc513b1d7e7b4a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[40,960],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"a59ae4b7f91161dabd779e89d09e73abc7679e681ba5d465a6dc513b1d7e7b4a","st":[57,780,3],"unstructured":"yes","targets":["state#/fields/containers/field_type/object/instances/field_type/array/object/name"]},
"group#fd634c29168678a411d50e44435c82694277a2483f3fc3a6dd6e1a6e7802b6fb":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[20,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"fd634c29168678a411d50e44435c82694277a2483f3fc3a6dd6e1a6e7802b6fb","st":[3,980,3],"unstructured":"yes","targets":["state#/fields/network/field_type/object/bridges"]},
"group#cfa5d5ad76c788c308b29349502d27accad4baed3ab60e1a4722290e79913ddd":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[30,980],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"cfa5d5ad76c788c308b29349502d27accad4baed3ab60e1a4722290e79913ddd","st":[65,770,3],"unstructured":"yes","targets":["state#/fields/network/field_type/object/bridges/field_type/array"]},
"group#c2a7f118fdd1cc2c54a9b9655376efaacba2851778d6fa3464624c976110b792":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[10,990],"pii":[30,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c2a7f118fdd1cc2c54a9b9655376efaacba2851778d6fa3464624c976110b792","st":[19,830,3],"unstructured":"yes","targets":["state#/fields/network/field_type/object/bridges/field_type/array/object/bridge_type"]},
"group#05fdb2cf2b86db478718185f33d484854243aa98742a316422863661a505d474":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[20,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"05fdb2cf2b86db478718185f33d484854243aa98742a316422863661a505d474","st":[57,820,3],"unstructured":"yes","targets":["state#/fields/network/field_type/object/bridges/field_type/array/object/name"]},
"group#15a4d7c560e6272dc9ffb8d270f0e938b5a23b0a60b4ead0492768a706f68740":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_181a908a11f5e03c7d8377c4_structured-v2_756","chunk_sha256":"e7870088c6156e509a7a7deb037db712221670b44d1c80cf85c24f9e93209537","source_sha256":"c28e597a497cabf1f8715e91e3d33d1aefbca92d4598ec83b8e40e383cd518e2","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_LOW-baseline-resolved-profile_catalog.json","version_id":"ver_181a908a11f5e03c7d8377c4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"15a4d7c560e6272dc9ffb8d270f0e938b5a23b0a60b4ead0492768a706f68740","st":[3,810,3],"unstructured":"yes","targets":["state#/fields/network/field_type/object/bridges/field_type/array/object/ports"]},
"group#269c5462d8d6b00423d4f6a67265f6ab1b1eef962f4a20c3ba4f17f2b81feb90":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_feb2bd2c972de4e07900edcf_structured-v3_536","chunk_sha256":"259a637cce8e62190390b1e289138e71d3100a099a0794c0bbdcd85eb26833dc","source_sha256":"21b6f3b118b6e5b305aaed3a0e4b70fa5d1d9aa388a0b92e7d6ddfed69e93ac3","source_uri":"https://raw.githubusercontent.com/oscal-compass/agentic-agile-authoring/bc0883cafab6067c25e05b65570c367a464c0e08/demos/pdf-to-catalog/comparison/nist-sp-800-171-rev3-catalog-official.json","version_id":"ver_feb2bd2c972de4e07900edcf"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"269c5462d8d6b00423d4f6a67265f6ab1b1eef962f4a20c3ba4f17f2b81feb90","st":[50,640,3],"unstructured":"yes","targets":["state#/fields/network/field_type/object/bridges/field_type/array/object/ports/field_type/array"]},
"group#6ba42699d58f3f96dfc30cbf20cac03ab1908cf21c43e49aadbcd81280b5efca":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_5ecbc888cc2c784aeb46a78a_structured-v3_2430","chunk_sha256":"8d1308025d4bb6dc4ae6ecc49e7a6fc4aed8f816ee202c794ae33247ecf45ad3","source_sha256":"4a5262016e9ad8e8b3a71268c6fff8bb183a76d00e787c03e3652372503a5fe0","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_LOW-baseline-resolved-profile_catalog-min.json","version_id":"ver_5ecbc888cc2c784aeb46a78a"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":990,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"6ba42699d58f3f96dfc30cbf20cac03ab1908cf21c43e49aadbcd81280b5efca","st":[3,890,3],"unstructured":"yes","targets":["state#/fields/network/field_type/object/dns_servers"]},
"group#183191243c9f0ebe5dcf44899efb5f32a13481727da31813d3a4469838cfa4f7":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_5ecbc888cc2c784aeb46a78a_structured-v3_2430","chunk_sha256":"8d1308025d4bb6dc4ae6ecc49e7a6fc4aed8f816ee202c794ae33247ecf45ad3","source_sha256":"4a5262016e9ad8e8b3a71268c6fff8bb183a76d00e787c03e3652372503a5fe0","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_LOW-baseline-resolved-profile_catalog-min.json","version_id":"ver_5ecbc888cc2c784aeb46a78a"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":960,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"183191243c9f0ebe5dcf44899efb5f32a13481727da31813d3a4469838cfa4f7","st":[31,950,3],"unstructured":"yes","targets":["state#/fields/network/field_type/object/dns_servers/field_type/array"]},
"group#b7275c983bcc20fc1593151a7bc8a371d0526075e509ab375be415997c95ec24":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[20,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b7275c983bcc20fc1593151a7bc8a371d0526075e509ab375be415997c95ec24","st":[3,970,3],"unstructured":"yes","targets":["state#/fields/network/field_type/object/interfaces"]},
"group#e6a90272a9cf6e893cddb4fb2bccb1492fc669ad325f0059bafcddf6a7a45cd1":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"infrastructure","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e6a90272a9cf6e893cddb4fb2bccb1492fc669ad325f0059bafcddf6a7a45cd1","st":[65,820,3],"unstructured":"yes","targets":["state#/fields/network/field_type/object/interfaces/field_type/array"]},
"group#7005ab346609413308435118d47d77ff841e5cd705daf3720979116820d45cc2":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7005ab346609413308435118d47d77ff841e5cd705daf3720979116820d45cc2","st":[3,890,3],"unstructured":"yes","targets":["state#/fields/network/field_type/object/interfaces/field_type/array/object/addresses"]},
"group#cc28b8f5a4eadf6430caf0b5a0f83c12b11f6c50b8a78b216dcc2620c3534f9f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,1000],"pii":[210,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cc28b8f5a4eadf6430caf0b5a0f83c12b11f6c50b8a78b216dcc2620c3534f9f","st":[31,500,3],"unstructured":"yes","targets":["state#/fields/network/field_type/object/interfaces/field_type/array/object/addresses/field_type/array"]},
"group#a0b1fe7b818bbebb15b042fd95b01d285dc2e21a2a8feee823a89acdcd3b1d9d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[10,990],"pii":[240,740]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"a0b1fe7b818bbebb15b042fd95b01d285dc2e21a2a8feee823a89acdcd3b1d9d","st":[34,990,3],"unstructured":"yes","targets":["state#/fields/network/field_type/object/interfaces/field_type/array/object/mac"]},
"group#3ba0ab2555982e51a701593fff97bdcf12dfa88c206a14d59b7cb553ece35fed":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[30,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"3ba0ab2555982e51a701593fff97bdcf12dfa88c206a14d59b7cb553ece35fed","st":[30,520,3],"unstructured":"no","targets":["state#/fields/network/field_type/object/interfaces/field_type/array/object/mtu"]},
"group#02946de8355c557e477fbd0ff4a886a9621a6fbc248e521b431603f43367576e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"02946de8355c557e477fbd0ff4a886a9621a6fbc248e521b431603f43367576e","st":[57,780,3],"unstructured":"yes","targets":["state#/fields/network/field_type/object/interfaces/field_type/array/object/name"]},
"group#97d18a80b15cbedd6098cd6c2fef670e20e4d2d511b6894f5cbaf806ed2af138":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"97d18a80b15cbedd6098cd6c2fef670e20e4d2d511b6894f5cbaf806ed2af138","st":[64,980,3],"unstructured":"unresolved","targets":["state#/fields/network/field_type/object/interfaces/field_type/array/object/state"]},
"group#ba49ef6d424cda7264bb5cfa822b2be8b13bbe51f6eba5a10b1db1773670baab":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[20,980],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ba49ef6d424cda7264bb5cfa822b2be8b13bbe51f6eba5a10b1db1773670baab","st":[3,970,3],"unstructured":"yes","targets":["state#/fields/network/field_type/object/routes"]},
"group#90c2b20d3807e89419f1c6f4790641175ab3c2bc263a984c814477e3c8baeff1":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"90c2b20d3807e89419f1c6f4790641175ab3c2bc263a984c814477e3c8baeff1","st":[65,820,3],"unstructured":"yes","targets":["state#/fields/network/field_type/object/routes/field_type/array"]},
"group#3761ee95959d9879a16cc6deca8f0a19e6491e0fd870a55fb1cecf75beb7b294":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[20,980],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3761ee95959d9879a16cc6deca8f0a19e6491e0fd870a55fb1cecf75beb7b294","st":[39,900,3],"unstructured":"yes","targets":["state#/fields/network/field_type/object/routes/field_type/array/object/destination"]},
"group#ddfde6713cb597e10bbb1db73caa062abb0034f3870b5b27bd8b86714a80d771":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[20,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ddfde6713cb597e10bbb1db73caa062abb0034f3870b5b27bd8b86714a80d771","st":[31,950,3],"unstructured":"yes","targets":["state#/fields/network/field_type/object/routes/field_type/array/object/gateway"]},
"group#b70424dcebd149ae6e7b873b43d4b2c3b3728b516175421e8f1691ddddcd49e7":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b70424dcebd149ae6e7b873b43d4b2c3b3728b516175421e8f1691ddddcd49e7","st":[57,830,3],"unstructured":"yes","targets":["state#/fields/network/field_type/object/routes/field_type/array/object/interface"]},
"group#eac7d4f0a194fdb2be3df88cf1dfa2acca4e0996771e11ab335ebe2e236369fc":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[30,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"eac7d4f0a194fdb2be3df88cf1dfa2acca4e0996771e11ab335ebe2e236369fc","st":[30,990,3],"unstructured":"no","targets":["state#/fields/network/field_type/object/routes/field_type/array/object/metric"]},
"group#7f5651cc2165b516b56cdcc9a8b124585004532add9d51c5e27c93abb4e70bb8":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"infrastructure","ip":[40,970],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7f5651cc2165b516b56cdcc9a8b124585004532add9d51c5e27c93abb4e70bb8","st":[3,830,3],"unstructured":"yes","targets":["state#/fields/packages/field_type/array"]},
"group#f511036532eb091dc1fabb06dc7686494fc05df68ce604e4f206d142687abbab":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[10,990],"pii":[30,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f511036532eb091dc1fabb06dc7686494fc05df68ce604e4f206d142687abbab","st":[66,350,3],"unstructured":"yes","targets":["state#/fields/packages/field_type/array/object/arch"]},
"group#5b02463328f3e5a8581f7945e177b0bf9d7a87b93094c520767af03213471604":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure","ip":[20,980],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"5b02463328f3e5a8581f7945e177b0bf9d7a87b93094c520767af03213471604","st":[57,540,3],"unstructured":"yes","targets":["state#/fields/packages/field_type/array/object/name"]},
"group#98b083ad2827e2f00fbe677fa98e40a3e1692525cddc13c0a3044802c6306aca":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_ba951e7c040341878bafd2e3_structured-v3_86","chunk_sha256":"6b922567d32465d40eef072430d4ce147fbc0e9a5771c81508ad1294b596af14","source_sha256":"a13b8f7216312407c1532a0133ad003590377b907a570bf9a62b40a2011659e9","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-to-policy/3b29242c6313395278dc521426e5ed301a3a12c8/docs/end-to-end/oscal/catalogs/nist_800_53_resolved/catalog.json","version_id":"ver_ba951e7c040341878bafd2e3"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":880,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"98b083ad2827e2f00fbe677fa98e40a3e1692525cddc13c0a3044802c6306aca","st":[76,960,1],"unstructured":"yes","targets":["state#/fields/packages/field_type/array/object/version"]},
"group#5e75a4a2bbfd583911f37ee387277557a3087949f1c495ffdcd2fb315b4f4e33":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"infrastructure","ip":[60,950],"pii":[180,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5e75a4a2bbfd583911f37ee387277557a3087949f1c495ffdcd2fb315b4f4e33","st":[70,570,3],"unstructured":"yes","targets":["state#/fields/plugins/field_type/map"]},
"group#737e1f9fa3e26a6c0d9fa45c2226168fa1bc772e1f79be239e4574a7a272d315":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"structural_metadata","ip":[20,980],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"737e1f9fa3e26a6c0d9fa45c2226168fa1bc772e1f79be239e4574a7a272d315","st":[5,310,3],"unstructured":"yes","targets":["state#/fields/plugins/field_type/map/@key"]},
"group#68caea71d21d4f90b618d79adcea2b4cb6f5cb93deeb960fd9a2c8f8793af93b":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"infrastructure","ip":[10,990],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"68caea71d21d4f90b618d79adcea2b4cb6f5cb93deeb960fd9a2c8f8793af93b","st":[3,800,3],"unstructured":"yes","targets":["state#/fields/services/field_type/array"]},
"group#f6f4355e6056083f604b9ecbedc22cc64dd438aef52ea393acca03393533163a":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f6f4355e6056083f604b9ecbedc22cc64dd438aef52ea393acca03393533163a","st":[1,1000,3],"unstructured":"no","targets":["state#/fields/services/field_type/array/object/enabled"]},
"group#3637b86b529ca7e5e844b748dc0dacb5aac8c04cd641ce14f5a259de5a65331e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"3637b86b529ca7e5e844b748dc0dacb5aac8c04cd641ce14f5a259de5a65331e","st":[57,800,3],"unstructured":"yes","targets":["state#/fields/services/field_type/array/object/name"]},
"group#068e6729be3637ec4b3a3e8a2f29afdbebe91eede3daee6e6f9f76aae47a4534":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"068e6729be3637ec4b3a3e8a2f29afdbebe91eede3daee6e6f9f76aae47a4534","st":[1,720,3],"unstructured":"no","targets":["state#/fields/services/field_type/array/object/running"]},
"group#aa88dc8d90ce51cb4b1bff0c9960a434cd3002ca9f28c98b02d51c749ff00211":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"aa88dc8d90ce51cb4b1bff0c9960a434cd3002ca9f28c98b02d51c749ff00211","st":[19,790,3],"unstructured":"yes","targets":["state#/fields/services/field_type/array/object/unit_type"]},
"group#0c35017338b5526a84364d8623377fc49bec3200a2ca6851fec11c285720e77e":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0c35017338b5526a84364d8623377fc49bec3200a2ca6851fec11c285720e77e","st":[3,960,3],"unstructured":"yes","targets":["state#/fields/storage/field_type/object/block_devices"]},
"group#c7018881f870ac14aa8e5bb4588559834fb0cfcad085fa63dac77f90990c0c4c":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"infrastructure","ip":[0,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c7018881f870ac14aa8e5bb4588559834fb0cfcad085fa63dac77f90990c0c4c","st":[65,780,3],"unstructured":"yes","targets":["state#/fields/storage/field_type/object/block_devices/field_type/array"]},
"group#1edf1a6a7f841d33e0f4148f1e2225a5447728c0ffb89f9cc21aa75a1ff875c9":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1edf1a6a7f841d33e0f4148f1e2225a5447728c0ffb89f9cc21aa75a1ff875c9","st":[19,450,3],"unstructured":"yes","targets":["state#/fields/storage/field_type/object/block_devices/field_type/array/object/fstype"]},
"group#642e8b6641a5452c1b616b59f85590c0a1c27f09e9180d4d34b081cc40547e85":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"642e8b6641a5452c1b616b59f85590c0a1c27f09e9180d4d34b081cc40547e85","st":[22,970,3],"unstructured":"yes","targets":["state#/fields/storage/field_type/object/block_devices/field_type/array/object/mountpoint"]},
"group#e2d95c74a3abea490e3aeb08c65914fd46b3dd24ca96ca103fec444182c336c0":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[10,1000],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e2d95c74a3abea490e3aeb08c65914fd46b3dd24ca96ca103fec444182c336c0","st":[57,860,3],"unstructured":"yes","targets":["state#/fields/storage/field_type/object/block_devices/field_type/array/object/name"]},
"group#ddd6d66d97cbd0292be16d910e97497287de1bc2047ad0ba221158cfbbd7585f":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"ddd6d66d97cbd0292be16d910e97497287de1bc2047ad0ba221158cfbbd7585f","st":[62,950,3],"unstructured":"unresolved","targets":["state#/fields/storage/field_type/object/block_devices/field_type/array/object/size_bytes"]},
"group#2cfbf288108e44344e861f8e32b91271f547b9da7d72e87fdef708becee87132":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[60,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2cfbf288108e44344e861f8e32b91271f547b9da7d72e87fdef708becee87132","st":[3,980,3],"unstructured":"yes","targets":["state#/fields/storage/field_type/object/mounts"]},
"group#2ff027915894faa6b54b58942700d0ab026180f7f1868afb6eab8a49e7072861":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"infrastructure","ip":[10,1000],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2ff027915894faa6b54b58942700d0ab026180f7f1868afb6eab8a49e7072861","st":[65,680,3],"unstructured":"yes","targets":["state#/fields/storage/field_type/object/mounts/field_type/array"]},
"group#fecca9fc2b59d78954a5d7f9ae93aa2890b49e682bab63e17fd5376dd7c4b4e8":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fecca9fc2b59d78954a5d7f9ae93aa2890b49e682bab63e17fd5376dd7c4b4e8","st":[19,510,3],"unstructured":"yes","targets":["state#/fields/storage/field_type/object/mounts/field_type/array/object/fstype"]},
"group#db407bbda7afaccd2b6bb9c8ed432a180166cfde9dc98217d29514630dd015af":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"db407bbda7afaccd2b6bb9c8ed432a180166cfde9dc98217d29514630dd015af","st":[66,810,3],"unstructured":"yes","targets":["state#/fields/storage/field_type/object/mounts/field_type/array/object/options"]},
"group#c2967c24249ac55bbe8ec102132d4d37564a2c702df881eccab6acec00b1f5d4":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[10,990],"pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c2967c24249ac55bbe8ec102132d4d37564a2c702df881eccab6acec00b1f5d4","st":[22,550,3],"unstructured":"yes","targets":["state#/fields/storage/field_type/object/mounts/field_type/array/object/source"]},
"group#6f5d25b4ee6bf4d5c0081611bf1889cd9c6de8b6771366ac633cbd5a9af28f21":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6f5d25b4ee6bf4d5c0081611bf1889cd9c6de8b6771366ac633cbd5a9af28f21","st":[22,960,3],"unstructured":"yes","targets":["state#/fields/storage/field_type/object/mounts/field_type/array/object/target"]},
"group#4df0120fb7e1846d13bfa5c91d49f5d57d92691ee611470a427f21b2bf85da45":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4df0120fb7e1846d13bfa5c91d49f5d57d92691ee611470a427f21b2bf85da45","st":[76,990,3],"unstructured":"yes","targets":["state#/fields/system/field_type/object/kernel_version"]},
"group#f0a92b9c1039080c6f2cc0762c8036edf78ff479c3341d109c7a12f1d5bbda08":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[210,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"f0a92b9c1039080c6f2cc0762c8036edf78ff479c3341d109c7a12f1d5bbda08","st":[66,550,3],"unstructured":"yes","targets":["state#/fields/system/field_type/object/locale"]},
"group#e223f69efff1bc060b7ee3d22ba28e00d791a69de751d885be3c4a09b7fa5b16":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[10,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"e223f69efff1bc060b7ee3d22ba28e00d791a69de751d885be3c4a09b7fa5b16","st":[76,500,3],"unstructured":"yes","targets":["state#/fields/system/field_type/object/os_release"]},
"group#a08d117a25be5a7aae5510aaae51f8eafd3f8e640378e3415f6cb0c4f36be908":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_85ba6d0013717db2de1977aa_structured-v3_3","chunk_sha256":"c85172ebd4762389882ef7097b8c9d0e6d5bc5cd2a8320ba27c2b51b42570c74","source_sha256":"07e340ad656a0affc89121411be3466bf8949e50fdd03b8f2cca05ef4d89c74e","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/au/au-8.md","version_id":"ver_85ba6d0013717db2de1977aa"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":990,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"a08d117a25be5a7aae5510aaae51f8eafd3f8e640378e3415f6cb0c4f36be908","st":[69,960,1],"unstructured":"yes","targets":["state#/fields/system/field_type/object/timezone"]},
"group#b0089cf7cf616007419fa89681216aabade0d9623798d9109129145dafcb84ce":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b0089cf7cf616007419fa89681216aabade0d9623798d9109129145dafcb84ce","st":[17,920,3],"unstructured":"unresolved","targets":["state#/fields/system/field_type/object/uptime_seconds"]},
"group#2999c9424c914f8597e459339e526169bca472705c1fbe4610cb168574453161":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"identity_access","ip":[10,1000],"pii":[1590,220]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2999c9424c914f8597e459339e526169bca472705c1fbe4610cb168574453161","st":[65,490,3],"unstructured":"yes","targets":["state#/fields/users/field_type/array"]},
"group#09e6076719536b59e0b4e1312f56bcae2099c340a36cd6e7d8cebb094db5fe56":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"identity_access","ip":[0,1000],"pii":[720,480]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"09e6076719536b59e0b4e1312f56bcae2099c340a36cd6e7d8cebb094db5fe56","st":[30,520,3],"unstructured":"unresolved","targets":["state#/fields/users/field_type/array/object/gid"]},
"group#724d4dbc2def154fafba281601d8f66d8fefea1687bef4f3e59182b06b97067e":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_489314cd0f2450476711cec5_structured-v3_23","chunk_sha256":"ddec5a98e472e30e6b93c974b6279a40759e904a466f44e520401ca1ad4e65b7","source_sha256":"f53c67f5f64cc49c9b3512834d2baa2f8da841cf2cc0c361e6d77ecce0f3d077","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_complete_schema.json","version_id":"ver_489314cd0f2450476711cec5"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":940,"context":"identity_access","pii":[820,550]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"relationship","source_fingerprint":"724d4dbc2def154fafba281601d8f66d8fefea1687bef4f3e59182b06b97067e","st":[3,990,3],"unstructured":"yes","targets":["state#/fields/users/field_type/array/object/groups"]},
"group#7a3ef470488f97000a5a4b758bd53248ee676b0e14dfc920cc9fc772ba5be15a":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_221","chunk_sha256":"d45d21a8f1adf908c6145752d1380774c5c6394762b33cd4dd3e2fd61f3c7a99","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":870,"context":"identity_access","pii":[420,560]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"7a3ef470488f97000a5a4b758bd53248ee676b0e14dfc920cc9fc772ba5be15a","st":[66,340,3],"unstructured":"yes","targets":["state#/fields/users/field_type/array/object/groups/field_type/array"]},
"group#a71b0da8070f3578e899b2cf300862d34041682d1b0794df65ca9ba30146a82d":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"identity_access","ip":[10,1000],"pii":[990,630]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"a71b0da8070f3578e899b2cf300862d34041682d1b0794df65ca9ba30146a82d","st":[22,980,3],"unstructured":"yes","targets":["state#/fields/users/field_type/array/object/home"]},
"group#426ffb802e9d2ff0b8f6da1b3ab35f90ae5db255aa28db13ab82d5da92a27bb3":{"direct_pii":"yes","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"identity_access","ip":[0,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"426ffb802e9d2ff0b8f6da1b3ab35f90ae5db255aa28db13ab82d5da92a27bb3","st":[73,780,3],"unstructured":"yes","targets":["state#/fields/users/field_type/array/object/name"]},
"group#be40b354cc65abc5f9df6bb9a1f8fc442aaecb292085cfcc04293f52d4e0426e":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"identity_access","ip":[10,1000],"pii":[820,420]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"be40b354cc65abc5f9df6bb9a1f8fc442aaecb292085cfcc04293f52d4e0426e","st":[22,920,3],"unstructured":"yes","targets":["state#/fields/users/field_type/array/object/shell"]},
"group#5a3815c938c93aafd3a238385e06bde04ff81d1cbada9907b9f24441cb507d40":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"identity_access","ip":[0,1000],"pii":[1240,420]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5a3815c938c93aafd3a238385e06bde04ff81d1cbada9907b9f24441cb507d40","st":[72,960,3],"unstructured":"unresolved","targets":["state#/fields/users/field_type/array/object/uid"]},
"group#bf569a7bee2b089b12ecf251fbe4629e891026d18fadfa83d2f69cc45a83be47":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":240,"context":"code_schema","ip":[30,970],"pii":[860,500]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bf569a7bee2b089b12ecf251fbe4629e891026d18fadfa83d2f69cc45a83be47","st":[65,1000,2],"unstructured":"yes","targets":["method_input:capture_state#/methods/capture_state/args"]},
"group#33685bf20dc2b6da2528e122177c4fd9917236c6d2f44ac27461121d44260324":{"direct_pii":"no","domain":"storage","evidence":[{"chunk_id":"chk_ver_6f6ee26a5c7301d49527398a_structured-v3_1","chunk_sha256":"d028d4d2669587db7b61aff26fa922d29951abd23c548ac381da8b9c5fcc7e32","source_sha256":"2537db692a7d5417a2cdb80a3764947465e14a06b106f9f837e651090f9ed7fa","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/cp/cp-9.md","version_id":"ver_6f6ee26a5c7301d49527398a"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"yes","review_required":true,"routing":{"confidence":630,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"33685bf20dc2b6da2528e122177c4fd9917236c6d2f44ac27461121d44260324","st":[65,1000,2],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns"]},
"group#1f1592c8ef178ec85025a04ddf87b2a563505d894ebc54b5be9a41f1564da171":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"code_schema","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1f1592c8ef178ec85025a04ddf87b2a563505d894ebc54b5be9a41f1564da171","st":[65,700,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/BlockDeviceInfo"]},
"group#eb060e6db189687d065c700160e410b69b047b81844b050d411b16477f8806f7":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"code_schema","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"eb060e6db189687d065c700160e410b69b047b81844b050d411b16477f8806f7","st":[65,840,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/BridgeInfo"]},
"group#f78d2b27eee27b8fbca92ff6646128a127bd61789930d0edd0890674b6244cd4":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_c851124f849a522916a7f201_structured-v2_3439","chunk_sha256":"3e3034859a006f3fb591921e106de5f613307f94214612b83ae0d149d13e20ec","source_sha256":"776a001751702915972260dfd9fdf47681e1aba7d6f40658386c338a4158f909","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_c851124f849a522916a7f201"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"f78d2b27eee27b8fbca92ff6646128a127bd61789930d0edd0890674b6244cd4","st":[24,230,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/BridgeInfo/properties/ports/items"]},
"group#c1519d80a0a0e3c88f7e0db99be7b39aaa34e11af86fb7e589ad923acbde9d50":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"code_schema","ip":[50,960],"pii":[250,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c1519d80a0a0e3c88f7e0db99be7b39aaa34e11af86fb7e589ad923acbde9d50","st":[65,870,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/ContainerInfo"]},
"group#a0efa151025bc578c635685076e7569409db4aea50dcbded5a17e4628779637b":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"yes","review_required":true,"routing":{"confidence":480,"context":"code_schema","ip":[40,970],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a0efa151025bc578c635685076e7569409db4aea50dcbded5a17e4628779637b","st":[65,880,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/ContainerState"]},
"group#3e752b799c9d1ed4e98073a333c8c678c781c18d95d348b7cc9f16285d1ad055":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[40,970],"pii":[200,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3e752b799c9d1ed4e98073a333c8c678c781c18d95d348b7cc9f16285d1ad055","st":[59,1000,2],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/ContainerState/properties/instances/items"]},
"group#e4a695d58ddd7095ecda8d5e67b45813d09ec84f5f9370bbff609ee5c67d34a6":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"code_schema","ip":[20,980],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e4a695d58ddd7095ecda8d5e67b45813d09ec84f5f9370bbff609ee5c67d34a6","st":[65,850,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/InterfaceInfo"]},
"group#5d057a8831e40f097cabb72bf91ea0969368459d897b1da6f608efb6a7c398c4":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5d057a8831e40f097cabb72bf91ea0969368459d897b1da6f608efb6a7c398c4","st":[31,560,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/InterfaceInfo/properties/addresses/items"]},
"group#810a67b82bd621146a92fc011e8fe92dc7fdf660d6d833593d9b2fdd1e0c8aff":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"code_schema","ip":[20,980],"pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"810a67b82bd621146a92fc011e8fe92dc7fdf660d6d833593d9b2fdd1e0c8aff","st":[65,730,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/MountInfo"]},
"group#24e23e626229bec831c369525c943e3422872c33f36508e986394f024ed1ac00":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"yes","review_required":true,"routing":{"confidence":530,"context":"infrastructure","ip":[20,990],"pii":[160,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"24e23e626229bec831c369525c943e3422872c33f36508e986394f024ed1ac00","st":[65,870,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/NetworkState"]},
"group#b5bd8e2072b61606eade1b1bffbaa78f7d5e7eb05ec363b19694314db2750465":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b5bd8e2072b61606eade1b1bffbaa78f7d5e7eb05ec363b19694314db2750465","st":[59,1000,2],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/NetworkState/properties/bridges/items"]},
"group#455f5e5ae4591f27d18f5c5d780e06936ae168cc9095640e906bb9aa1a3f9482":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[10,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"455f5e5ae4591f27d18f5c5d780e06936ae168cc9095640e906bb9aa1a3f9482","st":[31,950,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/NetworkState/properties/dns_servers/items"]},
"group#4dd683555bdfbcd6135e2ecd0db3b1e77abbf1aab1bc76341fae1c090a98b9c0":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[10,990],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4dd683555bdfbcd6135e2ecd0db3b1e77abbf1aab1bc76341fae1c090a98b9c0","st":[59,1000,2],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/NetworkState/properties/interfaces/items"]},
"group#74f96a65538d05f85bba44497ad0456941d822d8c1b971b80c96870e83c49567":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"74f96a65538d05f85bba44497ad0456941d822d8c1b971b80c96870e83c49567","st":[59,1000,2],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/NetworkState/properties/routes/items"]},
"group#f2a172393ed2e429b9f25eefcad174b6192833e0aa495839c72a72b02caa9e69":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"code_schema","ip":[40,960],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f2a172393ed2e429b9f25eefcad174b6192833e0aa495839c72a72b02caa9e69","st":[65,700,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/PackageInfo"]},
"group#1bdad42211e4fd49bd5a5d179c84dc6520c73b57d9d4beec8c1c91760b19ba8d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"infrastructure","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1bdad42211e4fd49bd5a5d179c84dc6520c73b57d9d4beec8c1c91760b19ba8d","st":[65,720,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/RouteInfo"]},
"group#ac297bdbad1b1b62cce6d3ef2385939f79404bd26ccc563fc21c89d0d201263b":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"code_schema","ip":[30,970],"pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ac297bdbad1b1b62cce6d3ef2385939f79404bd26ccc563fc21c89d0d201263b","st":[65,820,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/ServiceState"]},
"group#ae7bab535494983a9fabef0eef98afa8f28cfae71d47bf4b688c4934bcba0124":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"infrastructure","ip":[20,980],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ae7bab535494983a9fabef0eef98afa8f28cfae71d47bf4b688c4934bcba0124","st":[65,910,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/StorageState"]},
"group#8956d8aa6fd1da0b66dd2699a7e95522fecaedc8e9634807d8c80467ecbbbc47":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":780,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8956d8aa6fd1da0b66dd2699a7e95522fecaedc8e9634807d8c80467ecbbbc47","st":[59,1000,2],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/StorageState/properties/block_devices/items"]},
"group#3190cb62fc0aa598886edae82c2c8798462b7fab5579a6269cf1193bde0d8fcf":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3190cb62fc0aa598886edae82c2c8798462b7fab5579a6269cf1193bde0d8fcf","st":[59,1000,2],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/StorageState/properties/mounts/items"]},
"group#dbcbd577921aae37a49dd6914c2369de230ad8c634a81a855d92914a0b008a28":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"code_schema","ip":[40,960],"pii":[210,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"dbcbd577921aae37a49dd6914c2369de230ad8c634a81a855d92914a0b008a28","st":[65,870,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/SystemInfo"]},
"group#713293b436d81658679793aa272a625baf845cff33ca298f37490395a6020fc8":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"code_schema","ip":[10,990],"pii":[1560,170]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"713293b436d81658679793aa272a625baf845cff33ca298f37490395a6020fc8","st":[65,880,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/UserInfo"]},
"group#84ece6f350189aa769518b30dae96a0801a4c0d5adfed4274ebe47dd49cdfb21":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"identity_access","ip":[0,1000],"pii":[330,670]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"84ece6f350189aa769518b30dae96a0801a4c0d5adfed4274ebe47dd49cdfb21","st":[66,320,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/UserInfo/properties/groups/items"]},
"group#2c5b4e7cd3487c1b3f1cd7b314cb76a95e3473ec465bbdc86129c3bc20efcc5a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"infrastructure","ip":[40,960],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2c5b4e7cd3487c1b3f1cd7b314cb76a95e3473ec465bbdc86129c3bc20efcc5a","st":[59,1000,2],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/properties/packages/items"]},
"group#2a31e85fb5a25addffd59d88d94c8a47355ea89f937ea28345e28fd734a3c0a3":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"infrastructure","ip":[60,940],"pii":[190,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2a31e85fb5a25addffd59d88d94c8a47355ea89f937ea28345e28fd734a3c0a3","st":[35,740,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/properties/plugins/additionalProperties"]},
"group#9a94377d630e70737fe110c4e24e5d2091410e4d33c6c8d44ff8226ed90eeb7b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"infrastructure","ip":[30,980],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9a94377d630e70737fe110c4e24e5d2091410e4d33c6c8d44ff8226ed90eeb7b","st":[59,1000,2],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/properties/services/items"]},
"group#e68ae6b6e642dc71f5689fe90defa7b05efb634d5cf2ff006e56aabc8d348ac1":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"identity_access","ip":[10,990],"pii":[1590,290]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e68ae6b6e642dc71f5689fe90defa7b05efb634d5cf2ff006e56aabc8d348ac1","st":[59,1000,2],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/properties/users/items"]},
"group#c08836a983de72ad9afc3fd11c338bc407bdff89be36c544e79c0a9e030aa6fd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"infrastructure","ip":[0,1000],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c08836a983de72ad9afc3fd11c338bc407bdff89be36c544e79c0a9e030aa6fd","st":[65,1000,2],"unstructured":"yes","targets":["method_input:set_hostname#/methods/set_hostname/args"]},
"group#4cd3d56e0eea76160d8a5934810b8157095b4f020221a6b44e1608541add4ab7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[10,990],"pii":[180,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4cd3d56e0eea76160d8a5934810b8157095b4f020221a6b44e1608541add4ab7","st":[28,960,1],"unstructured":"yes","targets":["method_input:set_hostname#/methods/set_hostname/args/properties/hostname"]},
"group#9c19b7e5f5457c0fc011229d0a35965fe8c589e39392808583696a6412ef5a88":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"code_schema","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9c19b7e5f5457c0fc011229d0a35965fe8c589e39392808583696a6412ef5a88","st":[65,1000,2],"unstructured":"no","targets":["method_result:set_hostname#/methods/set_hostname/returns"]},
"group#e313218b13c5e2cea8a4cd8f76c225ec0835baff851836149efe55e203d5386b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"e313218b13c5e2cea8a4cd8f76c225ec0835baff851836149efe55e203d5386b","st":[1,1000,3],"unstructured":"no","targets":["method_result:set_hostname#/methods/set_hostname/returns/properties/success"]}
}"####,
    }
}
// End source-owned Jev field context.
