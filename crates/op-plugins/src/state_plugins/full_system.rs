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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1f65b7d207b98ed533c9026d0d7c81578eed5180058b0c705081f0db6173a876","st":[76,1000,3],"unstructured":"no","semantic_type_hint":"version"} */ /// State schema version
    pub version: u32,

    /* x-3tched-field-context: {"direct_pii":"no","domain":"audit","evidence":[{"chunk_id":"chk_ver_ef5e4305ff3561fbd47075af_structured-v3_0","chunk_sha256":"bcd48b154e3524f712312f9d8b37c620171d6a9aae5fd6e9727edd1a42cc98ca","source_sha256":"ad76d5f8c1e8b82d9ecf14eecb124d6ce671a2df6e3ac7d80dbd3cd7c58cc2e0","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-to-policy/3b29242c6313395278dc521426e5ed301a3a12c8/go/docs/ocm/oscal/component-definition.json","version_id":"ver_ef5e4305ff3561fbd47075af"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"a01f5d517afa5cdb7a34610e58ea74240969650af3a12ed3f1d3e990fa7d284d","st":[68,1000,3],"unstructured":"yes","semantic_type_hint":"timestamp"} */ /// Timestamp of when this state was captured
    pub captured_at: String,

    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_2982","chunk_sha256":"041df0ac1da4df55355e3b4282cd8101c18c8bbbe388c49ed28ddc776d2469a4","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"6bd9c8027e9d4f2d2680699cf91828c1d225135604c745542fb19255b0f3c304","st":[28,960,1],"unstructured":"yes","semantic_type_hint":"hostname"} */ /// Hostname
    pub hostname: String,

    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_6f6ee26a5c7301d49527398a_structured-v3_3","chunk_sha256":"b9206a86ea0edcbfec5c8179079558d49e8927a46cfdb0cc8fa15fec6ccc74d4","source_sha256":"2537db692a7d5417a2cdb80a3764947465e14a06b106f9f837e651090f9ed7fa","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/cp/cp-9.md","version_id":"ver_6f6ee26a5c7301d49527398a"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"617539dfb7f025660cabd549a302a11a0f52f2221e364418c7c38f0c27358461","st":[65,970,3],"unstructured":"yes","semantic_type_hint":"structured_record"} */ /// System information
    pub system: SystemInfo,

    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_c05ccf78b01bfda73c4b7cea_structured-v3_1","chunk_sha256":"126762ba732dceab30255f3ae5e95c33a2c418f63a73f6d561a5f25a9416780b","source_sha256":"a5ab3da3d55d11fb1c0546fd8b9216f4e26ee4bd2dbc7907794874c45c7e496e","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/tests/data/author/governed_folders/good_instance_with_version/network.md","version_id":"ver_c05ccf78b01bfda73c4b7cea"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"yes","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"b759b9752e9b6136f6511f9f65af87c5817c73e74d6ddb7c75b4feaec33259f8","st":[65,950,3],"unstructured":"yes","semantic_type_hint":"structured_record"} */ /// Network configuration
    pub network: NetworkState,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d5b578c56be04cfe7720a59b825c61f7d76ab0d87e170bdca09d183f48ec8beb","st":[3,990,3],"unstructured":"yes","semantic_type_hint":"collection"} */ /// Systemd services
    pub services: Vec<ServiceState>,

    /* x-3tched-field-context: {"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_e823fd303d024a79cf4c1bfb_structured-v3_571","chunk_sha256":"68248fb6eb582b4a12582ab831eb39c92f8be86ffcdd617a3a2dbe9fea968c0d","source_sha256":"fd68bad4c1fee98dd1b2511884b585fb1f14265d4c5693d0492a25dd66e73dde","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-171/rev3/json/NIST_SP800-171_rev3_catalog.json","version_id":"ver_e823fd303d024a79cf4c1bfb"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"277196e50ff870fe7d45273afa31831423b455fdea17d46f1aa78c4ed3a1f7e1","st":[3,990,3],"unstructured":"yes","semantic_type_hint":"collection"} */ /// Installed packages
    pub packages: Vec<PackageInfo>,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"identity_access","ip":[10,990],"pii":[1350,500]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"8d8a1a29230be85cd04f2dbb99a41272fc4d15456ad7a85100cc6056a8c7bcc3","st":[3,970,3],"unstructured":"yes","semantic_type_hint":"collection"} */ /// User accounts
    pub users: Vec<UserInfo>,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[20,980],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fb7cda5e021cf0f65eb6ffa0b8201281a1f4d8fa57617a2c3e961735343ec90b","st":[65,970,3],"unstructured":"yes","semantic_type_hint":"structured_record"} */ /// Storage mounts
    pub storage: StorageState,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[50,950],"pii":[140,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"9a54727eedf0d0feffcafff9174d5abacde3004ce434e90680db023c34992891","st":[65,960,3],"unstructured":"yes","semantic_type_hint":"structured_record"} */ /// Container state (Incus instances)
    pub containers: ContainerState,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"infrastructure","ip":[70,930],"pii":[210,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7259b033a19611102035e4d124dcbe80be985a9b6350750bb91e50f09d52ac69","st":[35,990,3],"unstructured":"yes","semantic_type_hint":"map"} */ /// Plugin-specific state (aggregated from all plugins)
    pub plugins: HashMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SystemInfo {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9bafe0a46042896d8c0b843a7cfc7add18c7a0f35b54253a5f5d01f49a172300","st":[76,990,3],"unstructured":"yes","semantic_type_hint":"version"} */ pub kernel_version: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"203cc272c5a136cef7d653e0a7dce3b657743e448379a8839c104e7214928b8d","st":[76,570,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub os_release: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_feb2bd2c972de4e07900edcf_structured-v3_422","chunk_sha256":"e721e39649fa59b49d0a389331a3f34c7bbd5db4f66a5b1ed5f9fac0b42deb83","source_sha256":"21b6f3b118b6e5b305aaed3a0e4b70fa5d1d9aa388a0b92e7d6ddfed69e93ac3","source_uri":"https://raw.githubusercontent.com/oscal-compass/agentic-agile-authoring/bc0883cafab6067c25e05b65570c367a464c0e08/demos/pdf-to-catalog/comparison/nist-sp-800-171-rev3-catalog-official.json","version_id":"ver_feb2bd2c972de4e07900edcf"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"09dfd1a976d3ada0715bd3145c6b642bc47dc7c95e0ff66917e0b48a3b32951a","st":[69,960,1],"unstructured":"yes","semantic_type_hint":"timezone"} */ pub timezone: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[240,780]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"774d4d1f0786874c7c2396abd2ebbeb14cd972ce9b515179b1cc9e499972b7e6","st":[66,690,3],"unstructured":"yes","semantic_type_hint":"text"} */ pub locale: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6b9ca76f4e156fbe9ddb11242be0a37701469b770f2639d2b3c41bd550480712","st":[17,970,3],"unstructured":"no","semantic_type_hint":"duration"} */ pub uptime_seconds: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct NetworkState {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[180,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a6a730fd837d4fa7434c09145e7350656101b6f309aa85c192cabaa9e245692b","st":[3,950,3],"unstructured":"yes","semantic_type_hint":"collection"} */ pub interfaces: Vec<InterfaceInfo>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[20,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"598fbdc7dbe89cef05fb96cbb82b91d0ce9d33bb0fd193331ec648185048ebf9","st":[3,930,3],"unstructured":"yes","semantic_type_hint":"collection"} */ pub routes: Vec<RouteInfo>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4380a847ef61118b8896de8b49a8fadc32d79eb9bf6e6c048c525269400835da","st":[3,850,3],"unstructured":"yes","semantic_type_hint":"collection"} */ pub dns_servers: Vec<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cc9541740b33a34fa4738b4f93d1d673457dff4781bcd79b76fa66f68170fdca","st":[3,930,3],"unstructured":"yes","semantic_type_hint":"collection"} */ pub bridges: Vec<BridgeInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct InterfaceInfo {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"594b35fe9b7144a5fc83cd1570d8b8185e42477888efee4fbb8174445c516200","st":[57,910,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[260,750]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"357b0814d0d09d08a638ca2b5350401fd760673cb49151eedd196d0060adde59","st":[34,1000,3],"unstructured":"yes","semantic_type_hint":"mac_address"} */ pub mac: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,1000],"pii":[250,750]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"11eac8498d5a5d7109dd60e9947c674f94c71aec5cb583429fa400113b05216c","st":[3,880,3],"unstructured":"yes","semantic_type_hint":"collection"} */ pub addresses: Vec<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"ff18035ee1c76433bde239f42affe38faf57603169af01d2a9027756baed0fe4","st":[64,980,3],"unstructured":"yes","semantic_type_hint":"status"} */ pub state: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bda12917b87cc712d0db62e844d3ff8f88a07fef1c28c2013d0b56588719bf03","st":[62,530,3],"unstructured":"no","semantic_type_hint":"unknown"} */ pub mtu: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct RouteInfo {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"da34c3dbbbcfbb7e801e8cc986bb1f97314c34ca12ab98c47761352aac844c01","st":[39,880,3],"unstructured":"yes","semantic_type_hint":"network_prefix"} */ pub destination: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,1000],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b12b90a8a22fbfde9cc438c348e3df2966b3a08bcc2857b9845e2ab279fc0395","st":[31,910,3],"unstructured":"yes","semantic_type_hint":"ip_address"} */ pub gateway: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2c263024880c8b2b39b8cd03d0160478b2953630f70916c987d86c4f38d950cc","st":[57,920,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub interface: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"027be6e8705e46de0a184cc4a575e17556661eefdda29e369a78c6564deae134","st":[30,960,3],"unstructured":"no","semantic_type_hint":"integer"} */ pub metric: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct BridgeInfo {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"7158fcb82f138b549cd0753946af9b12f94c1807f4fc4c6bce7bcc0f36ea6948","st":[57,920,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_181a908a11f5e03c7d8377c4_structured-v2_756","chunk_sha256":"e7870088c6156e509a7a7deb037db712221670b44d1c80cf85c24f9e93209537","source_sha256":"c28e597a497cabf1f8715e91e3d33d1aefbca92d4598ec83b8e40e383cd518e2","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_LOW-baseline-resolved-profile_catalog.json","version_id":"ver_181a908a11f5e03c7d8377c4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"96a04ff06f886dc1d1c74eff2e29921c1662cc7ee59e4e6f4d0e650df55b0a77","st":[3,900,3],"unstructured":"yes","semantic_type_hint":"collection"} */ pub ports: Vec<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"81bc2ae8301718cce18a6f2b6640bfecab1301e7e5d22fb58560f0cca37f72dc","st":[19,670,3],"unstructured":"yes","semantic_type_hint":"enum_discriminator"} */ pub bridge_type: String, // "linux" or "ovs"
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ServiceState {
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_489314cd0f2450476711cec5_structured-v3_22","chunk_sha256":"9ad2f1d5d9654ec8dbe53be5694e0e20c13f49404d1701e8ad1511614c3eb92a","source_sha256":"f53c67f5f64cc49c9b3512834d2baa2f8da841cf2cc0c361e6d77ecce0f3d077","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_complete_schema.json","version_id":"ver_489314cd0f2450476711cec5"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":710,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"d27d0b05fca818e8946bbe48cc5b89fbea5f0f5d9170501bd479cb9d4b91d34a","st":[57,930,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":780,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"1cf037b0137f143c37c67da25fda0dff42aa10cfab3c0c497fbe562e49505331","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ pub enabled: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"e7ba0227917da317690dff6e6a800fbca062e6ffab7eb6569521ebde9d9def39","st":[1,910,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ pub running: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dc8ab3107ce99e32f8e7108ff3c91b50594075e5ad110848d2ad5457b9ece8f5","st":[19,680,3],"unstructured":"yes","semantic_type_hint":"enum_discriminator"} */ pub unit_type: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct PackageInfo {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"infrastructure","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0e6f9e4b0fa791215b4d715c97824b8053f922ad01f68102c2945f7f01902984","st":[57,600,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5cc0aa1b2ecc8b5863f1c836b4590848292ff6f63e5b180e28b8b2a690744b68","st":[76,960,1],"unstructured":"yes","semantic_type_hint":"version"} */ pub version: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2eefeb358f06fd7c3699b0231298f78850209b388d38cb0678e7e774ecb47b5d","st":[66,530,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub arch: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct UserInfo {
    /* x-3tched-field-context: {"direct_pii":"yes","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"identity_access","ip":[0,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"349b20574e969a93c125ec81d1bab6ac6507d5963f46067844ff679f75f102da","st":[73,920,3],"unstructured":"yes","semantic_type_hint":"username"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"yes","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"identity_access","ip":[0,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"76b80e091682adc5d54b50383be778db2da1300f8594437e5dc59613c820f7a7","st":[72,980,3],"unstructured":"unresolved","semantic_type_hint":"user_identifier"} */ pub uid: u32,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"identity_access","ip":[0,1000],"pii":[670,320]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c4c181530b0c68e62e943d5270bce609e392e438b4ab1708a99ee64e03faa348","st":[30,400,3],"unstructured":"unresolved","semantic_type_hint":"unknown"} */ pub gid: u32,
    /* x-3tched-field-context: {"direct_pii":"yes","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"identity_access","ip":[0,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"42710303a39265bddb951e0e8870f7f6df597612bcae951470e84f031ee410ec","st":[22,960,3],"unstructured":"yes","semantic_type_hint":"file_path"} */ pub home: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"identity_access","ip":[10,990],"pii":[930,430]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"532de7607c0f4335433a3830157a48e36652ad857da10737f40d53ee638b47e7","st":[22,890,3],"unstructured":"yes","semantic_type_hint":"file_path"} */ pub shell: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"identity_access","ip":[0,1000],"pii":[850,500]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"86004f6f69167080e6742adcd52e456f1a364278af32ab9a8d33938d748f252a","st":[3,980,3],"unstructured":"yes","semantic_type_hint":"collection"} */ pub groups: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct StorageState {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,1000],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"ae5ffc665eed6d151569cb435f21253263bfe77c1f7dde63af565f755b07f466","st":[3,960,3],"unstructured":"yes","semantic_type_hint":"collection"} */ pub mounts: Vec<MountInfo>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"2b63923a3521ba9bae0ef4e74e44ddc760d3edceb791a72a9823ffbeeed4adf0","st":[3,970,3],"unstructured":"yes","semantic_type_hint":"collection"} */ pub block_devices: Vec<BlockDeviceInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct MountInfo {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[10,990],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cd223c3eeffc6841cce7d2292f399b0e5dd42c63bcba838494c1f85ff8ed6f41","st":[22,330,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub source: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fa1acd3bd6b1affeefe10dca2cc242db30590b2d26782bf09aac5b42aa9953a0","st":[22,960,3],"unstructured":"yes","semantic_type_hint":"file_path"} */ pub target: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"e63839d4a695b446c9fe30759449d59f7bd8baae6687845a4c255c885c819c58","st":[66,400,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub fstype: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"275f8223098e9d1e602b56c5cc9152d3a5cb269a1bfba8ea6e79aace5c14897e","st":[66,890,3],"unstructured":"yes","semantic_type_hint":"text"} */ pub options: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct BlockDeviceInfo {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7a5b8ece29b0ef93239be812204f1166275fd329f00726f435c38a74a1ee525f","st":[57,900,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"6a61f0649d709347ca3efc8d0b2b44a4d144211c1386de5899ef19ac30013e6f","st":[62,970,3],"unstructured":"no","semantic_type_hint":"size"} */ pub size_bytes: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7797cb91c090b1242a3c137670e851f447fe30d259d3fe5e670189a450490013","st":[66,480,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub fstype: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"02d1a3b35c72dec1050ea7391b421fb4f22094342a81666064f3dc1875582918","st":[22,990,3],"unstructured":"yes","semantic_type_hint":"file_path"} */ pub mountpoint: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ContainerState {
    /* x-3tched-field-context: {"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_fe7910351279eba25ff49be3_structured-v2_908","chunk_sha256":"09a4ce59083a635fb5b6bfd99f13cc24f89d7130d3345b525388cc6aeb71d4b6","source_sha256":"1399db7af250941149d22c3d7070d7e5cc0d52c49a6d71ca17e2ea2f8539b3c3","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_LOW-baseline-resolved-profile_catalog.json","version_id":"ver_fe7910351279eba25ff49be3"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"8c17ef099c7b85b590fcb1aa741bdcd38141f58c7c9cfd08bf7465a8b24b122b","st":[3,970,3],"unstructured":"yes","semantic_type_hint":"collection"} */ /// Incus instances, read from the incus plugin's present state.
    pub instances: Vec<ContainerInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ContainerInfo {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[40,960],"pii":[270,740]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"3e8bf989121a1f81cc29e64fcece550080bf4b92388ae405245d8f345e328a11","st":[57,910,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"75ff4ea35c2022de8f31b1e48a626384ea4a399e44a431627c3348c71aecdd97","st":[64,960,1],"unstructured":"unresolved","semantic_type_hint":"status"} */ /// "Running", "Stopped", "Frozen" -- as Incus reports it.
    pub status: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[30,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d8972c96067296a60fd650de3e60a6ccb076667503269e6c0cbf8bdba70611c8","st":[19,1000,3],"unstructured":"yes","semantic_type_hint":"enum_discriminator"} */ /// "container" or "virtual-machine".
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
"group#1f65b7d207b98ed533c9026d0d7c81578eed5180058b0c705081f0db6173a876":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1f65b7d207b98ed533c9026d0d7c81578eed5180058b0c705081f0db6173a876","st":[76,1000,3],"unstructured":"no","targets":["method_result:capture_state#/methods/capture_state/returns/properties/version","state#/fields/version"]},
"group#a01f5d517afa5cdb7a34610e58ea74240969650af3a12ed3f1d3e990fa7d284d":{"direct_pii":"no","domain":"audit","evidence":[{"chunk_id":"chk_ver_ef5e4305ff3561fbd47075af_structured-v3_0","chunk_sha256":"bcd48b154e3524f712312f9d8b37c620171d6a9aae5fd6e9727edd1a42cc98ca","source_sha256":"ad76d5f8c1e8b82d9ecf14eecb124d6ce671a2df6e3ac7d80dbd3cd7c58cc2e0","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-to-policy/3b29242c6313395278dc521426e5ed301a3a12c8/go/docs/ocm/oscal/component-definition.json","version_id":"ver_ef5e4305ff3561fbd47075af"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"a01f5d517afa5cdb7a34610e58ea74240969650af3a12ed3f1d3e990fa7d284d","st":[68,1000,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/properties/captured_at","state#/fields/captured_at"]},
"group#6bd9c8027e9d4f2d2680699cf91828c1d225135604c745542fb19255b0f3c304":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_2982","chunk_sha256":"041df0ac1da4df55355e3b4282cd8101c18c8bbbe388c49ed28ddc776d2469a4","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"6bd9c8027e9d4f2d2680699cf91828c1d225135604c745542fb19255b0f3c304","st":[28,960,1],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/properties/hostname","state#/fields/hostname"]},
"group#617539dfb7f025660cabd549a302a11a0f52f2221e364418c7c38f0c27358461":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_6f6ee26a5c7301d49527398a_structured-v3_3","chunk_sha256":"b9206a86ea0edcbfec5c8179079558d49e8927a46cfdb0cc8fa15fec6ccc74d4","source_sha256":"2537db692a7d5417a2cdb80a3764947465e14a06b106f9f837e651090f9ed7fa","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/cp/cp-9.md","version_id":"ver_6f6ee26a5c7301d49527398a"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"617539dfb7f025660cabd549a302a11a0f52f2221e364418c7c38f0c27358461","st":[65,970,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/properties/system","state#/fields/system"]},
"group#b759b9752e9b6136f6511f9f65af87c5817c73e74d6ddb7c75b4feaec33259f8":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_c05ccf78b01bfda73c4b7cea_structured-v3_1","chunk_sha256":"126762ba732dceab30255f3ae5e95c33a2c418f63a73f6d561a5f25a9416780b","source_sha256":"a5ab3da3d55d11fb1c0546fd8b9216f4e26ee4bd2dbc7907794874c45c7e496e","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/tests/data/author/governed_folders/good_instance_with_version/network.md","version_id":"ver_c05ccf78b01bfda73c4b7cea"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"yes","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"b759b9752e9b6136f6511f9f65af87c5817c73e74d6ddb7c75b4feaec33259f8","st":[65,950,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/properties/network","state#/fields/network"]},
"group#d5b578c56be04cfe7720a59b825c61f7d76ab0d87e170bdca09d183f48ec8beb":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d5b578c56be04cfe7720a59b825c61f7d76ab0d87e170bdca09d183f48ec8beb","st":[3,990,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/properties/services","state#/fields/services"]},
"group#277196e50ff870fe7d45273afa31831423b455fdea17d46f1aa78c4ed3a1f7e1":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_e823fd303d024a79cf4c1bfb_structured-v3_571","chunk_sha256":"68248fb6eb582b4a12582ab831eb39c92f8be86ffcdd617a3a2dbe9fea968c0d","source_sha256":"fd68bad4c1fee98dd1b2511884b585fb1f14265d4c5693d0492a25dd66e73dde","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-171/rev3/json/NIST_SP800-171_rev3_catalog.json","version_id":"ver_e823fd303d024a79cf4c1bfb"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"277196e50ff870fe7d45273afa31831423b455fdea17d46f1aa78c4ed3a1f7e1","st":[3,990,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/properties/packages","state#/fields/packages"]},
"group#8d8a1a29230be85cd04f2dbb99a41272fc4d15456ad7a85100cc6056a8c7bcc3":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"identity_access","ip":[10,990],"pii":[1350,500]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"8d8a1a29230be85cd04f2dbb99a41272fc4d15456ad7a85100cc6056a8c7bcc3","st":[3,970,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/properties/users","state#/fields/users"]},
"group#fb7cda5e021cf0f65eb6ffa0b8201281a1f4d8fa57617a2c3e961735343ec90b":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[20,980],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fb7cda5e021cf0f65eb6ffa0b8201281a1f4d8fa57617a2c3e961735343ec90b","st":[65,970,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/properties/storage","state#/fields/storage"]},
"group#9a54727eedf0d0feffcafff9174d5abacde3004ce434e90680db023c34992891":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[50,950],"pii":[140,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"9a54727eedf0d0feffcafff9174d5abacde3004ce434e90680db023c34992891","st":[65,960,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/properties/containers","state#/fields/containers"]},
"group#7259b033a19611102035e4d124dcbe80be985a9b6350750bb91e50f09d52ac69":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"infrastructure","ip":[70,930],"pii":[210,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7259b033a19611102035e4d124dcbe80be985a9b6350750bb91e50f09d52ac69","st":[35,990,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/properties/plugins","state#/fields/plugins"]},
"group#9bafe0a46042896d8c0b843a7cfc7add18c7a0f35b54253a5f5d01f49a172300":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9bafe0a46042896d8c0b843a7cfc7add18c7a0f35b54253a5f5d01f49a172300","st":[76,990,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/SystemInfo/properties/kernel_version"]},
"group#203cc272c5a136cef7d653e0a7dce3b657743e448379a8839c104e7214928b8d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"203cc272c5a136cef7d653e0a7dce3b657743e448379a8839c104e7214928b8d","st":[76,570,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/SystemInfo/properties/os_release"]},
"group#09dfd1a976d3ada0715bd3145c6b642bc47dc7c95e0ff66917e0b48a3b32951a":{"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_feb2bd2c972de4e07900edcf_structured-v3_422","chunk_sha256":"e721e39649fa59b49d0a389331a3f34c7bbd5db4f66a5b1ed5f9fac0b42deb83","source_sha256":"21b6f3b118b6e5b305aaed3a0e4b70fa5d1d9aa388a0b92e7d6ddfed69e93ac3","source_uri":"https://raw.githubusercontent.com/oscal-compass/agentic-agile-authoring/bc0883cafab6067c25e05b65570c367a464c0e08/demos/pdf-to-catalog/comparison/nist-sp-800-171-rev3-catalog-official.json","version_id":"ver_feb2bd2c972de4e07900edcf"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"09dfd1a976d3ada0715bd3145c6b642bc47dc7c95e0ff66917e0b48a3b32951a","st":[69,960,1],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/SystemInfo/properties/timezone"]},
"group#774d4d1f0786874c7c2396abd2ebbeb14cd972ce9b515179b1cc9e499972b7e6":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[240,780]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"774d4d1f0786874c7c2396abd2ebbeb14cd972ce9b515179b1cc9e499972b7e6","st":[66,690,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/SystemInfo/properties/locale"]},
"group#6b9ca76f4e156fbe9ddb11242be0a37701469b770f2639d2b3c41bd550480712":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6b9ca76f4e156fbe9ddb11242be0a37701469b770f2639d2b3c41bd550480712","st":[17,970,3],"unstructured":"no","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/SystemInfo/properties/uptime_seconds"]},
"group#a6a730fd837d4fa7434c09145e7350656101b6f309aa85c192cabaa9e245692b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[180,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a6a730fd837d4fa7434c09145e7350656101b6f309aa85c192cabaa9e245692b","st":[3,950,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/NetworkState/properties/interfaces"]},
"group#598fbdc7dbe89cef05fb96cbb82b91d0ce9d33bb0fd193331ec648185048ebf9":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[20,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"598fbdc7dbe89cef05fb96cbb82b91d0ce9d33bb0fd193331ec648185048ebf9","st":[3,930,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/NetworkState/properties/routes"]},
"group#4380a847ef61118b8896de8b49a8fadc32d79eb9bf6e6c048c525269400835da":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4380a847ef61118b8896de8b49a8fadc32d79eb9bf6e6c048c525269400835da","st":[3,850,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/NetworkState/properties/dns_servers"]},
"group#cc9541740b33a34fa4738b4f93d1d673457dff4781bcd79b76fa66f68170fdca":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cc9541740b33a34fa4738b4f93d1d673457dff4781bcd79b76fa66f68170fdca","st":[3,930,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/NetworkState/properties/bridges"]},
"group#594b35fe9b7144a5fc83cd1570d8b8185e42477888efee4fbb8174445c516200":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"594b35fe9b7144a5fc83cd1570d8b8185e42477888efee4fbb8174445c516200","st":[57,910,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/InterfaceInfo/properties/name"]},
"group#357b0814d0d09d08a638ca2b5350401fd760673cb49151eedd196d0060adde59":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[260,750]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"357b0814d0d09d08a638ca2b5350401fd760673cb49151eedd196d0060adde59","st":[34,1000,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/InterfaceInfo/properties/mac"]},
"group#11eac8498d5a5d7109dd60e9947c674f94c71aec5cb583429fa400113b05216c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,1000],"pii":[250,750]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"11eac8498d5a5d7109dd60e9947c674f94c71aec5cb583429fa400113b05216c","st":[3,880,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/InterfaceInfo/properties/addresses"]},
"group#ff18035ee1c76433bde239f42affe38faf57603169af01d2a9027756baed0fe4":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"ff18035ee1c76433bde239f42affe38faf57603169af01d2a9027756baed0fe4","st":[64,980,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/InterfaceInfo/properties/state"]},
"group#bda12917b87cc712d0db62e844d3ff8f88a07fef1c28c2013d0b56588719bf03":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bda12917b87cc712d0db62e844d3ff8f88a07fef1c28c2013d0b56588719bf03","st":[62,530,3],"unstructured":"no","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/InterfaceInfo/properties/mtu"]},
"group#da34c3dbbbcfbb7e801e8cc986bb1f97314c34ca12ab98c47761352aac844c01":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"da34c3dbbbcfbb7e801e8cc986bb1f97314c34ca12ab98c47761352aac844c01","st":[39,880,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/RouteInfo/properties/destination"]},
"group#b12b90a8a22fbfde9cc438c348e3df2966b3a08bcc2857b9845e2ab279fc0395":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,1000],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b12b90a8a22fbfde9cc438c348e3df2966b3a08bcc2857b9845e2ab279fc0395","st":[31,910,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/RouteInfo/properties/gateway"]},
"group#2c263024880c8b2b39b8cd03d0160478b2953630f70916c987d86c4f38d950cc":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2c263024880c8b2b39b8cd03d0160478b2953630f70916c987d86c4f38d950cc","st":[57,920,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/RouteInfo/properties/interface"]},
"group#027be6e8705e46de0a184cc4a575e17556661eefdda29e369a78c6564deae134":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"027be6e8705e46de0a184cc4a575e17556661eefdda29e369a78c6564deae134","st":[30,960,3],"unstructured":"no","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/RouteInfo/properties/metric"]},
"group#7158fcb82f138b549cd0753946af9b12f94c1807f4fc4c6bce7bcc0f36ea6948":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"7158fcb82f138b549cd0753946af9b12f94c1807f4fc4c6bce7bcc0f36ea6948","st":[57,920,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/BridgeInfo/properties/name"]},
"group#96a04ff06f886dc1d1c74eff2e29921c1662cc7ee59e4e6f4d0e650df55b0a77":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_181a908a11f5e03c7d8377c4_structured-v2_756","chunk_sha256":"e7870088c6156e509a7a7deb037db712221670b44d1c80cf85c24f9e93209537","source_sha256":"c28e597a497cabf1f8715e91e3d33d1aefbca92d4598ec83b8e40e383cd518e2","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_LOW-baseline-resolved-profile_catalog.json","version_id":"ver_181a908a11f5e03c7d8377c4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"96a04ff06f886dc1d1c74eff2e29921c1662cc7ee59e4e6f4d0e650df55b0a77","st":[3,900,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/BridgeInfo/properties/ports"]},
"group#81bc2ae8301718cce18a6f2b6640bfecab1301e7e5d22fb58560f0cca37f72dc":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"81bc2ae8301718cce18a6f2b6640bfecab1301e7e5d22fb58560f0cca37f72dc","st":[19,670,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/BridgeInfo/properties/bridge_type"]},
"group#d27d0b05fca818e8946bbe48cc5b89fbea5f0f5d9170501bd479cb9d4b91d34a":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_489314cd0f2450476711cec5_structured-v3_22","chunk_sha256":"9ad2f1d5d9654ec8dbe53be5694e0e20c13f49404d1701e8ad1511614c3eb92a","source_sha256":"f53c67f5f64cc49c9b3512834d2baa2f8da841cf2cc0c361e6d77ecce0f3d077","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_complete_schema.json","version_id":"ver_489314cd0f2450476711cec5"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":710,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"d27d0b05fca818e8946bbe48cc5b89fbea5f0f5d9170501bd479cb9d4b91d34a","st":[57,930,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/ServiceState/properties/name"]},
"group#1cf037b0137f143c37c67da25fda0dff42aa10cfab3c0c497fbe562e49505331":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":780,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"1cf037b0137f143c37c67da25fda0dff42aa10cfab3c0c497fbe562e49505331","st":[1,1000,3],"unstructured":"no","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/ServiceState/properties/enabled"]},
"group#e7ba0227917da317690dff6e6a800fbca062e6ffab7eb6569521ebde9d9def39":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"e7ba0227917da317690dff6e6a800fbca062e6ffab7eb6569521ebde9d9def39","st":[1,910,3],"unstructured":"no","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/ServiceState/properties/running"]},
"group#dc8ab3107ce99e32f8e7108ff3c91b50594075e5ad110848d2ad5457b9ece8f5":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dc8ab3107ce99e32f8e7108ff3c91b50594075e5ad110848d2ad5457b9ece8f5","st":[19,680,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/ServiceState/properties/unit_type"]},
"group#0e6f9e4b0fa791215b4d715c97824b8053f922ad01f68102c2945f7f01902984":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"infrastructure","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0e6f9e4b0fa791215b4d715c97824b8053f922ad01f68102c2945f7f01902984","st":[57,600,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/PackageInfo/properties/name"]},
"group#5cc0aa1b2ecc8b5863f1c836b4590848292ff6f63e5b180e28b8b2a690744b68":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5cc0aa1b2ecc8b5863f1c836b4590848292ff6f63e5b180e28b8b2a690744b68","st":[76,960,1],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/PackageInfo/properties/version"]},
"group#2eefeb358f06fd7c3699b0231298f78850209b388d38cb0678e7e774ecb47b5d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2eefeb358f06fd7c3699b0231298f78850209b388d38cb0678e7e774ecb47b5d","st":[66,530,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/PackageInfo/properties/arch"]},
"group#349b20574e969a93c125ec81d1bab6ac6507d5963f46067844ff679f75f102da":{"direct_pii":"yes","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"identity_access","ip":[0,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"349b20574e969a93c125ec81d1bab6ac6507d5963f46067844ff679f75f102da","st":[73,920,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/UserInfo/properties/name"]},
"group#76b80e091682adc5d54b50383be778db2da1300f8594437e5dc59613c820f7a7":{"direct_pii":"yes","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"identity_access","ip":[0,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"76b80e091682adc5d54b50383be778db2da1300f8594437e5dc59613c820f7a7","st":[72,980,3],"unstructured":"unresolved","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/UserInfo/properties/uid"]},
"group#c4c181530b0c68e62e943d5270bce609e392e438b4ab1708a99ee64e03faa348":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"identity_access","ip":[0,1000],"pii":[670,320]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c4c181530b0c68e62e943d5270bce609e392e438b4ab1708a99ee64e03faa348","st":[30,400,3],"unstructured":"unresolved","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/UserInfo/properties/gid"]},
"group#42710303a39265bddb951e0e8870f7f6df597612bcae951470e84f031ee410ec":{"direct_pii":"yes","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"identity_access","ip":[0,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"42710303a39265bddb951e0e8870f7f6df597612bcae951470e84f031ee410ec","st":[22,960,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/UserInfo/properties/home"]},
"group#532de7607c0f4335433a3830157a48e36652ad857da10737f40d53ee638b47e7":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"identity_access","ip":[10,990],"pii":[930,430]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"532de7607c0f4335433a3830157a48e36652ad857da10737f40d53ee638b47e7","st":[22,890,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/UserInfo/properties/shell"]},
"group#86004f6f69167080e6742adcd52e456f1a364278af32ab9a8d33938d748f252a":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"identity_access","ip":[0,1000],"pii":[850,500]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"86004f6f69167080e6742adcd52e456f1a364278af32ab9a8d33938d748f252a","st":[3,980,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/UserInfo/properties/groups"]},
"group#ae5ffc665eed6d151569cb435f21253263bfe77c1f7dde63af565f755b07f466":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,1000],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"ae5ffc665eed6d151569cb435f21253263bfe77c1f7dde63af565f755b07f466","st":[3,960,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/StorageState/properties/mounts"]},
"group#2b63923a3521ba9bae0ef4e74e44ddc760d3edceb791a72a9823ffbeeed4adf0":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"2b63923a3521ba9bae0ef4e74e44ddc760d3edceb791a72a9823ffbeeed4adf0","st":[3,970,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/StorageState/properties/block_devices"]},
"group#cd223c3eeffc6841cce7d2292f399b0e5dd42c63bcba838494c1f85ff8ed6f41":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[10,990],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cd223c3eeffc6841cce7d2292f399b0e5dd42c63bcba838494c1f85ff8ed6f41","st":[22,330,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/MountInfo/properties/source"]},
"group#fa1acd3bd6b1affeefe10dca2cc242db30590b2d26782bf09aac5b42aa9953a0":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fa1acd3bd6b1affeefe10dca2cc242db30590b2d26782bf09aac5b42aa9953a0","st":[22,960,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/MountInfo/properties/target"]},
"group#e63839d4a695b446c9fe30759449d59f7bd8baae6687845a4c255c885c819c58":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"e63839d4a695b446c9fe30759449d59f7bd8baae6687845a4c255c885c819c58","st":[66,400,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/MountInfo/properties/fstype"]},
"group#275f8223098e9d1e602b56c5cc9152d3a5cb269a1bfba8ea6e79aace5c14897e":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"275f8223098e9d1e602b56c5cc9152d3a5cb269a1bfba8ea6e79aace5c14897e","st":[66,890,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/MountInfo/properties/options"]},
"group#7a5b8ece29b0ef93239be812204f1166275fd329f00726f435c38a74a1ee525f":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7a5b8ece29b0ef93239be812204f1166275fd329f00726f435c38a74a1ee525f","st":[57,900,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/BlockDeviceInfo/properties/name"]},
"group#6a61f0649d709347ca3efc8d0b2b44a4d144211c1386de5899ef19ac30013e6f":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"6a61f0649d709347ca3efc8d0b2b44a4d144211c1386de5899ef19ac30013e6f","st":[62,970,3],"unstructured":"no","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/BlockDeviceInfo/properties/size_bytes"]},
"group#7797cb91c090b1242a3c137670e851f447fe30d259d3fe5e670189a450490013":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7797cb91c090b1242a3c137670e851f447fe30d259d3fe5e670189a450490013","st":[66,480,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/BlockDeviceInfo/properties/fstype"]},
"group#02d1a3b35c72dec1050ea7391b421fb4f22094342a81666064f3dc1875582918":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"02d1a3b35c72dec1050ea7391b421fb4f22094342a81666064f3dc1875582918","st":[22,990,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/BlockDeviceInfo/properties/mountpoint"]},
"group#8c17ef099c7b85b590fcb1aa741bdcd38141f58c7c9cfd08bf7465a8b24b122b":{"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_fe7910351279eba25ff49be3_structured-v2_908","chunk_sha256":"09a4ce59083a635fb5b6bfd99f13cc24f89d7130d3345b525388cc6aeb71d4b6","source_sha256":"1399db7af250941149d22c3d7070d7e5cc0d52c49a6d71ca17e2ea2f8539b3c3","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_LOW-baseline-resolved-profile_catalog.json","version_id":"ver_fe7910351279eba25ff49be3"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"8c17ef099c7b85b590fcb1aa741bdcd38141f58c7c9cfd08bf7465a8b24b122b","st":[3,970,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/ContainerState/properties/instances","state#/fields/containers/field_type/object/instances"]},
"group#3e8bf989121a1f81cc29e64fcece550080bf4b92388ae405245d8f345e328a11":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[40,960],"pii":[270,740]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"3e8bf989121a1f81cc29e64fcece550080bf4b92388ae405245d8f345e328a11","st":[57,910,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/ContainerInfo/properties/name"]},
"group#75ff4ea35c2022de8f31b1e48a626384ea4a399e44a431627c3348c71aecdd97":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"75ff4ea35c2022de8f31b1e48a626384ea4a399e44a431627c3348c71aecdd97","st":[64,960,1],"unstructured":"unresolved","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/ContainerInfo/properties/status","state#/fields/containers/field_type/object/instances/field_type/array/object/status"]},
"group#d8972c96067296a60fd650de3e60a6ccb076667503269e6c0cbf8bdba70611c8":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[30,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d8972c96067296a60fd650de3e60a6ccb076667503269e6c0cbf8bdba70611c8","st":[19,1000,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/ContainerInfo/properties/type","state#/fields/containers/field_type/object/instances/field_type/array/object/type"]},
"group#c23063253b63f192e4be1c0b59f37d97aa903cd13d08d1331031fd6176314ca1":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[50,960],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c23063253b63f192e4be1c0b59f37d97aa903cd13d08d1331031fd6176314ca1","st":[65,700,3],"unstructured":"yes","targets":["state#/fields/containers/field_type/object/instances/field_type/array"]},
"group#a84b38845b4670f890b5c7015f2912f5bb296493da0fe60c3368ddb00b5c9510":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[40,960],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"a84b38845b4670f890b5c7015f2912f5bb296493da0fe60c3368ddb00b5c9510","st":[57,780,3],"unstructured":"yes","targets":["state#/fields/containers/field_type/object/instances/field_type/array/object/name"]},
"group#3c82370430607fc312a28b97f512fa0e184d091e0b84724ef81916da4f0b9621":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[20,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3c82370430607fc312a28b97f512fa0e184d091e0b84724ef81916da4f0b9621","st":[3,980,3],"unstructured":"yes","targets":["state#/fields/network/field_type/object/bridges"]},
"group#69c142816212d93f5033bcaa8efdbb31d4a5807862860f8c2323a185faf3bb92":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[30,980],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"69c142816212d93f5033bcaa8efdbb31d4a5807862860f8c2323a185faf3bb92","st":[65,770,3],"unstructured":"yes","targets":["state#/fields/network/field_type/object/bridges/field_type/array"]},
"group#e575869a5dbb3aecc9b2221469f67deaaed71c1a4635e91b030fea211645da41":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[10,990],"pii":[30,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e575869a5dbb3aecc9b2221469f67deaaed71c1a4635e91b030fea211645da41","st":[19,830,3],"unstructured":"yes","targets":["state#/fields/network/field_type/object/bridges/field_type/array/object/bridge_type"]},
"group#b2e7d226efca319d939cb0084e52914ad3d55a2cbe4bdf5f85fb290654dcfd4a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[20,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b2e7d226efca319d939cb0084e52914ad3d55a2cbe4bdf5f85fb290654dcfd4a","st":[57,820,3],"unstructured":"yes","targets":["state#/fields/network/field_type/object/bridges/field_type/array/object/name"]},
"group#d8e05f0965731d9c19272045a3bba578e97956b8ac63d957be604c54e34479fd":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_181a908a11f5e03c7d8377c4_structured-v2_756","chunk_sha256":"e7870088c6156e509a7a7deb037db712221670b44d1c80cf85c24f9e93209537","source_sha256":"c28e597a497cabf1f8715e91e3d33d1aefbca92d4598ec83b8e40e383cd518e2","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_LOW-baseline-resolved-profile_catalog.json","version_id":"ver_181a908a11f5e03c7d8377c4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"d8e05f0965731d9c19272045a3bba578e97956b8ac63d957be604c54e34479fd","st":[3,810,3],"unstructured":"yes","targets":["state#/fields/network/field_type/object/bridges/field_type/array/object/ports"]},
"group#1b1c002504280c7e48c5a80f80c33f3214e5bcaff9de0fced79d80e7aae17690":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_feb2bd2c972de4e07900edcf_structured-v3_536","chunk_sha256":"259a637cce8e62190390b1e289138e71d3100a099a0794c0bbdcd85eb26833dc","source_sha256":"21b6f3b118b6e5b305aaed3a0e4b70fa5d1d9aa388a0b92e7d6ddfed69e93ac3","source_uri":"https://raw.githubusercontent.com/oscal-compass/agentic-agile-authoring/bc0883cafab6067c25e05b65570c367a464c0e08/demos/pdf-to-catalog/comparison/nist-sp-800-171-rev3-catalog-official.json","version_id":"ver_feb2bd2c972de4e07900edcf"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"1b1c002504280c7e48c5a80f80c33f3214e5bcaff9de0fced79d80e7aae17690","st":[50,640,3],"unstructured":"yes","targets":["state#/fields/network/field_type/object/bridges/field_type/array/object/ports/field_type/array"]},
"group#11823d41b798305815ccd35776aff8d6e740a0561b4faf078c6ee5710e3a186a":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_5ecbc888cc2c784aeb46a78a_structured-v3_2430","chunk_sha256":"8d1308025d4bb6dc4ae6ecc49e7a6fc4aed8f816ee202c794ae33247ecf45ad3","source_sha256":"4a5262016e9ad8e8b3a71268c6fff8bb183a76d00e787c03e3652372503a5fe0","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_LOW-baseline-resolved-profile_catalog-min.json","version_id":"ver_5ecbc888cc2c784aeb46a78a"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":990,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"11823d41b798305815ccd35776aff8d6e740a0561b4faf078c6ee5710e3a186a","st":[3,890,3],"unstructured":"yes","targets":["state#/fields/network/field_type/object/dns_servers"]},
"group#dca6df2b36986308d81dddfeb822a4d2d6b98dc955ed34bf188de6bb15439f63":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_5ecbc888cc2c784aeb46a78a_structured-v3_2430","chunk_sha256":"8d1308025d4bb6dc4ae6ecc49e7a6fc4aed8f816ee202c794ae33247ecf45ad3","source_sha256":"4a5262016e9ad8e8b3a71268c6fff8bb183a76d00e787c03e3652372503a5fe0","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_LOW-baseline-resolved-profile_catalog-min.json","version_id":"ver_5ecbc888cc2c784aeb46a78a"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":960,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"dca6df2b36986308d81dddfeb822a4d2d6b98dc955ed34bf188de6bb15439f63","st":[31,950,3],"unstructured":"yes","targets":["state#/fields/network/field_type/object/dns_servers/field_type/array"]},
"group#7d7d5e1d7902898fff4309abf67eaef8710e75727a02222974b9004354f202e1":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[20,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7d7d5e1d7902898fff4309abf67eaef8710e75727a02222974b9004354f202e1","st":[3,970,3],"unstructured":"yes","targets":["state#/fields/network/field_type/object/interfaces"]},
"group#80176d71a7ad0691398e1ccef5cec696cedce0174a3eb45e39c10e47ed9e13de":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"infrastructure","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"80176d71a7ad0691398e1ccef5cec696cedce0174a3eb45e39c10e47ed9e13de","st":[65,820,3],"unstructured":"yes","targets":["state#/fields/network/field_type/object/interfaces/field_type/array"]},
"group#e7d8752171ff42c9277f6eb87032e525b577d959ba1f9dfaaa55f6819897ba2c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e7d8752171ff42c9277f6eb87032e525b577d959ba1f9dfaaa55f6819897ba2c","st":[3,890,3],"unstructured":"yes","targets":["state#/fields/network/field_type/object/interfaces/field_type/array/object/addresses"]},
"group#7a7ab17106f6f1c204180305966017442c9bd8cf965315602a265e730189ae8c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,1000],"pii":[210,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7a7ab17106f6f1c204180305966017442c9bd8cf965315602a265e730189ae8c","st":[31,500,3],"unstructured":"yes","targets":["state#/fields/network/field_type/object/interfaces/field_type/array/object/addresses/field_type/array"]},
"group#6da4c3aa0c8f36b2e3b3afc48226e262e5e909c4b40a06f6cbdb0f5ad261e040":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[10,990],"pii":[240,740]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"6da4c3aa0c8f36b2e3b3afc48226e262e5e909c4b40a06f6cbdb0f5ad261e040","st":[34,990,3],"unstructured":"yes","targets":["state#/fields/network/field_type/object/interfaces/field_type/array/object/mac"]},
"group#d8fbc2189a34be17c1970d6f180449b17ba6904f3852d0127bc657a255b64b16":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[30,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"d8fbc2189a34be17c1970d6f180449b17ba6904f3852d0127bc657a255b64b16","st":[30,520,3],"unstructured":"no","targets":["state#/fields/network/field_type/object/interfaces/field_type/array/object/mtu"]},
"group#0226d6d35c89e2d7775ec49162cbe7753afde5b35ea59830d38396f767d530da":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0226d6d35c89e2d7775ec49162cbe7753afde5b35ea59830d38396f767d530da","st":[57,780,3],"unstructured":"yes","targets":["state#/fields/network/field_type/object/interfaces/field_type/array/object/name"]},
"group#ab692e4a2116a9fdc43387f7c263687014512b165a59ce49b9a1e1a3fb82c385":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"ab692e4a2116a9fdc43387f7c263687014512b165a59ce49b9a1e1a3fb82c385","st":[64,980,3],"unstructured":"unresolved","targets":["state#/fields/network/field_type/object/interfaces/field_type/array/object/state"]},
"group#d7a9c1623ef8314bf5815e7e80b6112fd53219198a89690d76edb5a0d56dd6ef":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[20,980],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d7a9c1623ef8314bf5815e7e80b6112fd53219198a89690d76edb5a0d56dd6ef","st":[3,970,3],"unstructured":"yes","targets":["state#/fields/network/field_type/object/routes"]},
"group#44cabc896aa877aa3ff241f6c957fcac17d3b68d92abb75b717027282fffe271":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"44cabc896aa877aa3ff241f6c957fcac17d3b68d92abb75b717027282fffe271","st":[65,820,3],"unstructured":"yes","targets":["state#/fields/network/field_type/object/routes/field_type/array"]},
"group#d6325ea5dc787f7f391f74d3f1582db9a9560509b12627aa9af3155215d0deb6":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[20,980],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d6325ea5dc787f7f391f74d3f1582db9a9560509b12627aa9af3155215d0deb6","st":[39,900,3],"unstructured":"yes","targets":["state#/fields/network/field_type/object/routes/field_type/array/object/destination"]},
"group#56888fae643f536716015859fabb5f7b5507e7324786387327a73f13ec683cfb":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[20,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"56888fae643f536716015859fabb5f7b5507e7324786387327a73f13ec683cfb","st":[31,950,3],"unstructured":"yes","targets":["state#/fields/network/field_type/object/routes/field_type/array/object/gateway"]},
"group#fe13ec9d5e669a940bb9cc0f76820f21d2be87743a977c42777ef72be6dd0a69":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fe13ec9d5e669a940bb9cc0f76820f21d2be87743a977c42777ef72be6dd0a69","st":[57,830,3],"unstructured":"yes","targets":["state#/fields/network/field_type/object/routes/field_type/array/object/interface"]},
"group#84d5da1e3f4b457d739a9ae44dd4865dbdc506f1d64b95d704866b20b1227558":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[30,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"84d5da1e3f4b457d739a9ae44dd4865dbdc506f1d64b95d704866b20b1227558","st":[30,990,3],"unstructured":"no","targets":["state#/fields/network/field_type/object/routes/field_type/array/object/metric"]},
"group#f4b111946eb0f77d43b296a64cfa66c77c016d4504aef4cb2bea39a251b7ec42":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"infrastructure","ip":[40,970],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f4b111946eb0f77d43b296a64cfa66c77c016d4504aef4cb2bea39a251b7ec42","st":[3,830,3],"unstructured":"yes","targets":["state#/fields/packages/field_type/array"]},
"group#7f45b58870dc02108ccb099c8fd2ef864d94da98d4190ae180340e47590ed317":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[10,990],"pii":[30,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7f45b58870dc02108ccb099c8fd2ef864d94da98d4190ae180340e47590ed317","st":[66,350,3],"unstructured":"yes","targets":["state#/fields/packages/field_type/array/object/arch"]},
"group#7da4579bb3194e1aa44455355f736f25a91ac55b93723dd877775cd1b7184e1f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure","ip":[20,980],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"7da4579bb3194e1aa44455355f736f25a91ac55b93723dd877775cd1b7184e1f","st":[57,540,3],"unstructured":"yes","targets":["state#/fields/packages/field_type/array/object/name"]},
"group#470492f42cf7402d70fc460753fbf5d823adf1443c70506caed46327bea00810":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_ba951e7c040341878bafd2e3_structured-v3_86","chunk_sha256":"6b922567d32465d40eef072430d4ce147fbc0e9a5771c81508ad1294b596af14","source_sha256":"a13b8f7216312407c1532a0133ad003590377b907a570bf9a62b40a2011659e9","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-to-policy/3b29242c6313395278dc521426e5ed301a3a12c8/docs/end-to-end/oscal/catalogs/nist_800_53_resolved/catalog.json","version_id":"ver_ba951e7c040341878bafd2e3"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":880,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"470492f42cf7402d70fc460753fbf5d823adf1443c70506caed46327bea00810","st":[76,960,1],"unstructured":"yes","targets":["state#/fields/packages/field_type/array/object/version"]},
"group#18d563df0134d416485e6a17bc97f55f6a05c50a66f7fb081276122da4b7f4f4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"infrastructure","ip":[60,950],"pii":[180,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"18d563df0134d416485e6a17bc97f55f6a05c50a66f7fb081276122da4b7f4f4","st":[70,570,3],"unstructured":"yes","targets":["state#/fields/plugins/field_type/map"]},
"group#12d184056ecb1435b3e94b3e6c16e792a39cc0fc7bfe0f791d9801e65950da77":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"structural_metadata","ip":[20,980],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"12d184056ecb1435b3e94b3e6c16e792a39cc0fc7bfe0f791d9801e65950da77","st":[5,310,3],"unstructured":"yes","targets":["state#/fields/plugins/field_type/map/@key"]},
"group#3022770183afa80e542cdbaafcd72c9976fee95403b94632124c94fedb3f4647":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"infrastructure","ip":[10,990],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3022770183afa80e542cdbaafcd72c9976fee95403b94632124c94fedb3f4647","st":[3,800,3],"unstructured":"yes","targets":["state#/fields/services/field_type/array"]},
"group#a0fa4275413c424fa116846adf9912f18230401f83e76af00a6668884ffe3905":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a0fa4275413c424fa116846adf9912f18230401f83e76af00a6668884ffe3905","st":[1,1000,3],"unstructured":"no","targets":["state#/fields/services/field_type/array/object/enabled"]},
"group#d33329811fcfd7779aae9ef929fb2e31a6a0304a93f1d0dd6b665521b0997e6e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"d33329811fcfd7779aae9ef929fb2e31a6a0304a93f1d0dd6b665521b0997e6e","st":[57,800,3],"unstructured":"yes","targets":["state#/fields/services/field_type/array/object/name"]},
"group#1202c4595284f42132ca01603c978c9bb03a05e69f222cc16bb411d465e0c6b3":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"1202c4595284f42132ca01603c978c9bb03a05e69f222cc16bb411d465e0c6b3","st":[1,720,3],"unstructured":"no","targets":["state#/fields/services/field_type/array/object/running"]},
"group#2b15dc2dba7e091aee51a451c1d7d8f6198145124497715cf658843772558570":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2b15dc2dba7e091aee51a451c1d7d8f6198145124497715cf658843772558570","st":[19,790,3],"unstructured":"yes","targets":["state#/fields/services/field_type/array/object/unit_type"]},
"group#fb4308e8bf3f4636070eec68843d079139a47ba805bbb9f8a0c2a5816094835a":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"fb4308e8bf3f4636070eec68843d079139a47ba805bbb9f8a0c2a5816094835a","st":[3,960,3],"unstructured":"yes","targets":["state#/fields/storage/field_type/object/block_devices"]},
"group#0868ec97ec5030a9994c399ccc545eb4918f9b7d3c70971f6f691765f52bc99f":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"infrastructure","ip":[0,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0868ec97ec5030a9994c399ccc545eb4918f9b7d3c70971f6f691765f52bc99f","st":[65,780,3],"unstructured":"yes","targets":["state#/fields/storage/field_type/object/block_devices/field_type/array"]},
"group#a7a42164446324081ac5707aba173de32a814fc63ed9083efb0e879d45acfd1c":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a7a42164446324081ac5707aba173de32a814fc63ed9083efb0e879d45acfd1c","st":[19,450,3],"unstructured":"yes","targets":["state#/fields/storage/field_type/object/block_devices/field_type/array/object/fstype"]},
"group#f6fbfe0c1843b6cbe5e9d9929f59d86e0499a51c6330600c2fde3df445ffc1ea":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f6fbfe0c1843b6cbe5e9d9929f59d86e0499a51c6330600c2fde3df445ffc1ea","st":[22,970,3],"unstructured":"yes","targets":["state#/fields/storage/field_type/object/block_devices/field_type/array/object/mountpoint"]},
"group#ed0da5a0a7854ba44d7298996a152718f55a68e52fe4aec8911693d38c901a56":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[10,1000],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ed0da5a0a7854ba44d7298996a152718f55a68e52fe4aec8911693d38c901a56","st":[57,860,3],"unstructured":"yes","targets":["state#/fields/storage/field_type/object/block_devices/field_type/array/object/name"]},
"group#c1c42f8b5210a0f705d47dc0cead69610887116fff79cd4e05f152c4253b332c":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"c1c42f8b5210a0f705d47dc0cead69610887116fff79cd4e05f152c4253b332c","st":[62,950,3],"unstructured":"unresolved","targets":["state#/fields/storage/field_type/object/block_devices/field_type/array/object/size_bytes"]},
"group#cb65e502c694c9646e31b5e22e6aa54b46f99e17355272c904e7e266addbb5a8":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[60,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cb65e502c694c9646e31b5e22e6aa54b46f99e17355272c904e7e266addbb5a8","st":[3,980,3],"unstructured":"yes","targets":["state#/fields/storage/field_type/object/mounts"]},
"group#14abe8590f2233a8e0a74efcdcc177052249c146f5e9a08550bcdb327b68e6b0":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"infrastructure","ip":[10,1000],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"14abe8590f2233a8e0a74efcdcc177052249c146f5e9a08550bcdb327b68e6b0","st":[65,680,3],"unstructured":"yes","targets":["state#/fields/storage/field_type/object/mounts/field_type/array"]},
"group#fa0440630cb6f5b7601548d0b76c15d2c48c9b19bdb9130c7ea659ddc2b2b519":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fa0440630cb6f5b7601548d0b76c15d2c48c9b19bdb9130c7ea659ddc2b2b519","st":[19,510,3],"unstructured":"yes","targets":["state#/fields/storage/field_type/object/mounts/field_type/array/object/fstype"]},
"group#31201bc86368a4bbcd65c44c57ccb0c0a0dc55a0edae40ba3b0a196505737010":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"31201bc86368a4bbcd65c44c57ccb0c0a0dc55a0edae40ba3b0a196505737010","st":[66,810,3],"unstructured":"yes","targets":["state#/fields/storage/field_type/object/mounts/field_type/array/object/options"]},
"group#90b8898a0367b1d242cd6203d803c73c007bc7a8099d46f6db9d7598aa5a3509":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[10,990],"pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"90b8898a0367b1d242cd6203d803c73c007bc7a8099d46f6db9d7598aa5a3509","st":[22,550,3],"unstructured":"yes","targets":["state#/fields/storage/field_type/object/mounts/field_type/array/object/source"]},
"group#0acceb1ec8eab3816d9b135b8eebc6c2211d30c3fe1e68c3f536a7b4ed6622bf":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0acceb1ec8eab3816d9b135b8eebc6c2211d30c3fe1e68c3f536a7b4ed6622bf","st":[22,960,3],"unstructured":"yes","targets":["state#/fields/storage/field_type/object/mounts/field_type/array/object/target"]},
"group#21793529351fcec312894f9c48f7289e443caea47469ab2abfa9531bacc09730":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"21793529351fcec312894f9c48f7289e443caea47469ab2abfa9531bacc09730","st":[76,990,3],"unstructured":"yes","targets":["state#/fields/system/field_type/object/kernel_version"]},
"group#bc112d78d8fd621745540e6aebd1e0147ba5655a4c6751dbc0c371710341b101":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[210,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"bc112d78d8fd621745540e6aebd1e0147ba5655a4c6751dbc0c371710341b101","st":[66,550,3],"unstructured":"yes","targets":["state#/fields/system/field_type/object/locale"]},
"group#c763e9f0460d4921da3a55fe240da3af1029dec591e7a43292214c3b53b7c0ea":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[10,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"c763e9f0460d4921da3a55fe240da3af1029dec591e7a43292214c3b53b7c0ea","st":[76,500,3],"unstructured":"yes","targets":["state#/fields/system/field_type/object/os_release"]},
"group#d19b02ddecdea75c7470dc2c60c4f5120770d03fd22f6d0b26da667fd05912f1":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_85ba6d0013717db2de1977aa_structured-v3_3","chunk_sha256":"c85172ebd4762389882ef7097b8c9d0e6d5bc5cd2a8320ba27c2b51b42570c74","source_sha256":"07e340ad656a0affc89121411be3466bf8949e50fdd03b8f2cca05ef4d89c74e","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/au/au-8.md","version_id":"ver_85ba6d0013717db2de1977aa"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":990,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"d19b02ddecdea75c7470dc2c60c4f5120770d03fd22f6d0b26da667fd05912f1","st":[69,960,1],"unstructured":"yes","targets":["state#/fields/system/field_type/object/timezone"]},
"group#49570fed010c0897e90a6a70201ddd57d848fb259f10104ce8c0b0d86e456298":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"49570fed010c0897e90a6a70201ddd57d848fb259f10104ce8c0b0d86e456298","st":[17,920,3],"unstructured":"unresolved","targets":["state#/fields/system/field_type/object/uptime_seconds"]},
"group#df0563bc05083aac41d594f4bd9c8fd69dbe81c44b1600b1da41250c07562715":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"identity_access","ip":[10,1000],"pii":[1590,220]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"df0563bc05083aac41d594f4bd9c8fd69dbe81c44b1600b1da41250c07562715","st":[65,490,3],"unstructured":"yes","targets":["state#/fields/users/field_type/array"]},
"group#159c056753cbd782a6928500a1bada25c548d7ed13211b5e72790508f65c3c40":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"identity_access","ip":[0,1000],"pii":[720,480]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"159c056753cbd782a6928500a1bada25c548d7ed13211b5e72790508f65c3c40","st":[30,520,3],"unstructured":"unresolved","targets":["state#/fields/users/field_type/array/object/gid"]},
"group#00f1fb1b6b54de29a6f6e5b6a7829b2f9ecc4a7f31f5f8b94e4d02d2182aea3b":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_489314cd0f2450476711cec5_structured-v3_23","chunk_sha256":"ddec5a98e472e30e6b93c974b6279a40759e904a466f44e520401ca1ad4e65b7","source_sha256":"f53c67f5f64cc49c9b3512834d2baa2f8da841cf2cc0c361e6d77ecce0f3d077","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_complete_schema.json","version_id":"ver_489314cd0f2450476711cec5"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":940,"context":"identity_access","pii":[820,550]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"relationship","source_fingerprint":"00f1fb1b6b54de29a6f6e5b6a7829b2f9ecc4a7f31f5f8b94e4d02d2182aea3b","st":[3,990,3],"unstructured":"yes","targets":["state#/fields/users/field_type/array/object/groups"]},
"group#f54d5ee1e5216bc4864f36468fb58c7bdddfc32c911d707b10de2028ae0daa3a":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_221","chunk_sha256":"d45d21a8f1adf908c6145752d1380774c5c6394762b33cd4dd3e2fd61f3c7a99","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":870,"context":"identity_access","pii":[420,560]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"f54d5ee1e5216bc4864f36468fb58c7bdddfc32c911d707b10de2028ae0daa3a","st":[66,340,3],"unstructured":"yes","targets":["state#/fields/users/field_type/array/object/groups/field_type/array"]},
"group#8e442b0e5e3ebaffaa423f4f66403c3f68d7e232b50144da5961f626e17003f4":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"identity_access","ip":[10,1000],"pii":[990,630]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"8e442b0e5e3ebaffaa423f4f66403c3f68d7e232b50144da5961f626e17003f4","st":[22,980,3],"unstructured":"yes","targets":["state#/fields/users/field_type/array/object/home"]},
"group#dbf1e11a8d27a8ff8a892617d3e0f75e134044cfb6be1059b772bdd29c97d2b6":{"direct_pii":"yes","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"identity_access","ip":[0,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"dbf1e11a8d27a8ff8a892617d3e0f75e134044cfb6be1059b772bdd29c97d2b6","st":[73,780,3],"unstructured":"yes","targets":["state#/fields/users/field_type/array/object/name"]},
"group#1c2ca7dd19d593b2693bec770766d5b2cec256703149ef870892cf13c8e84c8c":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"identity_access","ip":[10,1000],"pii":[820,420]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"1c2ca7dd19d593b2693bec770766d5b2cec256703149ef870892cf13c8e84c8c","st":[22,920,3],"unstructured":"yes","targets":["state#/fields/users/field_type/array/object/shell"]},
"group#73a90729478657f05de09c93a5596fc91bcdba3aa2e0ebdaab412b949745012d":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"identity_access","ip":[0,1000],"pii":[1240,420]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"73a90729478657f05de09c93a5596fc91bcdba3aa2e0ebdaab412b949745012d","st":[72,960,3],"unstructured":"unresolved","targets":["state#/fields/users/field_type/array/object/uid"]},
"group#797494642437f8a628eb540e1260e6ac7affbba3e7c08ee271647bb5513cdd16":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":240,"context":"code_schema","ip":[30,970],"pii":[860,500]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"797494642437f8a628eb540e1260e6ac7affbba3e7c08ee271647bb5513cdd16","st":[65,1000,2],"unstructured":"yes","targets":["method_input:capture_state#/methods/capture_state/args"]},
"group#cfad789a651017b4f29ebc571c548b1f61ddfe13e705206bc022cad2584903d3":{"direct_pii":"no","domain":"storage","evidence":[{"chunk_id":"chk_ver_6f6ee26a5c7301d49527398a_structured-v3_1","chunk_sha256":"d028d4d2669587db7b61aff26fa922d29951abd23c548ac381da8b9c5fcc7e32","source_sha256":"2537db692a7d5417a2cdb80a3764947465e14a06b106f9f837e651090f9ed7fa","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/cp/cp-9.md","version_id":"ver_6f6ee26a5c7301d49527398a"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"yes","review_required":true,"routing":{"confidence":630,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"cfad789a651017b4f29ebc571c548b1f61ddfe13e705206bc022cad2584903d3","st":[65,1000,2],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns"]},
"group#2a6e86bb3e5e9312fd3b23e268d2160a40fcd7ff2d50ce1adcc76cce70a09f7c":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"code_schema","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2a6e86bb3e5e9312fd3b23e268d2160a40fcd7ff2d50ce1adcc76cce70a09f7c","st":[65,700,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/BlockDeviceInfo"]},
"group#22562d1509c40f521e89f37113b7e9035a9589b8357286937eb0d191be70ccd9":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"code_schema","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"22562d1509c40f521e89f37113b7e9035a9589b8357286937eb0d191be70ccd9","st":[65,840,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/BridgeInfo"]},
"group#482737f4b87a4a638cde628c167abe757263cbc1a2eb2f57113f9824a50247bc":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_c851124f849a522916a7f201_structured-v2_3439","chunk_sha256":"3e3034859a006f3fb591921e106de5f613307f94214612b83ae0d149d13e20ec","source_sha256":"776a001751702915972260dfd9fdf47681e1aba7d6f40658386c338a4158f909","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_c851124f849a522916a7f201"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"482737f4b87a4a638cde628c167abe757263cbc1a2eb2f57113f9824a50247bc","st":[24,230,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/BridgeInfo/properties/ports/items"]},
"group#9d365a0886129bb22cbf53156edeea7920537eb16cf56100ac8b171fb1177b69":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"code_schema","ip":[50,960],"pii":[250,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9d365a0886129bb22cbf53156edeea7920537eb16cf56100ac8b171fb1177b69","st":[65,870,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/ContainerInfo"]},
"group#b3cc8f57b91522b234b4db10bacef15f030dcb11a1695823324d4def9a3729e5":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"yes","review_required":true,"routing":{"confidence":480,"context":"code_schema","ip":[40,970],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b3cc8f57b91522b234b4db10bacef15f030dcb11a1695823324d4def9a3729e5","st":[65,880,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/ContainerState"]},
"group#a5aa5bd0c7e5a9f13ad6228c86f4b428c87abc9cd68aa7055c1d8b650e8b3c68":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[40,970],"pii":[200,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a5aa5bd0c7e5a9f13ad6228c86f4b428c87abc9cd68aa7055c1d8b650e8b3c68","st":[59,1000,2],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/ContainerState/properties/instances/items"]},
"group#8b7e4a7575d8f8fa3357a774d6e9c1c6a36535bfac0fcdd82bdcb9edd854f7f6":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"code_schema","ip":[20,980],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8b7e4a7575d8f8fa3357a774d6e9c1c6a36535bfac0fcdd82bdcb9edd854f7f6","st":[65,850,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/InterfaceInfo"]},
"group#4840ac576863e45fb6c2a8c791a433e6ccd36713680776b7cb1e2ac7802ab374":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4840ac576863e45fb6c2a8c791a433e6ccd36713680776b7cb1e2ac7802ab374","st":[31,560,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/InterfaceInfo/properties/addresses/items"]},
"group#9c23203b07e2a4d7f240021a8cd0f8a41e82ba64db3094c9707ad0c63ad3455b":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"code_schema","ip":[20,980],"pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9c23203b07e2a4d7f240021a8cd0f8a41e82ba64db3094c9707ad0c63ad3455b","st":[65,730,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/MountInfo"]},
"group#c0e0e24fa738b8e41fe82f13841039448376bcab8770532d7a66c8c836be944b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"yes","review_required":true,"routing":{"confidence":530,"context":"infrastructure","ip":[20,990],"pii":[160,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c0e0e24fa738b8e41fe82f13841039448376bcab8770532d7a66c8c836be944b","st":[65,870,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/NetworkState"]},
"group#aeb9bb0f2afa0ab8957e2c8e9c7d49c3731cf34135713b144f2df3a4785658f3":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"aeb9bb0f2afa0ab8957e2c8e9c7d49c3731cf34135713b144f2df3a4785658f3","st":[59,1000,2],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/NetworkState/properties/bridges/items"]},
"group#8baa0e8b8789ac68447bf9fc3ba6b882861d9da737c8cd5df35f01364476e35d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[10,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8baa0e8b8789ac68447bf9fc3ba6b882861d9da737c8cd5df35f01364476e35d","st":[31,950,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/NetworkState/properties/dns_servers/items"]},
"group#990a83a4b9542f2a5cb15ea20741f38b49a1bf675cfe295741eb05965a78b62f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[10,990],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"990a83a4b9542f2a5cb15ea20741f38b49a1bf675cfe295741eb05965a78b62f","st":[59,1000,2],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/NetworkState/properties/interfaces/items"]},
"group#7eb5df0b971511d6066530c841b6747444be74a10b0c2014e2155ca07fabe0b9":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7eb5df0b971511d6066530c841b6747444be74a10b0c2014e2155ca07fabe0b9","st":[59,1000,2],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/NetworkState/properties/routes/items"]},
"group#be14011d96cfbad5464dbc454c4bcd1c0b11e08be0d23c0e24dd9e363bb54dfe":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"code_schema","ip":[40,960],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"be14011d96cfbad5464dbc454c4bcd1c0b11e08be0d23c0e24dd9e363bb54dfe","st":[65,700,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/PackageInfo"]},
"group#014d4a75f6fba91397fa80f81bdeb8b74d39588697d72d4e363cc74f530ed84a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"infrastructure","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"014d4a75f6fba91397fa80f81bdeb8b74d39588697d72d4e363cc74f530ed84a","st":[65,720,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/RouteInfo"]},
"group#c817bd08dfb9e6bfaaf5ba0e22fe1605f11edb8a99f5550e860f45c505b3b2d0":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"code_schema","ip":[30,970],"pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c817bd08dfb9e6bfaaf5ba0e22fe1605f11edb8a99f5550e860f45c505b3b2d0","st":[65,820,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/ServiceState"]},
"group#24df87e0668e7383d6fa6fa5831955577861d140dc27d6058eec793015965897":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"infrastructure","ip":[20,980],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"24df87e0668e7383d6fa6fa5831955577861d140dc27d6058eec793015965897","st":[65,910,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/StorageState"]},
"group#b750d24d1aeac5d2d303d157cda4945522560819e52c8ddf846f291c875753e7":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":780,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b750d24d1aeac5d2d303d157cda4945522560819e52c8ddf846f291c875753e7","st":[59,1000,2],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/StorageState/properties/block_devices/items"]},
"group#1dc4e95c2ba461aaf77657521929bfe4303bfb1ae39c1d1a64ccffdee147ec16":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1dc4e95c2ba461aaf77657521929bfe4303bfb1ae39c1d1a64ccffdee147ec16","st":[59,1000,2],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/StorageState/properties/mounts/items"]},
"group#c68a31dfc6922593ecdb580e9d244d0231cb50c89499973bef1112ac0a91c905":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"code_schema","ip":[40,960],"pii":[210,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c68a31dfc6922593ecdb580e9d244d0231cb50c89499973bef1112ac0a91c905","st":[65,870,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/SystemInfo"]},
"group#0e2201945c7b8837e2bb98a60854c937376b512625fc2fcbda624299a374c3f0":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"code_schema","ip":[10,990],"pii":[1560,170]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"0e2201945c7b8837e2bb98a60854c937376b512625fc2fcbda624299a374c3f0","st":[65,880,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/UserInfo"]},
"group#929657fe99d17d8243b45329aaa43c6bfb2ee2df98807e87cc3cdf873933aae3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"identity_access","ip":[0,1000],"pii":[330,670]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"929657fe99d17d8243b45329aaa43c6bfb2ee2df98807e87cc3cdf873933aae3","st":[66,320,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/UserInfo/properties/groups/items"]},
"group#474f904375a2241be2e6de26eecd06908be5a55083dd604e03394852d0f4d362":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"infrastructure","ip":[40,960],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"474f904375a2241be2e6de26eecd06908be5a55083dd604e03394852d0f4d362","st":[59,1000,2],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/properties/packages/items"]},
"group#e555db62443184e8e2c3c9cfc12b8e14b5d62f39f790ad50bfd1f87d6c23624b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"infrastructure","ip":[60,940],"pii":[190,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e555db62443184e8e2c3c9cfc12b8e14b5d62f39f790ad50bfd1f87d6c23624b","st":[35,740,3],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/properties/plugins/additionalProperties"]},
"group#2cf1657e81106e6b1582122f5d69ad8eff0dd28a033566f7e1eced04e67873c5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"infrastructure","ip":[30,980],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2cf1657e81106e6b1582122f5d69ad8eff0dd28a033566f7e1eced04e67873c5","st":[59,1000,2],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/properties/services/items"]},
"group#1e73d7eea4fd8c6ece2a44f6a172cc687409177b54b22af3ebfa032c4b4897f3":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"identity_access","ip":[10,990],"pii":[1590,290]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1e73d7eea4fd8c6ece2a44f6a172cc687409177b54b22af3ebfa032c4b4897f3","st":[59,1000,2],"unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/properties/users/items"]},
"group#84faa25af7e53dd5d4f1b1fdda32f944a8db82ed2004d2db8ca6ee8a3192c311":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"infrastructure","ip":[0,1000],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"84faa25af7e53dd5d4f1b1fdda32f944a8db82ed2004d2db8ca6ee8a3192c311","st":[65,1000,2],"unstructured":"yes","targets":["method_input:set_hostname#/methods/set_hostname/args"]},
"group#bbb1ff1b3245cd29841621a5b3193e1c346c280439829cb659cd6994c6537a49":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[10,990],"pii":[180,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bbb1ff1b3245cd29841621a5b3193e1c346c280439829cb659cd6994c6537a49","st":[28,960,1],"unstructured":"yes","targets":["method_input:set_hostname#/methods/set_hostname/args/properties/hostname"]},
"group#99a7df22750eb3673131588054ba561a24b907708eefd1f080e7135e8673a727":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"code_schema","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"99a7df22750eb3673131588054ba561a24b907708eefd1f080e7135e8673a727","st":[65,1000,2],"unstructured":"no","targets":["method_result:set_hostname#/methods/set_hostname/returns"]},
"group#b872b1d9f74e1724d386ba11dba6803331d923160d3383076e577f53d31d5e20":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"b872b1d9f74e1724d386ba11dba6803331d923160d3383076e577f53d31d5e20","st":[1,1000,3],"unstructured":"no","targets":["method_result:set_hostname#/methods/set_hostname/returns/properties/success"]}
}"####,
    }
}
// End source-owned Jev field context.
