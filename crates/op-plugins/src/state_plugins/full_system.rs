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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a2b5b783460f30f254905d7cd3ebc3bd343e0af3d8c031fee15d4bc09ae3a5ae","unstructured":"no"} */ /// State schema version
    pub version: u32,

    /* x-3tched-field-context: {"direct_pii":"no","domain":"audit","evidence":[{"chunk_id":"chk_ver_ef5e4305ff3561fbd47075af_structured-v3_0","chunk_sha256":"bcd48b154e3524f712312f9d8b37c620171d6a9aae5fd6e9727edd1a42cc98ca","source_sha256":"ad76d5f8c1e8b82d9ecf14eecb124d6ce671a2df6e3ac7d80dbd3cd7c58cc2e0","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-to-policy/3b29242c6313395278dc521426e5ed301a3a12c8/go/docs/ocm/oscal/component-definition.json","version_id":"ver_ef5e4305ff3561fbd47075af"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"dab001ff6293c6b1c401d63a8a8c76739e1044a495659c4e0b8dab2dc5616c46","unstructured":"yes"} */ /// Timestamp of when this state was captured
    pub captured_at: String,

    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_2982","chunk_sha256":"041df0ac1da4df55355e3b4282cd8101c18c8bbbe388c49ed28ddc776d2469a4","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"b2f36ff46e0d411e66f1eaa86d83d0b5666b239d5087eb7480144d8f513bd038","unstructured":"yes"} */ /// Hostname
    pub hostname: String,

    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_6f6ee26a5c7301d49527398a_structured-v3_3","chunk_sha256":"b9206a86ea0edcbfec5c8179079558d49e8927a46cfdb0cc8fa15fec6ccc74d4","source_sha256":"2537db692a7d5417a2cdb80a3764947465e14a06b106f9f837e651090f9ed7fa","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/cp/cp-9.md","version_id":"ver_6f6ee26a5c7301d49527398a"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"1e8f4f3d36130033ef2ec4d9fc4de2e945edf10d87741508989f96fbbc26fdcc","unstructured":"yes"} */ /// System information
    pub system: SystemInfo,

    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_c05ccf78b01bfda73c4b7cea_structured-v3_1","chunk_sha256":"126762ba732dceab30255f3ae5e95c33a2c418f63a73f6d561a5f25a9416780b","source_sha256":"a5ab3da3d55d11fb1c0546fd8b9216f4e26ee4bd2dbc7907794874c45c7e496e","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/tests/data/author/governed_folders/good_instance_with_version/network.md","version_id":"ver_c05ccf78b01bfda73c4b7cea"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"yes","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"b1ad655f61da6c812a6344ee8fc5a228d1e2c695394281a0cf262b32d2ba189a","unstructured":"yes"} */ /// Network configuration
    pub network: NetworkState,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"685c377644e382554d65ef072564a1de85d885fef66c9a38e9d0b3fa1ccc3308","unstructured":"yes"} */ /// Systemd services
    pub services: Vec<ServiceState>,

    /* x-3tched-field-context: {"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_e823fd303d024a79cf4c1bfb_structured-v3_571","chunk_sha256":"68248fb6eb582b4a12582ab831eb39c92f8be86ffcdd617a3a2dbe9fea968c0d","source_sha256":"fd68bad4c1fee98dd1b2511884b585fb1f14265d4c5693d0492a25dd66e73dde","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-171/rev3/json/NIST_SP800-171_rev3_catalog.json","version_id":"ver_e823fd303d024a79cf4c1bfb"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"203c962fce37fd8821166792402d241b1374581d7150a99a18c0ad6e54db2d1e","unstructured":"yes"} */ /// Installed packages
    pub packages: Vec<PackageInfo>,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"identity_access","ip":[10,990],"pii":[1350,500]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"2f8c477f5865fb1609916648ba3f4833ef8db299e191b9d721bf8a693fdb7afd","unstructured":"yes"} */ /// User accounts
    pub users: Vec<UserInfo>,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[20,980],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"23ebe3e63c422a1051cff06d58bbccf3da50ff4a1bf2048a5cf6076554b650e3","unstructured":"yes"} */ /// Storage mounts
    pub storage: StorageState,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[50,950],"pii":[140,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"8c911e7b7d84e132918cb1a23072c14e954140ebba7cfcba044abb97b3941bb0","unstructured":"yes"} */ /// Container state (Incus instances)
    pub containers: ContainerState,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"infrastructure","ip":[70,930],"pii":[210,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"635b7087ca3c8cc62f666f1132ddd791a2155b545abf04e9f002597387f75537","unstructured":"yes"} */ /// Plugin-specific state (aggregated from all plugins)
    pub plugins: HashMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SystemInfo {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fd97628aeda84293eb8a8bd52ab7440fe174b9b29c15e9e7aa3453502fd25b24","unstructured":"yes"} */ pub kernel_version: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"0363a9169db2c5dfdbf880abd76a5c9800cda5b53bb48ea386864870518b1e37","unstructured":"yes"} */ pub os_release: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_feb2bd2c972de4e07900edcf_structured-v3_422","chunk_sha256":"e721e39649fa59b49d0a389331a3f34c7bbd5db4f66a5b1ed5f9fac0b42deb83","source_sha256":"21b6f3b118b6e5b305aaed3a0e4b70fa5d1d9aa388a0b92e7d6ddfed69e93ac3","source_uri":"https://raw.githubusercontent.com/oscal-compass/agentic-agile-authoring/bc0883cafab6067c25e05b65570c367a464c0e08/demos/pdf-to-catalog/comparison/nist-sp-800-171-rev3-catalog-official.json","version_id":"ver_feb2bd2c972de4e07900edcf"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"338e435b4cd34bf4dcf2cf32f4d34ac3e0f4901425e826804a00c73ed789a253","unstructured":"yes"} */ pub timezone: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[240,780]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1cbca65ebed9231a18eb41e4051d00ad6ce1abf4c9611884304a5d75e519ace4","unstructured":"yes"} */ pub locale: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7bebfa3d32d64a859a841599a0bf02faf1c8eaf508d471d6e5805d00abb66d04","unstructured":"no"} */ pub uptime_seconds: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct NetworkState {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[180,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"40c3fd25d7f3bde2b6187d915b6e919df892f23129beeffd765a3c85521d7094","unstructured":"yes"} */ pub interfaces: Vec<InterfaceInfo>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[20,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"13fdc719f93e3224bd5607baf81bf294f52c5891fd2eb378eb600ae0530723f3","unstructured":"yes"} */ pub routes: Vec<RouteInfo>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"088ef765d2f5df89fdffe345c0b60ae67f642a2dca5210a421f15d99e10ec9ed","unstructured":"yes"} */ pub dns_servers: Vec<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d065ecd5e05f90814668645b78afa7574eda95f27b64f904902f6ccd8bc967d7","unstructured":"yes"} */ pub bridges: Vec<BridgeInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct InterfaceInfo {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f0958fe1ea6dc8b248c32758bcaed3169957c68c93605b6439fcb71ddb792f1f","unstructured":"yes"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[260,750]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a05b52fa576fb5a0f5db266ed10846b33561a72d7880955ec5e334c93d9d7674","unstructured":"yes"} */ pub mac: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,1000],"pii":[250,750]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"94c65b39d3ba19a6feaf9cce4f5b631d1be89b84148c861f0f12ff826821d773","unstructured":"yes"} */ pub addresses: Vec<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"758141c0b2d5f99590139e4edfd3423144f939a59ad453a203b25504fe310c83","unstructured":"yes"} */ pub state: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7c4aa5eeee3e2504bbabf871cf6f76b41549f929fae2e265d5cb738055c82176","unstructured":"no"} */ pub mtu: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct RouteInfo {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b8b15f4cbc8e6c7261d481d19b2b218008e64b12201f75c0461c55447a07b46f","unstructured":"yes"} */ pub destination: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,1000],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"63184bcb04a8b956ac1e036eb680e525c247611eafbec1c0b338f5d09472342f","unstructured":"yes"} */ pub gateway: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"febbfacb28d2980853ca5244f4752c045b5c188edf0e6f5be6406e435278933e","unstructured":"yes"} */ pub interface: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0c1d5127af5dcdf6e8e75fb1b9ab6af6e412ac146a01b09275a0548a7c9fff18","unstructured":"no"} */ pub metric: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct BridgeInfo {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"e7a2aa611eafdc0af82a0364266442fabc5f3f478954ec318bc49ac8bf694738","unstructured":"yes"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_181a908a11f5e03c7d8377c4_structured-v2_756","chunk_sha256":"e7870088c6156e509a7a7deb037db712221670b44d1c80cf85c24f9e93209537","source_sha256":"c28e597a497cabf1f8715e91e3d33d1aefbca92d4598ec83b8e40e383cd518e2","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_LOW-baseline-resolved-profile_catalog.json","version_id":"ver_181a908a11f5e03c7d8377c4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"dda7bd070c53572253095c4839b167b30b9c575d79176e029c26c500906d4590","unstructured":"yes"} */ pub ports: Vec<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3157dda8b2f442df5e36af8120fedc77d66830fb172c07f2b96e7f90e7831662","unstructured":"yes"} */ pub bridge_type: String, // "linux" or "ovs"
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ServiceState {
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_489314cd0f2450476711cec5_structured-v3_22","chunk_sha256":"9ad2f1d5d9654ec8dbe53be5694e0e20c13f49404d1701e8ad1511614c3eb92a","source_sha256":"f53c67f5f64cc49c9b3512834d2baa2f8da841cf2cc0c361e6d77ecce0f3d077","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_complete_schema.json","version_id":"ver_489314cd0f2450476711cec5"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":710,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"a7bfde6be842de82baf9e067ed8dc2fe13c909f7855ed7b44c3bbb616f0f0b4b","unstructured":"yes"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":780,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"6e1a3e705cdf50a9f90c2eee892632a0aff7ba66ae3da25c4d62f5ce0d68db1e","unstructured":"no"} */ pub enabled: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"3faddb9d48dacd74613f2e13cfb5c0b66f7617947dc979fffa88c244b21322a2","unstructured":"no"} */ pub running: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d11d075e4762ab335c6a5a4cfa7275d2ecb589e6e96f9914f10acff6df8f8790","unstructured":"yes"} */ pub unit_type: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct PackageInfo {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"infrastructure","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c514971592f35e2b6a6ab97816a08e60aafddd74daa64230662e261f29a2b924","unstructured":"yes"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d354e91350949733362f9590e9bacf921b10510e0b0e4a31a2e02e97ed320793","unstructured":"yes"} */ pub version: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"69c7b11307093b7b972703bd36da0be2fde6f9f1fc4b72eecd0f077d16da92a2","unstructured":"yes"} */ pub arch: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct UserInfo {
    /* x-3tched-field-context: {"direct_pii":"yes","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"identity_access","ip":[0,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"e8ce881fc8cee2a6e5d01fcd1dc49cf0338b300a281123cb8ae0fdd058f00156","unstructured":"yes"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"yes","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"identity_access","ip":[0,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ef4174bfd5bcb307d7998f985bf01c5f182e4b37b12c850ca01b8fc8da6c059d","unstructured":"unresolved"} */ pub uid: u32,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"identity_access","ip":[0,1000],"pii":[670,320]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"69d28fb7c65d1f46fda2b07b246e58d697365c15b2102a1aa94e92f2c90ac74a","unstructured":"unresolved"} */ pub gid: u32,
    /* x-3tched-field-context: {"direct_pii":"yes","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"identity_access","ip":[0,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d3135e5af610d169bd7ade9559a88fe53013e13784b4f3eccd9a0f5f10634b2d","unstructured":"yes"} */ pub home: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"identity_access","ip":[10,990],"pii":[930,430]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e1911ea630241a26454a43e81976332ec84ee46e70e0ccf6a7eaf28ed8840b0e","unstructured":"yes"} */ pub shell: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"identity_access","ip":[0,1000],"pii":[850,500]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0b2f5c3d3d18ecaad769a57b887316963b3a43216ba26a49e4953b1992123bc3","unstructured":"yes"} */ pub groups: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct StorageState {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,1000],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"91acac748b8858dfa526afba177716f32b96420ca7fda0678a9b41861a44f537","unstructured":"yes"} */ pub mounts: Vec<MountInfo>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"c1f0cfd9b2283c28283198de8de759f6bdf79fca5d0de8551f5feee46ac7901a","unstructured":"yes"} */ pub block_devices: Vec<BlockDeviceInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct MountInfo {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[10,990],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"50209e1b6ff8902c6ac189201f4085d22859d30a581d6f9658973019fbb7fe9b","unstructured":"yes"} */ pub source: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6207b2d741e27d5b743d5ada88ed8352ddae9fddbf3c35055c51acda837e8ae1","unstructured":"yes"} */ pub target: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"e5d42aa117a91bcc2eb2ace7f761ca0a4722582f89fe8410b48fd4f6a6df58a8","unstructured":"yes"} */ pub fstype: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3cca85d7b41fa15028e29743935e999477639f8c942c53a8062a3d07f2cbd0d9","unstructured":"yes"} */ pub options: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct BlockDeviceInfo {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7d8075a94b0bed87d683ecfbf4482deebecd9b6bab17d9cc694146232f64623c","unstructured":"yes"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"1c2e4a285d11e75bf885a19fed11e8d60b0a6c3f829be96a82149652f0bc230b","unstructured":"no"} */ pub size_bytes: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cae70fee73212257a56b7e1e5587198578114543557c5055b50f8c93aa9d7949","unstructured":"yes"} */ pub fstype: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"7d88bc4ca2fef74d6b2414996f08faee646518bb155b5c0d35e448c16bd9c68d","unstructured":"yes"} */ pub mountpoint: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ContainerState {
    /* x-3tched-field-context: {"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_fe7910351279eba25ff49be3_structured-v2_908","chunk_sha256":"09a4ce59083a635fb5b6bfd99f13cc24f89d7130d3345b525388cc6aeb71d4b6","source_sha256":"1399db7af250941149d22c3d7070d7e5cc0d52c49a6d71ca17e2ea2f8539b3c3","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_LOW-baseline-resolved-profile_catalog.json","version_id":"ver_fe7910351279eba25ff49be3"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"cf11a2cf25a556716c28831adae33922969c4aca6ecc368d19fdca005f5b20c9","unstructured":"yes"} */ /// Incus instances, read from the incus plugin's present state.
    pub instances: Vec<ContainerInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ContainerInfo {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[40,960],"pii":[270,740]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"5842b2aaf0a2af52c292abb1b55a31051469bffe22915343e86288d71d7d5834","unstructured":"yes"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"445387f5cb4bd08e6299da8174cb677001dbab7c48271dba857d1d11f8fe10f4","unstructured":"unresolved"} */ /// "Running", "Stopped", "Frozen" -- as Incus reports it.
    pub status: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[30,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e9c6a8c785cb263728974ba91070caa9736493e2a41497a8cff2c65351213f55","unstructured":"yes"} */ /// "container" or "virtual-machine".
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
"group#a2b5b783460f30f254905d7cd3ebc3bd343e0af3d8c031fee15d4bc09ae3a5ae":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a2b5b783460f30f254905d7cd3ebc3bd343e0af3d8c031fee15d4bc09ae3a5ae","unstructured":"no","targets":["method_result:capture_state#/methods/capture_state/returns/properties/version","state#/fields/version"]},
"group#dab001ff6293c6b1c401d63a8a8c76739e1044a495659c4e0b8dab2dc5616c46":{"direct_pii":"no","domain":"audit","evidence":[{"chunk_id":"chk_ver_ef5e4305ff3561fbd47075af_structured-v3_0","chunk_sha256":"bcd48b154e3524f712312f9d8b37c620171d6a9aae5fd6e9727edd1a42cc98ca","source_sha256":"ad76d5f8c1e8b82d9ecf14eecb124d6ce671a2df6e3ac7d80dbd3cd7c58cc2e0","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-to-policy/3b29242c6313395278dc521426e5ed301a3a12c8/go/docs/ocm/oscal/component-definition.json","version_id":"ver_ef5e4305ff3561fbd47075af"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"dab001ff6293c6b1c401d63a8a8c76739e1044a495659c4e0b8dab2dc5616c46","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/properties/captured_at","state#/fields/captured_at"]},
"group#b2f36ff46e0d411e66f1eaa86d83d0b5666b239d5087eb7480144d8f513bd038":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_2982","chunk_sha256":"041df0ac1da4df55355e3b4282cd8101c18c8bbbe388c49ed28ddc776d2469a4","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"b2f36ff46e0d411e66f1eaa86d83d0b5666b239d5087eb7480144d8f513bd038","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/properties/hostname","state#/fields/hostname"]},
"group#1e8f4f3d36130033ef2ec4d9fc4de2e945edf10d87741508989f96fbbc26fdcc":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_6f6ee26a5c7301d49527398a_structured-v3_3","chunk_sha256":"b9206a86ea0edcbfec5c8179079558d49e8927a46cfdb0cc8fa15fec6ccc74d4","source_sha256":"2537db692a7d5417a2cdb80a3764947465e14a06b106f9f837e651090f9ed7fa","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/cp/cp-9.md","version_id":"ver_6f6ee26a5c7301d49527398a"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"1e8f4f3d36130033ef2ec4d9fc4de2e945edf10d87741508989f96fbbc26fdcc","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/properties/system","state#/fields/system"]},
"group#b1ad655f61da6c812a6344ee8fc5a228d1e2c695394281a0cf262b32d2ba189a":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_c05ccf78b01bfda73c4b7cea_structured-v3_1","chunk_sha256":"126762ba732dceab30255f3ae5e95c33a2c418f63a73f6d561a5f25a9416780b","source_sha256":"a5ab3da3d55d11fb1c0546fd8b9216f4e26ee4bd2dbc7907794874c45c7e496e","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/tests/data/author/governed_folders/good_instance_with_version/network.md","version_id":"ver_c05ccf78b01bfda73c4b7cea"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"yes","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"b1ad655f61da6c812a6344ee8fc5a228d1e2c695394281a0cf262b32d2ba189a","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/properties/network","state#/fields/network"]},
"group#685c377644e382554d65ef072564a1de85d885fef66c9a38e9d0b3fa1ccc3308":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"685c377644e382554d65ef072564a1de85d885fef66c9a38e9d0b3fa1ccc3308","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/properties/services","state#/fields/services"]},
"group#203c962fce37fd8821166792402d241b1374581d7150a99a18c0ad6e54db2d1e":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_e823fd303d024a79cf4c1bfb_structured-v3_571","chunk_sha256":"68248fb6eb582b4a12582ab831eb39c92f8be86ffcdd617a3a2dbe9fea968c0d","source_sha256":"fd68bad4c1fee98dd1b2511884b585fb1f14265d4c5693d0492a25dd66e73dde","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-171/rev3/json/NIST_SP800-171_rev3_catalog.json","version_id":"ver_e823fd303d024a79cf4c1bfb"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"203c962fce37fd8821166792402d241b1374581d7150a99a18c0ad6e54db2d1e","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/properties/packages","state#/fields/packages"]},
"group#2f8c477f5865fb1609916648ba3f4833ef8db299e191b9d721bf8a693fdb7afd":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"identity_access","ip":[10,990],"pii":[1350,500]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"2f8c477f5865fb1609916648ba3f4833ef8db299e191b9d721bf8a693fdb7afd","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/properties/users","state#/fields/users"]},
"group#23ebe3e63c422a1051cff06d58bbccf3da50ff4a1bf2048a5cf6076554b650e3":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[20,980],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"23ebe3e63c422a1051cff06d58bbccf3da50ff4a1bf2048a5cf6076554b650e3","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/properties/storage","state#/fields/storage"]},
"group#8c911e7b7d84e132918cb1a23072c14e954140ebba7cfcba044abb97b3941bb0":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[50,950],"pii":[140,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"8c911e7b7d84e132918cb1a23072c14e954140ebba7cfcba044abb97b3941bb0","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/properties/containers","state#/fields/containers"]},
"group#635b7087ca3c8cc62f666f1132ddd791a2155b545abf04e9f002597387f75537":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"infrastructure","ip":[70,930],"pii":[210,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"635b7087ca3c8cc62f666f1132ddd791a2155b545abf04e9f002597387f75537","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/properties/plugins","state#/fields/plugins"]},
"group#fd97628aeda84293eb8a8bd52ab7440fe174b9b29c15e9e7aa3453502fd25b24":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fd97628aeda84293eb8a8bd52ab7440fe174b9b29c15e9e7aa3453502fd25b24","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/SystemInfo/properties/kernel_version"]},
"group#0363a9169db2c5dfdbf880abd76a5c9800cda5b53bb48ea386864870518b1e37":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"0363a9169db2c5dfdbf880abd76a5c9800cda5b53bb48ea386864870518b1e37","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/SystemInfo/properties/os_release"]},
"group#338e435b4cd34bf4dcf2cf32f4d34ac3e0f4901425e826804a00c73ed789a253":{"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_feb2bd2c972de4e07900edcf_structured-v3_422","chunk_sha256":"e721e39649fa59b49d0a389331a3f34c7bbd5db4f66a5b1ed5f9fac0b42deb83","source_sha256":"21b6f3b118b6e5b305aaed3a0e4b70fa5d1d9aa388a0b92e7d6ddfed69e93ac3","source_uri":"https://raw.githubusercontent.com/oscal-compass/agentic-agile-authoring/bc0883cafab6067c25e05b65570c367a464c0e08/demos/pdf-to-catalog/comparison/nist-sp-800-171-rev3-catalog-official.json","version_id":"ver_feb2bd2c972de4e07900edcf"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"338e435b4cd34bf4dcf2cf32f4d34ac3e0f4901425e826804a00c73ed789a253","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/SystemInfo/properties/timezone"]},
"group#1cbca65ebed9231a18eb41e4051d00ad6ce1abf4c9611884304a5d75e519ace4":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[240,780]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1cbca65ebed9231a18eb41e4051d00ad6ce1abf4c9611884304a5d75e519ace4","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/SystemInfo/properties/locale"]},
"group#7bebfa3d32d64a859a841599a0bf02faf1c8eaf508d471d6e5805d00abb66d04":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7bebfa3d32d64a859a841599a0bf02faf1c8eaf508d471d6e5805d00abb66d04","unstructured":"no","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/SystemInfo/properties/uptime_seconds"]},
"group#40c3fd25d7f3bde2b6187d915b6e919df892f23129beeffd765a3c85521d7094":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[180,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"40c3fd25d7f3bde2b6187d915b6e919df892f23129beeffd765a3c85521d7094","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/NetworkState/properties/interfaces"]},
"group#13fdc719f93e3224bd5607baf81bf294f52c5891fd2eb378eb600ae0530723f3":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[20,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"13fdc719f93e3224bd5607baf81bf294f52c5891fd2eb378eb600ae0530723f3","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/NetworkState/properties/routes"]},
"group#088ef765d2f5df89fdffe345c0b60ae67f642a2dca5210a421f15d99e10ec9ed":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"088ef765d2f5df89fdffe345c0b60ae67f642a2dca5210a421f15d99e10ec9ed","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/NetworkState/properties/dns_servers"]},
"group#d065ecd5e05f90814668645b78afa7574eda95f27b64f904902f6ccd8bc967d7":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d065ecd5e05f90814668645b78afa7574eda95f27b64f904902f6ccd8bc967d7","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/NetworkState/properties/bridges"]},
"group#f0958fe1ea6dc8b248c32758bcaed3169957c68c93605b6439fcb71ddb792f1f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f0958fe1ea6dc8b248c32758bcaed3169957c68c93605b6439fcb71ddb792f1f","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/InterfaceInfo/properties/name"]},
"group#a05b52fa576fb5a0f5db266ed10846b33561a72d7880955ec5e334c93d9d7674":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[260,750]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a05b52fa576fb5a0f5db266ed10846b33561a72d7880955ec5e334c93d9d7674","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/InterfaceInfo/properties/mac"]},
"group#94c65b39d3ba19a6feaf9cce4f5b631d1be89b84148c861f0f12ff826821d773":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,1000],"pii":[250,750]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"94c65b39d3ba19a6feaf9cce4f5b631d1be89b84148c861f0f12ff826821d773","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/InterfaceInfo/properties/addresses"]},
"group#758141c0b2d5f99590139e4edfd3423144f939a59ad453a203b25504fe310c83":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"758141c0b2d5f99590139e4edfd3423144f939a59ad453a203b25504fe310c83","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/InterfaceInfo/properties/state"]},
"group#7c4aa5eeee3e2504bbabf871cf6f76b41549f929fae2e265d5cb738055c82176":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7c4aa5eeee3e2504bbabf871cf6f76b41549f929fae2e265d5cb738055c82176","unstructured":"no","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/InterfaceInfo/properties/mtu"]},
"group#b8b15f4cbc8e6c7261d481d19b2b218008e64b12201f75c0461c55447a07b46f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b8b15f4cbc8e6c7261d481d19b2b218008e64b12201f75c0461c55447a07b46f","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/RouteInfo/properties/destination"]},
"group#63184bcb04a8b956ac1e036eb680e525c247611eafbec1c0b338f5d09472342f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,1000],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"63184bcb04a8b956ac1e036eb680e525c247611eafbec1c0b338f5d09472342f","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/RouteInfo/properties/gateway"]},
"group#febbfacb28d2980853ca5244f4752c045b5c188edf0e6f5be6406e435278933e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"febbfacb28d2980853ca5244f4752c045b5c188edf0e6f5be6406e435278933e","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/RouteInfo/properties/interface"]},
"group#0c1d5127af5dcdf6e8e75fb1b9ab6af6e412ac146a01b09275a0548a7c9fff18":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0c1d5127af5dcdf6e8e75fb1b9ab6af6e412ac146a01b09275a0548a7c9fff18","unstructured":"no","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/RouteInfo/properties/metric"]},
"group#e7a2aa611eafdc0af82a0364266442fabc5f3f478954ec318bc49ac8bf694738":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"e7a2aa611eafdc0af82a0364266442fabc5f3f478954ec318bc49ac8bf694738","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/BridgeInfo/properties/name"]},
"group#dda7bd070c53572253095c4839b167b30b9c575d79176e029c26c500906d4590":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_181a908a11f5e03c7d8377c4_structured-v2_756","chunk_sha256":"e7870088c6156e509a7a7deb037db712221670b44d1c80cf85c24f9e93209537","source_sha256":"c28e597a497cabf1f8715e91e3d33d1aefbca92d4598ec83b8e40e383cd518e2","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_LOW-baseline-resolved-profile_catalog.json","version_id":"ver_181a908a11f5e03c7d8377c4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"dda7bd070c53572253095c4839b167b30b9c575d79176e029c26c500906d4590","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/BridgeInfo/properties/ports"]},
"group#3157dda8b2f442df5e36af8120fedc77d66830fb172c07f2b96e7f90e7831662":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3157dda8b2f442df5e36af8120fedc77d66830fb172c07f2b96e7f90e7831662","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/BridgeInfo/properties/bridge_type"]},
"group#a7bfde6be842de82baf9e067ed8dc2fe13c909f7855ed7b44c3bbb616f0f0b4b":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_489314cd0f2450476711cec5_structured-v3_22","chunk_sha256":"9ad2f1d5d9654ec8dbe53be5694e0e20c13f49404d1701e8ad1511614c3eb92a","source_sha256":"f53c67f5f64cc49c9b3512834d2baa2f8da841cf2cc0c361e6d77ecce0f3d077","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_complete_schema.json","version_id":"ver_489314cd0f2450476711cec5"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":710,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"a7bfde6be842de82baf9e067ed8dc2fe13c909f7855ed7b44c3bbb616f0f0b4b","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/ServiceState/properties/name"]},
"group#6e1a3e705cdf50a9f90c2eee892632a0aff7ba66ae3da25c4d62f5ce0d68db1e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":780,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"6e1a3e705cdf50a9f90c2eee892632a0aff7ba66ae3da25c4d62f5ce0d68db1e","unstructured":"no","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/ServiceState/properties/enabled"]},
"group#3faddb9d48dacd74613f2e13cfb5c0b66f7617947dc979fffa88c244b21322a2":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"3faddb9d48dacd74613f2e13cfb5c0b66f7617947dc979fffa88c244b21322a2","unstructured":"no","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/ServiceState/properties/running"]},
"group#d11d075e4762ab335c6a5a4cfa7275d2ecb589e6e96f9914f10acff6df8f8790":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d11d075e4762ab335c6a5a4cfa7275d2ecb589e6e96f9914f10acff6df8f8790","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/ServiceState/properties/unit_type"]},
"group#c514971592f35e2b6a6ab97816a08e60aafddd74daa64230662e261f29a2b924":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"infrastructure","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c514971592f35e2b6a6ab97816a08e60aafddd74daa64230662e261f29a2b924","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/PackageInfo/properties/name"]},
"group#d354e91350949733362f9590e9bacf921b10510e0b0e4a31a2e02e97ed320793":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d354e91350949733362f9590e9bacf921b10510e0b0e4a31a2e02e97ed320793","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/PackageInfo/properties/version"]},
"group#69c7b11307093b7b972703bd36da0be2fde6f9f1fc4b72eecd0f077d16da92a2":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"69c7b11307093b7b972703bd36da0be2fde6f9f1fc4b72eecd0f077d16da92a2","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/PackageInfo/properties/arch"]},
"group#e8ce881fc8cee2a6e5d01fcd1dc49cf0338b300a281123cb8ae0fdd058f00156":{"direct_pii":"yes","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"identity_access","ip":[0,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"e8ce881fc8cee2a6e5d01fcd1dc49cf0338b300a281123cb8ae0fdd058f00156","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/UserInfo/properties/name"]},
"group#ef4174bfd5bcb307d7998f985bf01c5f182e4b37b12c850ca01b8fc8da6c059d":{"direct_pii":"yes","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"identity_access","ip":[0,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ef4174bfd5bcb307d7998f985bf01c5f182e4b37b12c850ca01b8fc8da6c059d","unstructured":"unresolved","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/UserInfo/properties/uid"]},
"group#69d28fb7c65d1f46fda2b07b246e58d697365c15b2102a1aa94e92f2c90ac74a":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"identity_access","ip":[0,1000],"pii":[670,320]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"69d28fb7c65d1f46fda2b07b246e58d697365c15b2102a1aa94e92f2c90ac74a","unstructured":"unresolved","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/UserInfo/properties/gid"]},
"group#d3135e5af610d169bd7ade9559a88fe53013e13784b4f3eccd9a0f5f10634b2d":{"direct_pii":"yes","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"identity_access","ip":[0,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d3135e5af610d169bd7ade9559a88fe53013e13784b4f3eccd9a0f5f10634b2d","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/UserInfo/properties/home"]},
"group#e1911ea630241a26454a43e81976332ec84ee46e70e0ccf6a7eaf28ed8840b0e":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"identity_access","ip":[10,990],"pii":[930,430]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e1911ea630241a26454a43e81976332ec84ee46e70e0ccf6a7eaf28ed8840b0e","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/UserInfo/properties/shell"]},
"group#0b2f5c3d3d18ecaad769a57b887316963b3a43216ba26a49e4953b1992123bc3":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"identity_access","ip":[0,1000],"pii":[850,500]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0b2f5c3d3d18ecaad769a57b887316963b3a43216ba26a49e4953b1992123bc3","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/UserInfo/properties/groups"]},
"group#91acac748b8858dfa526afba177716f32b96420ca7fda0678a9b41861a44f537":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,1000],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"91acac748b8858dfa526afba177716f32b96420ca7fda0678a9b41861a44f537","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/StorageState/properties/mounts"]},
"group#c1f0cfd9b2283c28283198de8de759f6bdf79fca5d0de8551f5feee46ac7901a":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"c1f0cfd9b2283c28283198de8de759f6bdf79fca5d0de8551f5feee46ac7901a","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/StorageState/properties/block_devices"]},
"group#50209e1b6ff8902c6ac189201f4085d22859d30a581d6f9658973019fbb7fe9b":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[10,990],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"50209e1b6ff8902c6ac189201f4085d22859d30a581d6f9658973019fbb7fe9b","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/MountInfo/properties/source"]},
"group#6207b2d741e27d5b743d5ada88ed8352ddae9fddbf3c35055c51acda837e8ae1":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6207b2d741e27d5b743d5ada88ed8352ddae9fddbf3c35055c51acda837e8ae1","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/MountInfo/properties/target"]},
"group#e5d42aa117a91bcc2eb2ace7f761ca0a4722582f89fe8410b48fd4f6a6df58a8":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"e5d42aa117a91bcc2eb2ace7f761ca0a4722582f89fe8410b48fd4f6a6df58a8","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/MountInfo/properties/fstype"]},
"group#3cca85d7b41fa15028e29743935e999477639f8c942c53a8062a3d07f2cbd0d9":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3cca85d7b41fa15028e29743935e999477639f8c942c53a8062a3d07f2cbd0d9","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/MountInfo/properties/options"]},
"group#7d8075a94b0bed87d683ecfbf4482deebecd9b6bab17d9cc694146232f64623c":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7d8075a94b0bed87d683ecfbf4482deebecd9b6bab17d9cc694146232f64623c","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/BlockDeviceInfo/properties/name"]},
"group#1c2e4a285d11e75bf885a19fed11e8d60b0a6c3f829be96a82149652f0bc230b":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"1c2e4a285d11e75bf885a19fed11e8d60b0a6c3f829be96a82149652f0bc230b","unstructured":"no","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/BlockDeviceInfo/properties/size_bytes"]},
"group#cae70fee73212257a56b7e1e5587198578114543557c5055b50f8c93aa9d7949":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cae70fee73212257a56b7e1e5587198578114543557c5055b50f8c93aa9d7949","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/BlockDeviceInfo/properties/fstype"]},
"group#7d88bc4ca2fef74d6b2414996f08faee646518bb155b5c0d35e448c16bd9c68d":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"7d88bc4ca2fef74d6b2414996f08faee646518bb155b5c0d35e448c16bd9c68d","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/BlockDeviceInfo/properties/mountpoint"]},
"group#cf11a2cf25a556716c28831adae33922969c4aca6ecc368d19fdca005f5b20c9":{"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_fe7910351279eba25ff49be3_structured-v2_908","chunk_sha256":"09a4ce59083a635fb5b6bfd99f13cc24f89d7130d3345b525388cc6aeb71d4b6","source_sha256":"1399db7af250941149d22c3d7070d7e5cc0d52c49a6d71ca17e2ea2f8539b3c3","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_LOW-baseline-resolved-profile_catalog.json","version_id":"ver_fe7910351279eba25ff49be3"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"cf11a2cf25a556716c28831adae33922969c4aca6ecc368d19fdca005f5b20c9","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/ContainerState/properties/instances","state#/fields/containers/field_type/object/instances"]},
"group#5842b2aaf0a2af52c292abb1b55a31051469bffe22915343e86288d71d7d5834":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[40,960],"pii":[270,740]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"5842b2aaf0a2af52c292abb1b55a31051469bffe22915343e86288d71d7d5834","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/ContainerInfo/properties/name"]},
"group#445387f5cb4bd08e6299da8174cb677001dbab7c48271dba857d1d11f8fe10f4":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"445387f5cb4bd08e6299da8174cb677001dbab7c48271dba857d1d11f8fe10f4","unstructured":"unresolved","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/ContainerInfo/properties/status","state#/fields/containers/field_type/object/instances/field_type/array/object/status"]},
"group#e9c6a8c785cb263728974ba91070caa9736493e2a41497a8cff2c65351213f55":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[30,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e9c6a8c785cb263728974ba91070caa9736493e2a41497a8cff2c65351213f55","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/ContainerInfo/properties/type","state#/fields/containers/field_type/object/instances/field_type/array/object/type"]},
"group#ec30d009fb5c016f9bbb30e77a5b3ea4044231c3e6b56c28398349c4141c567d":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[50,960],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ec30d009fb5c016f9bbb30e77a5b3ea4044231c3e6b56c28398349c4141c567d","unstructured":"yes","targets":["state#/fields/containers/field_type/object/instances/field_type/array"]},
"group#33ea2629e8bf74cb31c401dd10a29bc03540bd90090c7817c301df66aea039af":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[40,960],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"33ea2629e8bf74cb31c401dd10a29bc03540bd90090c7817c301df66aea039af","unstructured":"yes","targets":["state#/fields/containers/field_type/object/instances/field_type/array/object/name"]},
"group#bf848bad6a8d484597d0b29c710c6a23c2cd9794bdf9f6b829c30164124361dd":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[20,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"bf848bad6a8d484597d0b29c710c6a23c2cd9794bdf9f6b829c30164124361dd","unstructured":"yes","targets":["state#/fields/network/field_type/object/bridges"]},
"group#69f31536552c74b2a4a792772ceacbf722b205be3ddac9947081244b81cedb3d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[30,980],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"69f31536552c74b2a4a792772ceacbf722b205be3ddac9947081244b81cedb3d","unstructured":"yes","targets":["state#/fields/network/field_type/object/bridges/field_type/array"]},
"group#0186da48da0cbf2611c29366511367ea90fb0b036739397564a07bad31143d5d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[10,990],"pii":[30,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0186da48da0cbf2611c29366511367ea90fb0b036739397564a07bad31143d5d","unstructured":"yes","targets":["state#/fields/network/field_type/object/bridges/field_type/array/object/bridge_type"]},
"group#a558a9274800903ad69e21daff93d7c7a235d2d948f93f0f28a9e68888778e10":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[20,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a558a9274800903ad69e21daff93d7c7a235d2d948f93f0f28a9e68888778e10","unstructured":"yes","targets":["state#/fields/network/field_type/object/bridges/field_type/array/object/name"]},
"group#ef318931fdfc0e852155ef169e1737a30516e4da36674a3299488c56fd1f1a94":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_181a908a11f5e03c7d8377c4_structured-v2_756","chunk_sha256":"e7870088c6156e509a7a7deb037db712221670b44d1c80cf85c24f9e93209537","source_sha256":"c28e597a497cabf1f8715e91e3d33d1aefbca92d4598ec83b8e40e383cd518e2","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_LOW-baseline-resolved-profile_catalog.json","version_id":"ver_181a908a11f5e03c7d8377c4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"ef318931fdfc0e852155ef169e1737a30516e4da36674a3299488c56fd1f1a94","unstructured":"yes","targets":["state#/fields/network/field_type/object/bridges/field_type/array/object/ports"]},
"group#a16061dcd7f6b667b54b925e6c95c232bb0d20029926bb366ad88aa97fecade2":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_feb2bd2c972de4e07900edcf_structured-v3_536","chunk_sha256":"259a637cce8e62190390b1e289138e71d3100a099a0794c0bbdcd85eb26833dc","source_sha256":"21b6f3b118b6e5b305aaed3a0e4b70fa5d1d9aa388a0b92e7d6ddfed69e93ac3","source_uri":"https://raw.githubusercontent.com/oscal-compass/agentic-agile-authoring/bc0883cafab6067c25e05b65570c367a464c0e08/demos/pdf-to-catalog/comparison/nist-sp-800-171-rev3-catalog-official.json","version_id":"ver_feb2bd2c972de4e07900edcf"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"a16061dcd7f6b667b54b925e6c95c232bb0d20029926bb366ad88aa97fecade2","unstructured":"yes","targets":["state#/fields/network/field_type/object/bridges/field_type/array/object/ports/field_type/array"]},
"group#e838ab093982daee2b109d7ef43326d8af48662cc65635b37fe0b90239f7b6e6":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_5ecbc888cc2c784aeb46a78a_structured-v3_2430","chunk_sha256":"8d1308025d4bb6dc4ae6ecc49e7a6fc4aed8f816ee202c794ae33247ecf45ad3","source_sha256":"4a5262016e9ad8e8b3a71268c6fff8bb183a76d00e787c03e3652372503a5fe0","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_LOW-baseline-resolved-profile_catalog-min.json","version_id":"ver_5ecbc888cc2c784aeb46a78a"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":990,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"e838ab093982daee2b109d7ef43326d8af48662cc65635b37fe0b90239f7b6e6","unstructured":"yes","targets":["state#/fields/network/field_type/object/dns_servers"]},
"group#8336a902b0e043c082035eae440bf0c03bd07f7f209f2aaba1522ff72beb7fb4":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_5ecbc888cc2c784aeb46a78a_structured-v3_2430","chunk_sha256":"8d1308025d4bb6dc4ae6ecc49e7a6fc4aed8f816ee202c794ae33247ecf45ad3","source_sha256":"4a5262016e9ad8e8b3a71268c6fff8bb183a76d00e787c03e3652372503a5fe0","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_LOW-baseline-resolved-profile_catalog-min.json","version_id":"ver_5ecbc888cc2c784aeb46a78a"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":960,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"8336a902b0e043c082035eae440bf0c03bd07f7f209f2aaba1522ff72beb7fb4","unstructured":"yes","targets":["state#/fields/network/field_type/object/dns_servers/field_type/array"]},
"group#9cd6f81602e49aeb22e523c82702f70e796279f56246198dd3378a3b50830f91":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[20,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9cd6f81602e49aeb22e523c82702f70e796279f56246198dd3378a3b50830f91","unstructured":"yes","targets":["state#/fields/network/field_type/object/interfaces"]},
"group#b74c3a81137d7a4235325d14e6aa989381536ede7b0d0ee3a6879bf77a42cebc":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"infrastructure","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b74c3a81137d7a4235325d14e6aa989381536ede7b0d0ee3a6879bf77a42cebc","unstructured":"yes","targets":["state#/fields/network/field_type/object/interfaces/field_type/array"]},
"group#78f595a98da09e47481a64a8b842d8378fc8b58fe73db29fcfb71986743aec09":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"78f595a98da09e47481a64a8b842d8378fc8b58fe73db29fcfb71986743aec09","unstructured":"yes","targets":["state#/fields/network/field_type/object/interfaces/field_type/array/object/addresses"]},
"group#fd57b55db658fda0151376e6449cf2603eab1ebd99a465c31fbb3fa74e887747":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,1000],"pii":[210,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fd57b55db658fda0151376e6449cf2603eab1ebd99a465c31fbb3fa74e887747","unstructured":"yes","targets":["state#/fields/network/field_type/object/interfaces/field_type/array/object/addresses/field_type/array"]},
"group#431914d92f1cbc8245a92da563020e31b0d3887e08f3d8b739357f8ba2952667":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[10,990],"pii":[240,740]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"431914d92f1cbc8245a92da563020e31b0d3887e08f3d8b739357f8ba2952667","unstructured":"yes","targets":["state#/fields/network/field_type/object/interfaces/field_type/array/object/mac"]},
"group#8db9be3af90284f709561b46a1a6878e1d73315856f3742f9c9b12530086377d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[30,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"8db9be3af90284f709561b46a1a6878e1d73315856f3742f9c9b12530086377d","unstructured":"no","targets":["state#/fields/network/field_type/object/interfaces/field_type/array/object/mtu"]},
"group#155c1544082ecc8d21c18d72230348b6d0ad235a95e287a623aa9b851dc42324":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"155c1544082ecc8d21c18d72230348b6d0ad235a95e287a623aa9b851dc42324","unstructured":"yes","targets":["state#/fields/network/field_type/object/interfaces/field_type/array/object/name"]},
"group#272e8682cae21b44530caeee6c7353e640b4ca58765ca532ac8d0da5b0bf2104":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"272e8682cae21b44530caeee6c7353e640b4ca58765ca532ac8d0da5b0bf2104","unstructured":"unresolved","targets":["state#/fields/network/field_type/object/interfaces/field_type/array/object/state"]},
"group#9275ab76dc83f4c5e6c9b4c12e58f37b409909d13d816e46f134aa86789e4416":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[20,980],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9275ab76dc83f4c5e6c9b4c12e58f37b409909d13d816e46f134aa86789e4416","unstructured":"yes","targets":["state#/fields/network/field_type/object/routes"]},
"group#e3d180cadf8e4358693caf43dc63794ae806c96285c727951f29cb89b49fac27":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e3d180cadf8e4358693caf43dc63794ae806c96285c727951f29cb89b49fac27","unstructured":"yes","targets":["state#/fields/network/field_type/object/routes/field_type/array"]},
"group#e4c9eff0a7e79c497977910cff777184a647a4a9f0a26e43818be3dc4532ca6c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[20,980],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e4c9eff0a7e79c497977910cff777184a647a4a9f0a26e43818be3dc4532ca6c","unstructured":"yes","targets":["state#/fields/network/field_type/object/routes/field_type/array/object/destination"]},
"group#9cd57cdb8f726f28ca3eae363bf4673fb87b6f23e8bf1f83985caa855479acd3":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[20,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9cd57cdb8f726f28ca3eae363bf4673fb87b6f23e8bf1f83985caa855479acd3","unstructured":"yes","targets":["state#/fields/network/field_type/object/routes/field_type/array/object/gateway"]},
"group#2acd56e75903dfb133bad6f344fe99cb54ac6690622fe43b653411665e183118":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2acd56e75903dfb133bad6f344fe99cb54ac6690622fe43b653411665e183118","unstructured":"yes","targets":["state#/fields/network/field_type/object/routes/field_type/array/object/interface"]},
"group#8f97e66384f084d6c9acdafdeaace540d3c8b66c81044774312f1957041ac90e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[30,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8f97e66384f084d6c9acdafdeaace540d3c8b66c81044774312f1957041ac90e","unstructured":"no","targets":["state#/fields/network/field_type/object/routes/field_type/array/object/metric"]},
"group#fa4b772dbfb4ac6f080b3d272ce50ba8835117aa78fb7950b67887087643871f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"infrastructure","ip":[40,970],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"fa4b772dbfb4ac6f080b3d272ce50ba8835117aa78fb7950b67887087643871f","unstructured":"yes","targets":["state#/fields/packages/field_type/array"]},
"group#f08519410323fba7ba8908cb090b1f9d9738d95567b467f8de32ea15ba351fda":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[10,990],"pii":[30,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f08519410323fba7ba8908cb090b1f9d9738d95567b467f8de32ea15ba351fda","unstructured":"yes","targets":["state#/fields/packages/field_type/array/object/arch"]},
"group#493622b9b7a2090b8355cb1fe607ef81697cda0833f4ce739ffa71da30745c9c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure","ip":[20,980],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"493622b9b7a2090b8355cb1fe607ef81697cda0833f4ce739ffa71da30745c9c","unstructured":"yes","targets":["state#/fields/packages/field_type/array/object/name"]},
"group#610935339a5f9286a96d3455e1a99d7bac6da363b03842305cda50b14fd09ddb":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_ba951e7c040341878bafd2e3_structured-v3_86","chunk_sha256":"6b922567d32465d40eef072430d4ce147fbc0e9a5771c81508ad1294b596af14","source_sha256":"a13b8f7216312407c1532a0133ad003590377b907a570bf9a62b40a2011659e9","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-to-policy/3b29242c6313395278dc521426e5ed301a3a12c8/docs/end-to-end/oscal/catalogs/nist_800_53_resolved/catalog.json","version_id":"ver_ba951e7c040341878bafd2e3"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":880,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"610935339a5f9286a96d3455e1a99d7bac6da363b03842305cda50b14fd09ddb","unstructured":"yes","targets":["state#/fields/packages/field_type/array/object/version"]},
"group#dab0462c8cefd514a613d286757bdd2207939c984ec9f5a1e38f51a949a60dd5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"infrastructure","ip":[60,950],"pii":[180,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"dab0462c8cefd514a613d286757bdd2207939c984ec9f5a1e38f51a949a60dd5","unstructured":"yes","targets":["state#/fields/plugins/field_type/map"]},
"group#98e11bd2d32a1f7e9278579e6377248aac8dca0bc9c5f44decaed57660b3fa79":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"structural_metadata","ip":[20,980],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"98e11bd2d32a1f7e9278579e6377248aac8dca0bc9c5f44decaed57660b3fa79","unstructured":"yes","targets":["state#/fields/plugins/field_type/map/@key"]},
"group#0c9c74675e1be427a19f9c1115f9fca9d15ed0ad3e26b13b60cbc70782f9ebf3":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"infrastructure","ip":[10,990],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0c9c74675e1be427a19f9c1115f9fca9d15ed0ad3e26b13b60cbc70782f9ebf3","unstructured":"yes","targets":["state#/fields/services/field_type/array"]},
"group#2d28bf71e282e6f0c23112e7b6bc17b1d2b4caf9898e312339963a0c589750b9":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2d28bf71e282e6f0c23112e7b6bc17b1d2b4caf9898e312339963a0c589750b9","unstructured":"no","targets":["state#/fields/services/field_type/array/object/enabled"]},
"group#8ad24f5bce3e7600a4d5e6b1f5c3cd31bc7dfa3d0ecd0f783feae672a909c48f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"8ad24f5bce3e7600a4d5e6b1f5c3cd31bc7dfa3d0ecd0f783feae672a909c48f","unstructured":"yes","targets":["state#/fields/services/field_type/array/object/name"]},
"group#15c05d11df954fd100e69524f2e3465f5d044c4398a6618272901c63163457b9":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"15c05d11df954fd100e69524f2e3465f5d044c4398a6618272901c63163457b9","unstructured":"no","targets":["state#/fields/services/field_type/array/object/running"]},
"group#2e7f83dfdcd3e450d569396017a19f0152dd5f3b52685ae1b0d638848c08a100":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2e7f83dfdcd3e450d569396017a19f0152dd5f3b52685ae1b0d638848c08a100","unstructured":"yes","targets":["state#/fields/services/field_type/array/object/unit_type"]},
"group#d40c0da45f8d07bdad4e0affd7c67ba964ab7cb689c776bb4a954cfce0552d6b":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d40c0da45f8d07bdad4e0affd7c67ba964ab7cb689c776bb4a954cfce0552d6b","unstructured":"yes","targets":["state#/fields/storage/field_type/object/block_devices"]},
"group#d8ac379122dd83121fc468d96ac8417dfdfdbf46482d86f15988e3066bb922af":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"infrastructure","ip":[0,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d8ac379122dd83121fc468d96ac8417dfdfdbf46482d86f15988e3066bb922af","unstructured":"yes","targets":["state#/fields/storage/field_type/object/block_devices/field_type/array"]},
"group#5cb1473061490b1e08b4e781c5d5f4065cd403d41357ae2322fbad791c3a6016":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5cb1473061490b1e08b4e781c5d5f4065cd403d41357ae2322fbad791c3a6016","unstructured":"yes","targets":["state#/fields/storage/field_type/object/block_devices/field_type/array/object/fstype"]},
"group#e95a96339709e6fb653f3b83f42da02c9097f8961af916c90f88e85a54c34e4b":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e95a96339709e6fb653f3b83f42da02c9097f8961af916c90f88e85a54c34e4b","unstructured":"yes","targets":["state#/fields/storage/field_type/object/block_devices/field_type/array/object/mountpoint"]},
"group#1d7bfabad1a03bf91c0558f63095cd5b956a9a7e1747d371a6f99f2e53eb6f9a":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[10,1000],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1d7bfabad1a03bf91c0558f63095cd5b956a9a7e1747d371a6f99f2e53eb6f9a","unstructured":"yes","targets":["state#/fields/storage/field_type/object/block_devices/field_type/array/object/name"]},
"group#76580120fc1998d19cae9aaa8902d4e9e8e762ddf428a5ca0c18cc048d438705":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"76580120fc1998d19cae9aaa8902d4e9e8e762ddf428a5ca0c18cc048d438705","unstructured":"unresolved","targets":["state#/fields/storage/field_type/object/block_devices/field_type/array/object/size_bytes"]},
"group#384f65d548c8bd3a19a7ede749915d1f16fbdc036576861544a08eb56d4faa62":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[60,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"384f65d548c8bd3a19a7ede749915d1f16fbdc036576861544a08eb56d4faa62","unstructured":"yes","targets":["state#/fields/storage/field_type/object/mounts"]},
"group#6c4014a0550a6de38530c1b0f108664b86ccc45dae243823d54f3e0223c8fb3c":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"infrastructure","ip":[10,1000],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6c4014a0550a6de38530c1b0f108664b86ccc45dae243823d54f3e0223c8fb3c","unstructured":"yes","targets":["state#/fields/storage/field_type/object/mounts/field_type/array"]},
"group#71a267ac705005e12f89b400b3aaaa86c564ee6dff37a70d25aa85d25a8c6f93":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"71a267ac705005e12f89b400b3aaaa86c564ee6dff37a70d25aa85d25a8c6f93","unstructured":"yes","targets":["state#/fields/storage/field_type/object/mounts/field_type/array/object/fstype"]},
"group#c0ab44e1fe4389181b950be00e0da3fde4cef69bd8946a94f4b97d80842cb0fe":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"c0ab44e1fe4389181b950be00e0da3fde4cef69bd8946a94f4b97d80842cb0fe","unstructured":"yes","targets":["state#/fields/storage/field_type/object/mounts/field_type/array/object/options"]},
"group#8ffcd0899c86e895a1f15ddda2b6f8e794b2be95299349c797c41da1b2878a56":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[10,990],"pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8ffcd0899c86e895a1f15ddda2b6f8e794b2be95299349c797c41da1b2878a56","unstructured":"yes","targets":["state#/fields/storage/field_type/object/mounts/field_type/array/object/source"]},
"group#85a26abe200728c871fe610aa0c1ba51fa5764f033b1e525731177ebc0f31bee":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"85a26abe200728c871fe610aa0c1ba51fa5764f033b1e525731177ebc0f31bee","unstructured":"yes","targets":["state#/fields/storage/field_type/object/mounts/field_type/array/object/target"]},
"group#419ad031ff0e5deaa1216f43f9e5f5c77e70efb26bd9f91b5b659ed05bc0b9d2":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"419ad031ff0e5deaa1216f43f9e5f5c77e70efb26bd9f91b5b659ed05bc0b9d2","unstructured":"yes","targets":["state#/fields/system/field_type/object/kernel_version"]},
"group#eb5ed959f50e0641d28ebe8a616bc28c016985cdfbec284f306e51b4deb3dccc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[210,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"eb5ed959f50e0641d28ebe8a616bc28c016985cdfbec284f306e51b4deb3dccc","unstructured":"yes","targets":["state#/fields/system/field_type/object/locale"]},
"group#fc4eac6eea94c32f1c75ae975888701ea2979df24035371ef354b24bbee8133d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[10,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"fc4eac6eea94c32f1c75ae975888701ea2979df24035371ef354b24bbee8133d","unstructured":"yes","targets":["state#/fields/system/field_type/object/os_release"]},
"group#2bf5179db22ebba5d810239776d84bfa97e3c7e08ce65b84e75e48c2bee1144d":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_85ba6d0013717db2de1977aa_structured-v3_3","chunk_sha256":"c85172ebd4762389882ef7097b8c9d0e6d5bc5cd2a8320ba27c2b51b42570c74","source_sha256":"07e340ad656a0affc89121411be3466bf8949e50fdd03b8f2cca05ef4d89c74e","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/au/au-8.md","version_id":"ver_85ba6d0013717db2de1977aa"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":990,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"2bf5179db22ebba5d810239776d84bfa97e3c7e08ce65b84e75e48c2bee1144d","unstructured":"yes","targets":["state#/fields/system/field_type/object/timezone"]},
"group#45412d651499634586ae7a17d4e82c432e480d76bc82b10ffd980783a654e0d2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"45412d651499634586ae7a17d4e82c432e480d76bc82b10ffd980783a654e0d2","unstructured":"unresolved","targets":["state#/fields/system/field_type/object/uptime_seconds"]},
"group#10d4379b3a2a9e4fec507b34c4ec70158c70effeeae8e127946b6641af420cb7":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"identity_access","ip":[10,1000],"pii":[1590,220]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"10d4379b3a2a9e4fec507b34c4ec70158c70effeeae8e127946b6641af420cb7","unstructured":"yes","targets":["state#/fields/users/field_type/array"]},
"group#746e1c3f1bdfde4aa899c502ab0a7935fed6bb8ae28997c5259b5776c9e526ef":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"identity_access","ip":[0,1000],"pii":[720,480]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"746e1c3f1bdfde4aa899c502ab0a7935fed6bb8ae28997c5259b5776c9e526ef","unstructured":"unresolved","targets":["state#/fields/users/field_type/array/object/gid"]},
"group#aeea127879bd2f0a7cd2604282f1f7d5629205151f40b21aa9783e7c3b1b3dfb":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_489314cd0f2450476711cec5_structured-v3_23","chunk_sha256":"ddec5a98e472e30e6b93c974b6279a40759e904a466f44e520401ca1ad4e65b7","source_sha256":"f53c67f5f64cc49c9b3512834d2baa2f8da841cf2cc0c361e6d77ecce0f3d077","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_complete_schema.json","version_id":"ver_489314cd0f2450476711cec5"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":940,"context":"identity_access","pii":[820,550]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"relationship","source_fingerprint":"aeea127879bd2f0a7cd2604282f1f7d5629205151f40b21aa9783e7c3b1b3dfb","unstructured":"yes","targets":["state#/fields/users/field_type/array/object/groups"]},
"group#025b648c4275285bb5795f565e051fc9936ef40088bcffbd6c3c1a11d01828f8":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_221","chunk_sha256":"d45d21a8f1adf908c6145752d1380774c5c6394762b33cd4dd3e2fd61f3c7a99","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":870,"context":"identity_access","pii":[420,560]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"025b648c4275285bb5795f565e051fc9936ef40088bcffbd6c3c1a11d01828f8","unstructured":"yes","targets":["state#/fields/users/field_type/array/object/groups/field_type/array"]},
"group#8503549ae796d41c6627a77bc10df6ba41d31a0380814637b55a52fba7412023":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"identity_access","ip":[10,1000],"pii":[990,630]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"8503549ae796d41c6627a77bc10df6ba41d31a0380814637b55a52fba7412023","unstructured":"yes","targets":["state#/fields/users/field_type/array/object/home"]},
"group#0cdd8f5a33d0cc365dd5b076042c75b3629f850d03369afe521c8bb6cb0b91ee":{"direct_pii":"yes","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"identity_access","ip":[0,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"0cdd8f5a33d0cc365dd5b076042c75b3629f850d03369afe521c8bb6cb0b91ee","unstructured":"yes","targets":["state#/fields/users/field_type/array/object/name"]},
"group#f85322fd2f2e66c111d1060236e167476c924af3cc8458692ac6ef35f75e4068":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"identity_access","ip":[10,1000],"pii":[820,420]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"f85322fd2f2e66c111d1060236e167476c924af3cc8458692ac6ef35f75e4068","unstructured":"yes","targets":["state#/fields/users/field_type/array/object/shell"]},
"group#05ffb117d87b699c8fe86238020ba2d6ba3a631075f821011d77d67b8fddf00d":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"identity_access","ip":[0,1000],"pii":[1240,420]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"05ffb117d87b699c8fe86238020ba2d6ba3a631075f821011d77d67b8fddf00d","unstructured":"unresolved","targets":["state#/fields/users/field_type/array/object/uid"]},
"group#0c032d92b2076ffbd51122fcbb9644356fe3bea84f40e83a1e5f275972894d56":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":240,"context":"code_schema","ip":[30,970],"pii":[860,500]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0c032d92b2076ffbd51122fcbb9644356fe3bea84f40e83a1e5f275972894d56","unstructured":"yes","targets":["method_input:capture_state#/methods/capture_state/args"]},
"group#ac067b76dab7551efbf7af8ee014ca1fca4b3968e2a964069118cda192762707":{"direct_pii":"no","domain":"storage","evidence":[{"chunk_id":"chk_ver_6f6ee26a5c7301d49527398a_structured-v3_1","chunk_sha256":"d028d4d2669587db7b61aff26fa922d29951abd23c548ac381da8b9c5fcc7e32","source_sha256":"2537db692a7d5417a2cdb80a3764947465e14a06b106f9f837e651090f9ed7fa","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/cp/cp-9.md","version_id":"ver_6f6ee26a5c7301d49527398a"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"yes","review_required":true,"routing":{"confidence":630,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"ac067b76dab7551efbf7af8ee014ca1fca4b3968e2a964069118cda192762707","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns"]},
"group#8c1db25998487dd5b025b945a360ffa449f41157124f60aea148f56e49fc830b":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"code_schema","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8c1db25998487dd5b025b945a360ffa449f41157124f60aea148f56e49fc830b","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/BlockDeviceInfo"]},
"group#0375281942188ce56576b5816093a02638a02f84d701418b42f4fb2abfcba515":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"code_schema","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0375281942188ce56576b5816093a02638a02f84d701418b42f4fb2abfcba515","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/BridgeInfo"]},
"group#9b0c69db04d2754ef44ca89efb6545e754057a27264a9188298e7bbb4eaec9e3":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_c851124f849a522916a7f201_structured-v2_3439","chunk_sha256":"3e3034859a006f3fb591921e106de5f613307f94214612b83ae0d149d13e20ec","source_sha256":"776a001751702915972260dfd9fdf47681e1aba7d6f40658386c338a4158f909","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_c851124f849a522916a7f201"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"9b0c69db04d2754ef44ca89efb6545e754057a27264a9188298e7bbb4eaec9e3","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/BridgeInfo/properties/ports/items"]},
"group#b449d30206fd33eb91036b69cc740f9ac0c63be97ac5296c495d8becd1cb3d87":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"code_schema","ip":[50,960],"pii":[250,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b449d30206fd33eb91036b69cc740f9ac0c63be97ac5296c495d8becd1cb3d87","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/ContainerInfo"]},
"group#dd6dc54c9f56d65cd51f0423923a456dca5d084be487a893fd28e5bf8a16397e":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"yes","review_required":true,"routing":{"confidence":480,"context":"code_schema","ip":[40,970],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dd6dc54c9f56d65cd51f0423923a456dca5d084be487a893fd28e5bf8a16397e","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/ContainerState"]},
"group#6b3a668692ec7ff50d9fdbd0ef9a4c47fb04b19589c34486d3b33f6742f8335a":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[40,970],"pii":[200,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6b3a668692ec7ff50d9fdbd0ef9a4c47fb04b19589c34486d3b33f6742f8335a","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/ContainerState/properties/instances/items"]},
"group#06ea24a207b29435d999b54575480d4278d00a6f84f44bcea875fb18554a9b45":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"code_schema","ip":[20,980],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"06ea24a207b29435d999b54575480d4278d00a6f84f44bcea875fb18554a9b45","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/InterfaceInfo"]},
"group#3fb218d8bc7311ae7071ed6fdbe2c6bc02c8f1360eb1b824a77024a919353def":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3fb218d8bc7311ae7071ed6fdbe2c6bc02c8f1360eb1b824a77024a919353def","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/InterfaceInfo/properties/addresses/items"]},
"group#c6a5e0e60e89382e09a56cf5a8fa308934295aa6162bd1fac4eab24995bd154e":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"code_schema","ip":[20,980],"pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c6a5e0e60e89382e09a56cf5a8fa308934295aa6162bd1fac4eab24995bd154e","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/MountInfo"]},
"group#2662dc073ecbeecd39577b733146ac811daf6c22a560ce808292f233278560f0":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"yes","review_required":true,"routing":{"confidence":530,"context":"infrastructure","ip":[20,990],"pii":[160,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2662dc073ecbeecd39577b733146ac811daf6c22a560ce808292f233278560f0","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/NetworkState"]},
"group#7ba3a991f2ee981f414d46701a45bf445a33b0cb61c4bca15fc70432ae16a7ea":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7ba3a991f2ee981f414d46701a45bf445a33b0cb61c4bca15fc70432ae16a7ea","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/NetworkState/properties/bridges/items"]},
"group#878380c2f250909bc6d7adb3aa89219d246562b19203c252e232ac27548410e2":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[10,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"878380c2f250909bc6d7adb3aa89219d246562b19203c252e232ac27548410e2","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/NetworkState/properties/dns_servers/items"]},
"group#22b2c909e8bdf3b83ed88347caef14e259466440e67e385afeeff90f0d89a47c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[10,990],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"22b2c909e8bdf3b83ed88347caef14e259466440e67e385afeeff90f0d89a47c","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/NetworkState/properties/interfaces/items"]},
"group#b4b51d4419a69513e2e601b3ef306c8b1b7c85133795f457084654d1dad9fab2":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b4b51d4419a69513e2e601b3ef306c8b1b7c85133795f457084654d1dad9fab2","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/NetworkState/properties/routes/items"]},
"group#781ca77fc664483b99651e49d187a91a1f50a998d17084cebc03f6bd56cb47f0":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"code_schema","ip":[40,960],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"781ca77fc664483b99651e49d187a91a1f50a998d17084cebc03f6bd56cb47f0","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/PackageInfo"]},
"group#7f8ab5dc772b966ffcd097df5c5ef34b8815791ace7791e577fd3fada348c192":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"infrastructure","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7f8ab5dc772b966ffcd097df5c5ef34b8815791ace7791e577fd3fada348c192","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/RouteInfo"]},
"group#10a21da3b4fe87a9c8c1a35bc5374da944bd006f0ed8fd6f1ed414a792c2923b":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"code_schema","ip":[30,970],"pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"10a21da3b4fe87a9c8c1a35bc5374da944bd006f0ed8fd6f1ed414a792c2923b","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/ServiceState"]},
"group#8eb9520467cc47e0ccd98dd88ee1bf5a428f71cc6cfbd0b87eacc89873110858":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"infrastructure","ip":[20,980],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8eb9520467cc47e0ccd98dd88ee1bf5a428f71cc6cfbd0b87eacc89873110858","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/StorageState"]},
"group#266451977cb179e5d04170a5c9c0d5dc6dbfd54c6efbbf6d49e0da4b27904412":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":780,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"266451977cb179e5d04170a5c9c0d5dc6dbfd54c6efbbf6d49e0da4b27904412","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/StorageState/properties/block_devices/items"]},
"group#25fec68ff2e02018a24fe38afcdefee1995c084caf311babb62fc695f999abbe":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"25fec68ff2e02018a24fe38afcdefee1995c084caf311babb62fc695f999abbe","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/StorageState/properties/mounts/items"]},
"group#e576ed58a47813776fb1a0a24651ac388e44e005dafb1b3cfba19f4f3ea47e42":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"code_schema","ip":[40,960],"pii":[210,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e576ed58a47813776fb1a0a24651ac388e44e005dafb1b3cfba19f4f3ea47e42","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/SystemInfo"]},
"group#dde05bdf665ec2f71e0d009c0730a23b089df0b908492fd24386422e44e130fc":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"code_schema","ip":[10,990],"pii":[1560,170]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"dde05bdf665ec2f71e0d009c0730a23b089df0b908492fd24386422e44e130fc","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/UserInfo"]},
"group#6d97cd6f8b381866cc1c5bad914a1e26452f47d6b8107a09be193ea30317c461":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"identity_access","ip":[0,1000],"pii":[330,670]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6d97cd6f8b381866cc1c5bad914a1e26452f47d6b8107a09be193ea30317c461","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/UserInfo/properties/groups/items"]},
"group#ec5a46ee981b1e490360c6b4a7addea4e0e7ece97c924b82bd80b0aa219ee468":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"infrastructure","ip":[40,960],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ec5a46ee981b1e490360c6b4a7addea4e0e7ece97c924b82bd80b0aa219ee468","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/properties/packages/items"]},
"group#d873297abe8a5c958d1ff8a3f5efc3279779a5d0272fe2bc4ad108c29aa270b8":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"infrastructure","ip":[60,940],"pii":[190,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d873297abe8a5c958d1ff8a3f5efc3279779a5d0272fe2bc4ad108c29aa270b8","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/properties/plugins/additionalProperties"]},
"group#0ea910d4e519f614296958cc4474ed2430c60c51da1b1e01208ab9e26494f5b1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"infrastructure","ip":[30,980],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0ea910d4e519f614296958cc4474ed2430c60c51da1b1e01208ab9e26494f5b1","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/properties/services/items"]},
"group#63c76784a0be1e1caa061616395be932e043209555df65431bbb18d0ea37126a":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"identity_access","ip":[10,990],"pii":[1590,290]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"63c76784a0be1e1caa061616395be932e043209555df65431bbb18d0ea37126a","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/properties/users/items"]},
"group#177d7f32ce914385ff2861f2cacb143447d1b3168042137a3b3d3824bf44a44a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"infrastructure","ip":[0,1000],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"177d7f32ce914385ff2861f2cacb143447d1b3168042137a3b3d3824bf44a44a","unstructured":"yes","targets":["method_input:set_hostname#/methods/set_hostname/args"]},
"group#065600363a8b0cd01187a041e278655e7ad2e90ef9684a059676afbb098c5a90":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[10,990],"pii":[180,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"065600363a8b0cd01187a041e278655e7ad2e90ef9684a059676afbb098c5a90","unstructured":"yes","targets":["method_input:set_hostname#/methods/set_hostname/args/properties/hostname"]},
"group#fa03ef0b0a580db4217ab3f6b9a359bc52ec1cd2ad20b98f9523a71818f88950":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"code_schema","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fa03ef0b0a580db4217ab3f6b9a359bc52ec1cd2ad20b98f9523a71818f88950","unstructured":"no","targets":["method_result:set_hostname#/methods/set_hostname/returns"]},
"group#b19731361cd411978cddaf70698007ae4482f2a852cf45a0318b83a603ae97f8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"b19731361cd411978cddaf70698007ae4482f2a852cf45a0318b83a603ae97f8","unstructured":"no","targets":["method_result:set_hostname#/methods/set_hostname/returns/properties/success"]}
}"####,
    }
}
// End source-owned Jev field context.
